//! Native MCP facade for the existing Reserved-capacity authority.
//!
//! This module creates no scheduler, ledger, credential source, or dispatch
//! path. It exposes bounded operator actions over the daemon composition
//! root's existing `ReservedCapacityService`. Mutations require a short-lived
//! digest-bound preview and the runtime separately requires a workspace grant.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::protocol::{read_tool, write_tool, ToolDescriptor};

const PREVIEW_TTL_MS: u64 = 5 * 60 * 1_000;
const MAX_PREVIEWS: usize = 1_024;

#[derive(Clone)]
pub struct CapacityMcp {
    service: Arc<crate::reserved_capacity::ReservedCapacityService>,
    previews: Arc<Mutex<BTreeMap<String, Preview>>>,
}

#[derive(Clone)]
struct Preview {
    expires_at_ms: u64,
    content_digest: String,
    kind: PreviewKind,
}

#[derive(Clone)]
enum PreviewKind {
    Create { exact_body: Vec<u8> },
    Release { booking_id: String },
}

impl CapacityMcp {
    pub fn new(service: Arc<crate::reserved_capacity::ReservedCapacityService>) -> Self {
        Self {
            service,
            previews: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn definitions() -> Vec<ToolDescriptor> {
        vec![
            read_tool(
                "capacity__capabilities",
                "Report the existing local Reserved-capacity authority and its provider/model readiness without reserving or dispatching work.",
                json!({"type":"object","properties":{},"additionalProperties":false}),
            ),
            read_tool(
                "capacity__snapshot",
                "Read the bounded Reserved-capacity projection; this never exposes provider credentials, policy mutation, or provider dispatch.",
                json!({"type":"object","properties":{"eventsAfter":{"type":"integer","minimum":0},"eventLimit":{"type":"integer","minimum":1}},"additionalProperties":false}),
            ),
            read_tool(
                "capacity__get_booking",
                "Read one Reserved-capacity booking by its opaque booking ID.",
                json!({"type":"object","properties":{"bookingId":{"type":"string"}},"required":["bookingId"],"additionalProperties":false}),
            ),
            read_tool(
                "capacity__preview_booking",
                "Validate and bind an exact Reserved-capacity booking request to a five-minute preview; this does not reserve capacity.",
                json!({"type":"object","properties":{"request":{"type":"object","properties":{"schema":{"const":"throttle.capacity-booking.v1"},"provider":{"type":"string","enum":["anthropic","openai"]},"model":{"type":"string"},"epoch_start":{"type":"string"},"hold_micros":{"type":"integer","minimum":1},"concurrency_slots":{"type":"integer","minimum":1},"starts":{"type":"integer","minimum":1}},"required":["schema","provider","model","epoch_start","hold_micros","concurrency_slots","starts"],"additionalProperties":false}},"required":["request"],"additionalProperties":false}),
            ),
            write_tool(
                "capacity__create_booking",
                "Create one booking through Reserved Capacity API v1 after a matching unexpired preview and explicit confirmation.",
                confirm_schema(),
            ),
            read_tool(
                "capacity__preview_release",
                "Bind release of an existing Reserved-capacity booking to a five-minute preview; this does not release capacity.",
                json!({"type":"object","properties":{"bookingId":{"type":"string"}},"required":["bookingId"],"additionalProperties":false}),
            ),
            write_tool(
                "capacity__release_booking",
                "Release one booking through Reserved Capacity API v1 after a matching unexpired preview and explicit confirmation.",
                confirm_schema(),
            ),
        ]
    }

    pub fn dispatch(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "capacity__capabilities" => {
                Ok(serde_json::to_value(self.service.capabilities(now_ms()))?)
            }
            "capacity__snapshot" => {
                let events_after = arguments
                    .get("eventsAfter")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let event_limit = arguments
                    .get("eventLimit")
                    .and_then(Value::as_u64)
                    .map(usize::try_from)
                    .transpose()
                    .context("capacity eventLimit is not representable")?;
                Ok(serde_json::to_value(self.service.snapshot(
                    now_ms(),
                    events_after,
                    event_limit,
                )?)?)
            }
            "capacity__get_booking" => {
                let booking_id = string_arg(&arguments, "bookingId")?;
                Ok(serde_json::to_value(
                    self.service.get_booking(booking_id, now_ms())?,
                )?)
            }
            "capacity__preview_booking" => self.preview_booking(arguments),
            "capacity__create_booking" => self.create_booking(arguments),
            "capacity__preview_release" => self.preview_release(arguments),
            "capacity__release_booking" => self.release_booking(arguments),
            _ => bail!("unknown native capacity tool '{name}'"),
        }
    }

    fn preview_booking(&self, arguments: Value) -> Result<Value> {
        let request = arguments
            .get("request")
            .cloned()
            .context("capacity preview requires request")?;
        let exact_body = serde_json::to_vec(&request)?;
        let content_digest = crate::reserved_capacity::RequestDigest::from_exact_body(&exact_body)
            .canonical_header();
        // Exercise the same strict request parser and exact-byte digest check
        // used by the HTTP create route without entering its mutation path.
        let parsed = crate::reserved_capacity::CreateBooking::from_exact_body(
            "capacity-preview-validation",
            &content_digest,
            &exact_body,
        )?;
        let capabilities = self.service.capabilities(now_ms());
        let provider = parsed.request().provider;
        let model = parsed.request().model.clone();
        let pool = capabilities
            .pools
            .iter()
            .find(|pool| pool.provider == provider);
        let preview_id =
            self.insert_preview(content_digest.clone(), PreviewKind::Create { exact_body })?;
        let expires_at_ms = now_ms().saturating_add(PREVIEW_TTL_MS);
        Ok(json!({
            "previewId":preview_id,
            "contentDigest":content_digest,
            "expiresAtMs":expires_at_ms,
            "request":request,
            "currentCapability":pool,
            "modelCurrentlyAllowed":pool.is_some_and(|pool| pool.allowed_models.iter().any(|allowed| allowed == &model)),
            "commitmentKind":"money-and-concurrency-only; no throughput, latency, availability, queue-position, or SLA guarantee",
        }))
    }

    fn create_booking(&self, arguments: Value) -> Result<Value> {
        let idempotency_key = string_arg(&arguments, "idempotencyKey")?;
        crate::reserved_capacity::validate_idempotency_key(idempotency_key)?;
        let preview = self.consume_confirmed_preview(&arguments, "create")?;
        let PreviewKind::Create { exact_body } = preview.kind else {
            bail!("capacity preview does not authorize booking creation");
        };
        let command = crate::reserved_capacity::CreateBooking::from_exact_body(
            idempotency_key,
            &preview.content_digest,
            &exact_body,
        )?;
        Ok(serde_json::to_value(
            self.service.create_booking(command, now_ms())?,
        )?)
    }

    fn preview_release(&self, arguments: Value) -> Result<Value> {
        let booking_id = string_arg(&arguments, "bookingId")?.to_owned();
        let booking = self.service.get_booking(&booking_id, now_ms())?;
        let exact_body = b"{}";
        let content_digest =
            crate::reserved_capacity::RequestDigest::from_exact_body(exact_body).canonical_header();
        let preview_id = self.insert_preview(
            content_digest.clone(),
            PreviewKind::Release {
                booking_id: booking_id.clone(),
            },
        )?;
        Ok(json!({
            "previewId":preview_id,
            "contentDigest":content_digest,
            "expiresAtMs":now_ms().saturating_add(PREVIEW_TTL_MS),
            "booking":booking,
            "releaseBody":{},
        }))
    }

    fn release_booking(&self, arguments: Value) -> Result<Value> {
        let idempotency_key = string_arg(&arguments, "idempotencyKey")?;
        crate::reserved_capacity::validate_idempotency_key(idempotency_key)?;
        let preview = self.consume_confirmed_preview(&arguments, "release")?;
        let PreviewKind::Release { booking_id } = preview.kind else {
            bail!("capacity preview does not authorize booking release");
        };
        let body = b"{}";
        let command = crate::reserved_capacity::ReleaseBooking::verify(
            booking_id,
            idempotency_key,
            &preview.content_digest,
            body,
        )?;
        Ok(serde_json::to_value(
            self.service.release_booking(command, now_ms())?,
        )?)
    }

    fn insert_preview(&self, content_digest: String, kind: PreviewKind) -> Result<String> {
        let now = now_ms();
        let mut previews = self
            .previews
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        previews.retain(|_, preview| preview.expires_at_ms > now);
        if previews.len() >= MAX_PREVIEWS {
            bail!("capacity preview table is full; retry after an existing preview expires");
        }
        let id = uuid::Uuid::new_v4().to_string();
        previews.insert(
            id.clone(),
            Preview {
                expires_at_ms: now.saturating_add(PREVIEW_TTL_MS),
                content_digest,
                kind,
            },
        );
        Ok(id)
    }

    fn consume_confirmed_preview(&self, arguments: &Value, operation: &str) -> Result<Preview> {
        if arguments.get("confirm").and_then(Value::as_bool) != Some(true) {
            bail!("capacity {operation} requires confirm=true");
        }
        let preview_id = string_arg(arguments, "previewId")?;
        let supplied_digest = string_arg(arguments, "contentDigest")?;
        let now = now_ms();
        let mut previews = self
            .previews
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        previews.retain(|_, preview| preview.expires_at_ms > now);
        let preview = previews
            .get(preview_id)
            .cloned()
            .context("capacity preview is unknown or expired")?;
        if preview.content_digest != supplied_digest {
            bail!("capacity preview digest does not match the reviewed exact bytes");
        }
        // One review authorizes at most one service entry. Reserved's durable
        // idempotency remains the retry authority after that point; another
        // independent mutation needs a fresh preview.
        previews.remove(preview_id);
        Ok(preview)
    }
}

fn confirm_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "previewId":{"type":"string"},
            "contentDigest":{"type":"string"},
            "idempotencyKey":{"type":"string","minLength":16,"maxLength":128},
            "confirm":{"const":true}
        },
        "required":["previewId","contentDigest","idempotencyKey","confirm"],
        "additionalProperties":false
    })
}

fn string_arg<'a>(arguments: &'a Value, name: &str) -> Result<&'a str> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument '{name}'"))
}

fn now_ms() -> u64 {
    crate::state::now_ms_pub()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_surface_excludes_provider_dispatch_and_recovery() {
        let names = CapacityMcp::definitions()
            .into_iter()
            .map(|tool| tool.name)
            .collect::<Vec<_>>();
        assert_eq!(names.len(), 7);
        assert!(names.iter().all(|name| name.starts_with("capacity__")));
        assert!(!names.iter().any(|name| {
            name.contains("dispatch") || name.contains("recover") || name.contains("credential")
        }));
    }

    #[test]
    fn confirmation_refuses_missing_confirmation_digest_drift_and_expiry() {
        let disabled = crate::config::ReservedCapacityConfig::default();
        let policy = crate::reserved_capacity::ReservedCapacityPolicy::try_from(&disabled).unwrap();
        let root = std::env::temp_dir().join(format!("capacity-mcp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let service = crate::reserved_capacity::ReservedCapacityService::open_without_credentials(
            &root,
            policy,
            now_ms(),
        )
        .unwrap();
        let mcp = CapacityMcp::new(Arc::new(service));
        let id = mcp
            .insert_preview(
                "sha-256=:reviewed:".to_owned(),
                PreviewKind::Release {
                    booking_id: "booking".to_owned(),
                },
            )
            .unwrap();
        assert!(mcp
            .consume_confirmed_preview(
                &json!({"previewId":id,"contentDigest":"sha-256=:reviewed:"}),
                "release",
            )
            .is_err());
        assert!(mcp
            .consume_confirmed_preview(
                &json!({"previewId":id,"contentDigest":"sha-256=:different:","confirm":true}),
                "release",
            )
            .is_err());
        mcp.previews
            .lock()
            .unwrap()
            .get_mut(&id)
            .unwrap()
            .expires_at_ms = 0;
        assert!(mcp
            .consume_confirmed_preview(
                &json!({"previewId":id,"contentDigest":"sha-256=:reviewed:","confirm":true}),
                "release",
            )
            .is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn successful_confirmation_consumes_the_preview_once() {
        let disabled = crate::config::ReservedCapacityConfig::default();
        let policy = crate::reserved_capacity::ReservedCapacityPolicy::try_from(&disabled).unwrap();
        let root = std::env::temp_dir().join(format!("capacity-mcp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let service = crate::reserved_capacity::ReservedCapacityService::open_without_credentials(
            &root,
            policy,
            now_ms(),
        )
        .unwrap();
        let mcp = CapacityMcp::new(Arc::new(service));
        let id = mcp
            .insert_preview(
                "sha-256=:reviewed:".to_owned(),
                PreviewKind::Release {
                    booking_id: "booking".to_owned(),
                },
            )
            .unwrap();
        let confirmation =
            json!({"previewId":id,"contentDigest":"sha-256=:reviewed:","confirm":true});
        assert!(mcp
            .consume_confirmed_preview(&confirmation, "release")
            .is_ok());
        assert!(mcp
            .consume_confirmed_preview(&confirmation, "release")
            .is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
