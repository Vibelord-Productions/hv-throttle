//! The task list's schema export (VIBE-3861 section 6): the JSON Schema of
//! [`TasksPage`] and its [`TaskSummary`], built with the shared helpers and
//! exported to `crates/hv-contracts/schema/work-tasks/` (bless with
//! `HV_SCHEMA_BLESS=1` or `HV_SCHEMA_OUT=<dir>` in a managed job, never by
//! hand; `tests/work_tasks_schema.rs` regenerates and compares the export).
//!
//! It states the shape, the bounds and the one closed stage set,
//! [`TaskStageKey`], so an exporter, a loader and a client check the same
//! stage table (its four written stages and the two planned keys) before a
//! page reaches a frontend, and a Project id's
//! canonical UUIDv7 form.
//!
//! The schema is the stricter side in one place: it refuses `null` for
//! `stage`, `open_commission` and `next`, which the decoder reads as absent
//! (serde's default on an `Option`). The encoder never writes `null`, so no
//! page Work serves fails the schema; a later wire revision may move those
//! members to `present` (integration's read, 28 Nov 2026).

use serde_json::{Value, json};

use super::{
    CommissionId, PROJECT_ID_PREFIX, ProjectId, RunAttemptEnding, TASKS_PAGE_MAX, TaskStageKey,
    TaskSummary, TasksPage,
};
use crate::ident::{BoundedVec, ID_MAX_BYTES, Id, ShortText};
use crate::schema::{
    ALPHABET_TOKEN, WireDocument, WireSchema, document, enum_schema, object, optional,
    optional_schema, required,
};

/// The export's folder under `schema/`, and under `HV_SCHEMA_OUT`.
pub const EXPORT_DIR: &str = "work-tasks";

/// A Project id: `project-` and a canonical lowercase hyphenated UUIDv7
/// (version nibble `7`, variant `8`, `9`, `a` or `b`), as
/// [`ProjectId::new`] checks it (rocket-review's F1, 28 Nov 2026).
const PROJECT_ID_PATTERN: &str =
    "^project-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$";

/// The bytes of a Project id: the prefix and a 36-byte UUID.
const PROJECT_ID_BYTES: usize = PROJECT_ID_PREFIX.len() + 36;

impl WireSchema for TaskStageKey {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for ProjectId {
    fn schema() -> Value {
        const _: () = assert!(PROJECT_ID_BYTES <= ID_MAX_BYTES);
        json!({
            "type": "string",
            "minLength": PROJECT_ID_BYTES,
            "maxLength": PROJECT_ID_BYTES,
            "x-lanes-max-bytes": PROJECT_ID_BYTES,
            "x-lanes-alphabet": ALPHABET_TOKEN,
            "pattern": PROJECT_ID_PATTERN
        })
    }
}

impl WireSchema for TaskSummary {
    fn schema() -> Value {
        object(vec![
            required::<Id>("task"),
            required::<Id>("scope"),
            required::<u64>("revision"),
            optional::<TaskStageKey>("stage"),
            required::<ShortText>("outcome"),
            optional::<CommissionId>("open_commission"),
            optional::<ProjectId>("project"),
            optional_schema("last_run", enum_schema::<RunAttemptEnding>()),
        ])
    }
}

impl WireSchema for TasksPage {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<TaskSummary, TASKS_PAGE_MAX>>("tasks"),
            optional::<Id>("next"),
            required::<bool>("complete"),
            optional_schema("read_at_unix_ms", u64::schema()),
        ])
    }
}

impl WireDocument for TasksPage {
    const NAME: &'static str = "tasks_page";
    const TITLE: &'static str = "Work task list page (WorkPort::tasks)";
}

/// The one self-contained schema document of the page.
pub fn documents() -> Vec<(String, Value)> {
    vec![document::<TasksPage>()]
}
