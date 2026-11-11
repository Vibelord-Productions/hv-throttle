//! JSON Schema for `hypervibe.device-grants/1`, inside the lanes2 subset.
//!
//! Every object is strict and every member is required, including empty lists.
//! The decoder also checks canonical UUID grammar, unique and disjoint grant
//! ids, duplicate JSON members, and the aggregate encoded byte bound. Those
//! checks cannot be expressed by this subset.

use serde_json::{Value, json};

use super::{
    DEVICE_CONNECTION_UUID_BYTES, DEVICE_GRANT_LIST_MAX, DEVICE_GRANT_RECORD_SCHEMA,
    DeviceConnectionRef, DeviceConnectionUuid, DeviceGrantId, DeviceGrantRecord,
    DeviceGrantWithheldReason, WithheldDeviceGrant,
};
use crate::ident::{BoundedVec, Token};
use crate::model::WireEnum;
use crate::schema::{WireDocument, WireSchema, enum_schema, object, required, required_schema};

/// The export's file name.
pub const FILE_NAME: &str = "device_grants.schema.json";

fn bounded_enum<E: WireEnum>() -> Value {
    let max = E::ALL
        .iter()
        .map(|word| word.wire().len())
        .max()
        .expect("nonempty wire enum");
    let mut schema = Token::<1>::schema();
    schema["maxLength"] = json!(max);
    schema["x-lanes-max-bytes"] = json!(max);
    schema["enum"] = enum_schema::<E>()["enum"].clone();
    schema
}

impl WireSchema for DeviceGrantId {
    fn schema() -> Value {
        bounded_enum::<Self>()
    }
}

impl WireSchema for DeviceGrantWithheldReason {
    fn schema() -> Value {
        bounded_enum::<Self>()
    }
}

impl WireSchema for DeviceConnectionUuid {
    fn schema() -> Value {
        let mut schema = Token::<DEVICE_CONNECTION_UUID_BYTES>::schema();
        schema["minLength"] = json!(DEVICE_CONNECTION_UUID_BYTES);
        schema["description"] =
            json!("Canonical lowercase UUID; the decoder checks hex groups and hyphen positions.");
        schema
    }
}

impl WireSchema for DeviceConnectionRef {
    fn schema() -> Value {
        object(vec![
            required::<DeviceConnectionUuid>("deployment_id"),
            required::<DeviceConnectionUuid>("organization_id"),
            required::<DeviceConnectionUuid>("connection_id"),
        ])
    }
}

impl WireSchema for WithheldDeviceGrant {
    fn schema() -> Value {
        object(vec![
            required::<DeviceGrantId>("grant"),
            required::<DeviceGrantWithheldReason>("reason"),
        ])
    }
}

impl WireSchema for DeviceGrantRecord {
    fn schema() -> Value {
        let mut version = Token::<{ DEVICE_GRANT_RECORD_SCHEMA.len() }>::schema();
        version["const"] = json!(DEVICE_GRANT_RECORD_SCHEMA);
        object(vec![
            required_schema("schema", version),
            required::<DeviceConnectionRef>("connection"),
            required_schema(
                "revision",
                json!({"type": "integer", "minimum": 1, "maximum": i64::MAX}),
            ),
            required::<BoundedVec<DeviceGrantId, DEVICE_GRANT_LIST_MAX>>("grants"),
            required::<BoundedVec<WithheldDeviceGrant, DEVICE_GRANT_LIST_MAX>>("withheld"),
        ])
    }
}

impl WireDocument for DeviceGrantRecord {
    const NAME: &'static str = "device_grants";
    const TITLE: &'static str = "Device grant record hypervibe.device-grants/1";
}

/// The self-contained schema document, with dialect, file id, and title.
pub fn document() -> Value {
    crate::schema::document::<DeviceGrantRecord>().1
}
