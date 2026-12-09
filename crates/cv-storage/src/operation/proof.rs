//! Proofs can retain only the fields used by storage reconciliation.

use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::{
    fabric::{DrbdObservation, StorageObservation, StorageReceipt},
    fence::{EndpointExclusion, WriterFenceEvidence},
    model::{ServingPrimary, SnapshotCopy},
    snapshot::CaptureReceipt,
};

pub(super) fn serialize<S: Serializer>(proof: &Value, serializer: S) -> Result<S::Ok, S::Error> {
    if !valid_proof(proof) {
        return Err(serde::ser::Error::custom("invalid storage receipt proof"));
    }
    proof.serialize(serializer)
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
    let proof = Value::deserialize(deserializer)?;
    if !valid_proof(&proof) {
        return Err(serde::de::Error::custom("invalid storage receipt proof"));
    }
    Ok(proof)
}

fn valid_proof(proof: &Value) -> bool {
    if proof.get("observation").is_some() {
        return typed::<StorageReceipt>(proof)
            .is_some_and(|receipt| matches!(receipt.observation, StorageObservation::Drbd(_)));
    }
    proof.as_object().is_some_and(|fields| {
        fields.iter().all(|(name, value)| match name.as_str() {
            "verified"
            | "object_absent"
            | "unlock_failed"
            | "resumed"
            | "barrier_invalidated_and_resumed"
            | "durable"
            | "access_closed"
            | "non_serving"
            | "peer_disconnected"
            | "reconnect_blocked_durably"
            | "storage_membership_unchanged"
            | "storage_quorum"
            | "last_member_quorum_excluded" => value.is_boolean(),
            "bytes" | "fenced_epoch" | "revoked_through" => value.is_u64(),
            "candidate" => typed::<Option<DrbdObservation>>(value).is_some(),
            "observations" => value.as_array().is_some_and(|receipts| {
                receipts.iter().all(|receipt| {
                    typed::<StorageReceipt>(receipt).is_some_and(|receipt| {
                        matches!(
                            receipt.observation,
                            StorageObservation::OwnedBacking(_)
                                | StorageObservation::GrowHealthy
                                | StorageObservation::DrbdGeometry(_)
                                | StorageObservation::GuestGeometry { .. }
                                | StorageObservation::Drbd(_)
                                | StorageObservation::Exported { .. }
                                | StorageObservation::Mapped(_)
                                | StorageObservation::LimitsApplied(_)
                                | StorageObservation::VmDeviceReady { .. }
                        )
                    })
                })
            }),
            "retired_consumer" => typed::<StorageObservation>(value).is_some_and(|observation| {
                matches!(observation, StorageObservation::DrbdWriterRetired { .. })
            }),
            "kernel" => typed::<Vec<EndpointExclusion>>(value).is_some(),
            "outgoing_kernel" => typed::<Option<DrbdObservation>>(value).is_some(),
            "writer_fence" => typed::<Option<WriterFenceEvidence>>(value).is_some(),
            "takeover_primary" => typed::<Option<ServingPrimary>>(value).is_some(),
            "capture" => typed::<CaptureReceipt>(value).is_some(),
            "source" => typed::<SnapshotCopy>(value).is_some(),
            _ => false,
        })
    })
}

fn typed<T: DeserializeOwned + Serialize>(value: &Value) -> Option<T> {
    let parsed: T = serde_json::from_value(value.clone()).ok()?;
    let encoded = serde_json::to_value(&parsed).ok()?;
    // Permit omitted defaults while rejecting extra fields even inside types
    // whose wire decoders ignore them.
    matches_encoding(value, &encoded).then_some(parsed)
}

fn matches_encoding(value: &Value, encoded: &Value) -> bool {
    match (value, encoded) {
        (Value::Object(fields), Value::Object(encoded)) => fields.iter().all(|(key, value)| {
            encoded
                .get(key)
                .is_some_and(|encoded| matches_encoding(value, encoded))
        }),
        (Value::Array(values), Value::Array(encoded)) => {
            values.len() == encoded.len()
                && values
                    .iter()
                    .zip(encoded)
                    .all(|(value, encoded)| matches_encoding(value, encoded))
        }
        _ => value == encoded,
    }
}
