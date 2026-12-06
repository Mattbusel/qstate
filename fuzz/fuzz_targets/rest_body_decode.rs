//! Request bodies qstate-node accepts, on arbitrary bytes.
//!
//! - `PUT /api/v1/config`: a JSON merge patch over the live configuration (`LabConfig::patched`),
//!   then `validate`. Never panics; a patched configuration is a fixed point of the empty patch.
//! - `POST /api/v1/workload/start` (`StartReq`) and upload lines (`WorkItem`): stable serde forms.
//! - The internal node-to-node API (port 9000) messages in `wire`, including the ones that carry
//!   custody shares as hex: deserialization never panics.
//! - `SecretHex`, the branch-free decoder for secret hex on the internal wire, must agree exactly
//!   with the reference (public, branching) decoder `qstate::hash::from_hex` on every input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate_node::LabConfig;
use qstate_node::secret_hex::SecretHex;
use qstate_node::wire;
use qstate_node::workload::{StartReq, WorkItem};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn stable<T: Serialize + DeserializeOwned>(data: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<T>(data) {
        let text = serde_json::to_string(&v).expect("serializes");
        let again: T = serde_json::from_str(&text).expect("own output deserializes");
        assert_eq!(serde_json::to_string(&again).expect("serializes"), text);
    }
}

fn decodes<T: DeserializeOwned>(data: &[u8]) {
    let _ = serde_json::from_slice::<T>(data);
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else { return };
    match selector % 8 {
        0 => {
            if let Ok(patch) = serde_json::from_slice::<serde_json::Value>(rest)
                && let Ok(cfg) = LabConfig::default().patched(patch)
            {
                let _ = cfg.validate();
                let _ = cfg.structural_change(&LabConfig::default());
                let same = cfg.patched(serde_json::json!({})).expect("the empty patch applies");
                assert_eq!(same, cfg, "the empty merge patch changed the configuration");
            }
        }
        1 => stable::<StartReq>(rest),
        2 => {
            if let Ok(item) = serde_json::from_slice::<WorkItem>(rest) {
                let back: WorkItem = serde_json::from_str(&serde_json::to_string(&item).expect("serializes"))
                    .expect("own output deserializes");
                assert_eq!(back, item);
            }
        }
        3 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                let h: SecretHex = serde_json::from_value(serde_json::Value::String(text.to_string()))
                    .expect("any string is SecretHex");
                let ours = h.decode().ok().map(|z| z.to_vec());
                assert_eq!(ours, qstate::hash::from_hex(text), "SecretHex disagrees with the reference hex decoder");
                if let Some(bytes) = &ours {
                    let again: SecretHex =
                        serde_json::from_value(serde_json::to_value(SecretHex::encode(bytes)).unwrap())
                            .expect("own output deserializes");
                    assert_eq!(again.decode().ok().map(|z| z.to_vec()).as_ref(), Some(bytes));
                }
            }
        }
        4 => {
            decodes::<wire::RegisterReq>(rest);
            decodes::<wire::SetupReq>(rest);
            decodes::<wire::AnnounceReq>(rest);
            decodes::<wire::LatencyReq>(rest);
        }
        5 => {
            decodes::<wire::DealReq>(rest);
            decodes::<wire::CustodyShareMsg>(rest);
            decodes::<wire::FinalizeReq>(rest);
            decodes::<wire::RefreshReq>(rest);
            decodes::<wire::RefreshContribMsg>(rest);
        }
        6 => {
            decodes::<wire::SignReq>(rest);
            decodes::<wire::ControlReq>(rest);
            decodes::<wire::CustodyDropReq>(rest);
            decodes::<wire::RotateCommitReq>(rest);
            decodes::<wire::CompromiseReq>(rest);
        }
        _ => {
            decodes::<wire::RecoverBeginReq>(rest);
            decodes::<wire::RecoverHelpReq>(rest);
            decodes::<wire::RecoveryShareMsg>(rest);
        }
    }
});
