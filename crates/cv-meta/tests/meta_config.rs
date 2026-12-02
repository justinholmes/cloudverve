#![cfg(feature = "raft")]

use std::{collections::BTreeMap, fs};

use cv_meta::{MemberNode, MetaConfig};
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
struct Settings {
    meta: Option<MetaConfig>,
}

#[test]
fn cv_config_loads_meta_settings_and_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let valid = r#"
[meta]
node_id = 1
listen = "127.0.0.1:0"
data_dir = "meta"
peer_identities = ["node-a"]
cluster_token = "meta-config-test"

[meta.initial_members]
1 = "node-a"

[meta.peers.1]
addr = "node.test:443"
node_id = "node-a"

[meta.tls]
ca = "ca.pem"
cert = "node.pem"
key = "node.key"
"#;
    fs::write(&config, valid).unwrap();
    let settings: Settings = cv_config::load(Some(&config), "CV_META_CONFIG_TEST_").unwrap();
    let meta = settings.meta.unwrap();
    assert_eq!(meta.cluster_token, "meta-config-test");
    assert_eq!(meta.initial_members, BTreeMap::from([(1, "node-a".into())]));
    assert_eq!(
        meta.peers,
        BTreeMap::from([(
            1,
            MemberNode {
                addr: "node.test:443".to_owned(),
                node_id: "node-a".to_owned()
            }
        )])
    );
    assert_eq!(meta.peer_identities, ["node-a".into()].into());
    assert!(meta.admin_identities.is_empty());
    assert_eq!(meta.snapshot_every, 10_000);
    assert_eq!(meta.watch_history, 100_000);
    assert_eq!(meta.watch_compaction_interval_ms, 1_000);
    assert_eq!(meta.heartbeat_interval_ms, 250);
    assert_eq!(meta.rpc_timeout_ms, 5_000);
    assert_eq!(meta.max_rpc_message_bytes, 4 * 1024 * 1024);
    assert_eq!(meta.max_command_bytes, 2 * 1024 * 1024);
    assert_eq!(meta.max_snapshot_bytes, 1024 * 1024 * 1024);
    assert_eq!(meta.snapshot_transfer_ttl_ms, 600_000);
    assert_eq!(meta.shutdown_grace_ms, 5_000);
    assert_eq!(meta.promotion_max_lag, 64);

    for peer_line in [
        "",
        "peer_identities = []",
        r#"peer_identities = ["UPPERCASE"]"#,
    ] {
        fs::write(
            &config,
            valid.replace(r#"peer_identities = ["node-a"]"#, peer_line),
        )
        .unwrap();
        assert!(cv_config::load::<Settings>(Some(&config), "CV_META_CONFIG_TEST_").is_err());
    }
}
