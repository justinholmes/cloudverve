#![cfg(feature = "raft")]

use std::{collections::BTreeMap, fs};

use cv_meta::MetaConfig;
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
struct Settings {
    meta: Option<MetaConfig>,
}

#[test]
fn cv_config_loads_meta_settings_and_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        r#"
[meta]
node_id = 1
listen = "127.0.0.1:0"
data_dir = "meta"

[meta.peers]
1 = "node.test:443"

[meta.tls]
ca = "ca.pem"
cert = "node.pem"
key = "node.key"
"#,
    )
    .unwrap();
    let settings: Settings = cv_config::load(Some(&config), "CV_META_CONFIG_TEST_").unwrap();
    let meta = settings.meta.unwrap();
    assert_eq!(
        meta.peers,
        BTreeMap::from([(1, "node.test:443".to_owned())])
    );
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
}
