mod support;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use cv_net::{
    host::{HostKernel, HostNetwork, KernelState, ProjectIntent},
    kernel::NetError,
    model::{AttachmentKey, DetachVmNetworkRequest, ForwardingAdmission, NodeSession},
    overlay::PathHealth,
};
use support::{policy, stage, topology};

#[derive(Default)]
struct Kernel {
    state: KernelState,
    calls: usize,
    quarantine: usize,
    crash_after_commit: bool,
    remote_down: bool,
    owned_paths: Vec<bool>,
    fail_inventory: bool,
    health: PathHealth,
}

struct Fixture {
    path: PathBuf,
    kernel: Arc<Mutex<Kernel>>,
    boot: String,
}

impl HostKernel for Fixture {
    fn boot_id(&self) -> Result<String, NetError> {
        Ok(self.boot.clone())
    }

    fn install_base(&mut self, _: &[(String, u32)]) -> Result<(), NetError> {
        Ok(())
    }

    fn mark_unready(&mut self) {
        self.kernel
            .lock()
            .unwrap()
            .health
            .set("test-project", false);
    }

    fn fence_unjournaled(&mut self) -> Result<bool, NetError> {
        let mut kernel = self.kernel.lock().unwrap();
        if kernel.fail_inventory {
            return Err(NetError::Kernel("inventory unavailable".into()));
        }
        kernel.owned_paths.fill(false);
        Ok(!kernel.owned_paths.is_empty())
    }

    fn quarantine(&mut self, _: &str, _: u32) -> Result<(), NetError> {
        let mut kernel = self.kernel.lock().unwrap();
        kernel.state = KernelState::default();
        kernel.quarantine += 1;
        Ok(())
    }

    fn withdraw(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        let remote_down = self.kernel.lock().unwrap().remote_down;
        if remote_down {
            let mut kernel = self.kernel.lock().unwrap();
            for attachment in &intent.withdrawals {
                kernel.state.staged.remove(&attachment.key);
                kernel.state.active.remove(&attachment.key);
            }
            return Ok(());
        }
        self.reconcile(intent)
    }

    fn reconcile(&mut self, intent: &ProjectIntent<'_>) -> Result<(), NetError> {
        // Fail the test if an effect runs before the pending journal is durable.
        let bytes = std::fs::read(&self.path).unwrap();
        let durable: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let record = &durable["projects"][intent.project];
        assert_eq!(record["pending"], true);
        for withdrawn in &intent.withdrawals {
            assert!(record["attachments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| {
                    entry["key"]["id"] == withdrawn.key.id.to_string()
                        && entry["intent"].is_null()
                        && entry["proof"].is_null()
                }));
        }
        if let Some(check) = intent.activation_guard {
            check()?;
        }
        let mut kernel = self.kernel.lock().unwrap();
        kernel.calls += 1;
        if kernel.remote_down {
            return Err(NetError::Kernel("remote path unavailable".into()));
        }
        kernel.state = KernelState {
            path_ready: intent.topology.is_some(),
            local_ready: intent.topology.is_some(),
            services_ready: intent.topology.is_some(),
            staged: intent
                .attachments
                .iter()
                .map(|request| request.attachment.key)
                .collect(),
            active: intent
                .attachments
                .iter()
                .filter(|request| request.admission.is_some())
                .map(|request| request.attachment.key)
                .collect(),
            policy: intent
                .policy
                .map(|policy| (policy.generation, policy.digest().unwrap())),
            ..KernelState::default()
        };
        if std::mem::take(&mut kernel.crash_after_commit) {
            return Err(NetError::Kernel("interrupted after kernel commit".into()));
        }
        Ok(())
    }

    fn inspect(&self, _: &ProjectIntent<'_>) -> Result<KernelState, NetError> {
        Ok(self.kernel.lock().unwrap().state.clone())
    }

    fn withdrawn(&self, _: &str, _: u32, key: AttachmentKey) -> Result<bool, NetError> {
        let kernel = self.kernel.lock().unwrap();
        Ok(!kernel.state.staged.contains(&key) && !kernel.state.active.contains(&key))
    }
}

#[test]
fn missing_journal_fences_all_owned_paths_and_marks_host_unready() {
    journal_failure_fences_owned_paths(None);
}

#[test]
fn corrupt_journal_fences_all_owned_paths_and_marks_host_unready() {
    journal_failure_fences_owned_paths(Some(b"{invalid json"));
}

fn journal_failure_fences_owned_paths(data: Option<&[u8]>) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("network.json");
    if let Some(data) = data {
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(data)
            .unwrap();
    }
    let kernel = Arc::new(Mutex::new(Kernel {
        owned_paths: vec![true, true],
        ..Kernel::default()
    }));
    let result = HostNetwork::open(
        "compute-a",
        dir.path(),
        Box::new(Fixture {
            path: path.clone(),
            kernel: kernel.clone(),
            boot: "boot-one".into(),
        }),
    );
    assert!(matches!(result, Err(NetError::Journal(_))));
    let state = kernel.lock().unwrap();
    assert_eq!(state.owned_paths, [false, false]);
    assert!(!state.health.ready());
    assert_eq!(state.calls, 0);
    assert_eq!(std::fs::read(path).ok().as_deref(), data);
}

#[test]
fn abandoned_versioned_lock_can_initialize_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("network.json");
    let kernel = Arc::new(Mutex::new(Kernel {
        fail_inventory: true,
        ..Kernel::default()
    }));
    let open = || {
        HostNetwork::open(
            "compute-a",
            dir.path(),
            Box::new(Fixture {
                path: path.clone(),
                kernel: kernel.clone(),
                boot: "boot-one".into(),
            }),
        )
    };
    assert!(matches!(open(), Err(NetError::Kernel(_))));
    assert_eq!(
        std::fs::read(dir.path().join("network.lock")).unwrap(),
        b"cloudverve-network-lock v1\n"
    );
    assert!(!path.exists());
    assert!(!dir.path().join("network.initialized").exists());

    kernel.lock().unwrap().fail_inventory = false;
    drop(open().unwrap());
    assert!(path.is_file());

    // A completed initialization survives loss of the journal even with no
    // remaining links, unlike the abandoned lock above.
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(open(), Err(NetError::Journal(_))));
    assert!(!kernel.lock().unwrap().health.ready());
}

#[test]
fn ambiguous_legacy_lock_fails_closed_on_every_retry() {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("network.json");
    let lock_path = dir.path().join("network.lock");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    let kernel: Arc<Mutex<Kernel>> = Default::default();

    for _ in 0..2 {
        let result = HostNetwork::open(
            "compute-a",
            dir.path(),
            Box::new(Fixture {
                path: journal_path.clone(),
                kernel: kernel.clone(),
                boot: "boot-one".into(),
            }),
        );
        assert!(matches!(result, Err(NetError::UnversionedJournalLock)));
        assert!(!kernel.lock().unwrap().health.ready());
        assert!(!journal_path.exists());
        assert!(!dir.path().join("network.initialized").exists());
        assert!(std::fs::read(&lock_path).unwrap().is_empty());
    }
}

#[test]
fn journal_checks_tombstones_before_returning_replay() {
    let dir = tempfile::tempdir().unwrap();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let topology = topology();
    let open = |boot: &str| {
        HostNetwork::open(
            &topology.target.node,
            dir.path(),
            Box::new(Fixture {
                boot: boot.into(),
                path: dir.path().join("network.json"),
                kernel: kernel.clone(),
            }),
        )
        .unwrap()
    };
    let mut host = open("boot-one");
    assert!(host.ensure(&topology).unwrap().path_ready);
    let mut conflicting = topology.clone();
    conflicting.mtu -= 1;
    assert!(matches!(
        host.ensure(&conflicting),
        Err(NetError::Conflict(_))
    ));
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let stage = stage(&topology, &policy);
    assert_eq!(
        host.attach(&stage).unwrap().staged_attachments,
        [stage.attachment.key]
    );

    let mut active = stage.clone();
    active.attachment.intent_revision += 1;
    active.admission = Some(ForwardingAdmission {
        project: stage.project.clone(),
        attachment: stage.attachment.key,
        session: topology.target.clone(),
        intent_revision: active.attachment.intent_revision,
        topology_revision: stage.topology_revision,
        policy_generation: stage.policy_generation,
        policy_digest: stage.policy_digest,
    });
    kernel.lock().unwrap().crash_after_commit = true;
    assert!(host.attach(&active).is_err());
    drop(host);

    let mut host = open("boot-one");
    assert_eq!(kernel.lock().unwrap().quarantine, 0);
    assert_eq!(
        host.describe(&topology.project).unwrap().active_attachments,
        [stage.attachment.key]
    );
    let detach = DetachVmNetworkRequest {
        project: stage.project.clone(),
        attachment: stage.attachment.key,
        intent_revision: active.attachment.intent_revision + 1,
    };
    kernel.lock().unwrap().crash_after_commit = true;
    assert!(host.detach(&detach).is_err());
    assert!(host.withdrawal(&detach).unwrap().is_none());
    drop(host);

    let mut host = open("boot-one");
    let proof = host.detach(&detach).unwrap();
    let calls = kernel.lock().unwrap().calls;
    assert_eq!(host.detach(&detach).unwrap(), proof);
    assert!(matches!(host.attach(&active), Err(NetError::Stale(_))));
    assert_eq!(kernel.lock().unwrap().calls, calls);
    drop(host);

    let mut host = open("boot-two");
    assert!(matches!(host.attach(&stage), Err(NetError::Stale(_))));
    assert_eq!(host.detach(&detach).unwrap(), proof);
}

#[test]
fn activation_requires_current_staging_and_does_not_survive_reboot() {
    let dir = tempfile::tempdir().unwrap();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let mut topology = topology();
    let node = topology.target.node.clone();
    let open = |boot: &str| {
        HostNetwork::open(
            &node,
            dir.path(),
            Box::new(Fixture {
                boot: boot.into(),
                path: dir.path().join("network.json"),
                kernel: kernel.clone(),
            }),
        )
        .unwrap()
    };
    let mut host = open("boot-one");
    host.ensure(&topology).unwrap();
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let stage = stage(&topology, &policy);
    host.attach(&stage).unwrap();
    let previous = topology.target.clone();
    topology.target = NodeSession {
        generation: 8,
        ..previous.clone()
    };
    topology.endpoints[0].session = topology.target.clone();
    host.ensure(&topology).unwrap();
    let mut activate = stage.clone();
    activate.attachment.intent_revision += 1;
    activate.admission = Some(ForwardingAdmission {
        project: stage.project.clone(),
        attachment: stage.attachment.key,
        session: topology.target.clone(),
        intent_revision: activate.attachment.intent_revision,
        topology_revision: stage.topology_revision,
        policy_generation: stage.policy_generation,
        policy_digest: stage.policy_digest,
    });
    assert!(matches!(host.attach(&activate), Err(NetError::Stale(_))));
    let mut restage = stage;
    restage.attachment.intent_revision += 1;
    host.attach(&restage).unwrap();
    activate.attachment.intent_revision += 1;
    activate.admission.as_mut().unwrap().intent_revision += 1;
    assert_eq!(
        host.attach(&activate).unwrap().active_attachments,
        [activate.attachment.key]
    );
    drop(host);

    let mut host = open("boot-two");
    assert!(matches!(host.attach(&activate), Err(NetError::Stale(_))));
    topology.target.generation += 1;
    topology.endpoints[0].session = topology.target.clone();
    assert!(host
        .ensure(&topology)
        .unwrap()
        .active_attachments
        .is_empty());
}

#[test]
fn higher_stage_needs_its_own_durable_receipt_and_withdrawal_checks_topology() {
    let dir = tempfile::tempdir().unwrap();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let mut topology = topology();
    let mut host = HostNetwork::open(
        &topology.target.node,
        dir.path(),
        Box::new(Fixture {
            boot: "boot-one".into(),
            path: dir.path().join("network.json"),
            kernel: kernel.clone(),
        }),
    )
    .unwrap();
    host.ensure(&topology).unwrap();
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let staged = stage(&topology, &policy);
    host.attach(&staged).unwrap();
    host.check_attach_receipt(&staged).unwrap();

    let mut higher = staged.clone();
    higher.attachment.intent_revision += 1;
    host.check_attach(&higher).unwrap();
    assert!(host.check_attach_receipt(&higher).is_err());
    host.attach(&higher).unwrap();
    host.check_attach_receipt(&higher).unwrap();
    assert!(host.check_attach_receipt(&staged).is_err());

    topology.revision += 1;
    topology.attachments[0].intent_revision = higher.attachment.intent_revision + 5;
    host.ensure(&topology).unwrap();
    let mut detach = DetachVmNetworkRequest {
        project: topology.project.clone(),
        attachment: higher.attachment.key,
        intent_revision: topology.attachments[0].intent_revision,
    };
    assert!(matches!(host.detach(&detach), Err(NetError::Stale(_))));
    assert!(kernel
        .lock()
        .unwrap()
        .state
        .staged
        .contains(&detach.attachment));
    detach.intent_revision += 1;
    assert_eq!(
        host.detach(&detach).unwrap().intent_revision,
        detach.intent_revision
    );
}

#[test]
fn restart_checks_committed_intent_and_quarantine_discards_old_admission() {
    use cv_net::host::CommittedProject;

    let dir = tempfile::tempdir().unwrap();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let mut topology = topology();
    let open = |node: &str| {
        HostNetwork::open(
            node,
            dir.path(),
            Box::new(Fixture {
                boot: "boot-one".into(),
                path: dir.path().join("network.json"),
                kernel: kernel.clone(),
            }),
        )
        .unwrap()
    };
    let mut host = open(&topology.target.node);
    host.ensure(&topology).unwrap();
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let staged = stage(&topology, &policy);
    host.attach(&staged).unwrap();
    let activate = |mut staged: cv_net::model::AttachVmNetworkRequest, session: &NodeSession| {
        staged.attachment.intent_revision += 1;
        staged.admission = Some(ForwardingAdmission {
            project: staged.project.clone(),
            attachment: staged.attachment.key,
            session: session.clone(),
            intent_revision: staged.attachment.intent_revision,
            topology_revision: staged.topology_revision,
            policy_generation: staged.policy_generation,
            policy_digest: staged.policy_digest,
        });
        staged
    };
    let old = activate(staged.clone(), &topology.target);
    host.attach(&old).unwrap();
    drop(host);

    let mut host = open(&topology.target.node);
    assert!(host.needs_confirmation(&topology.project));
    let mut committed = CommittedProject {
        topology: topology.clone(),
        policy: Some(policy.clone()),
        admissions: old.admission.clone().into_iter().collect(),
    };
    host.confirm_committed(&topology.project, &committed)
        .unwrap();
    assert!(!host.needs_confirmation(&topology.project));
    drop(host);

    let mut host = open(&topology.target.node);
    committed.admissions.clear();
    assert!(matches!(
        host.confirm_committed(&topology.project, &committed),
        Err(NetError::Stale(_))
    ));
    assert!(kernel.lock().unwrap().state.active.is_empty());
    drop(host);

    let mut host = open(&topology.target.node);
    topology.target.generation += 1;
    topology.endpoints[0].session = topology.target.clone();
    topology.revision += 1;
    assert!(host
        .ensure(&topology)
        .unwrap()
        .active_attachments
        .is_empty());
    assert!(matches!(host.attach(&old), Err(NetError::Stale(_))));
    let mut restaged = stage(&topology, &policy);
    restaged.attachment.intent_revision = old.attachment.intent_revision + 1;
    host.attach(&restaged).unwrap();
    assert_eq!(
        host.attach(&activate(restaged, &topology.target))
            .unwrap()
            .active_attachments,
        [old.attachment.key]
    );
}

#[test]
fn numeric_and_reserved_endpoints_are_not_canonical() {
    let dir = tempfile::tempdir().unwrap();
    let mut topology = topology();
    let mut host = HostNetwork::open(
        &topology.target.node,
        dir.path(),
        Box::new(Fixture {
            boot: "boot-one".into(),
            path: dir.path().join("network.json"),
            kernel: Default::default(),
        }),
    )
    .unwrap();
    let address = "192.0.2.11".parse().unwrap();
    topology
        .endpoint_ingress_paths
        .insert(address, "fabric0".into());
    let mut endpoint = topology.endpoints[0].clone();
    endpoint.ip = address;
    endpoint.gateway_mac[4] += 1;
    topology.endpoints.push(endpoint);
    for label in [
        "1234",
        "cloudverve-fabric",
        "cloudverve-meta",
        "cloudverve-command",
    ] {
        topology.endpoints[1].session.node = label.into();
        assert!(matches!(
            host.ensure(&topology),
            Err(NetError::InvalidArgument(_))
        ));
    }
    topology.endpoints[1].session.node = "compute-b".into();
    host.ensure(&topology).unwrap();
}

#[test]
fn withdrawal_is_durable_when_remote_reconciliation_fails() {
    let dir = tempfile::tempdir().unwrap();
    let topology = topology();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let mut host = HostNetwork::open(
        &topology.target.node,
        dir.path(),
        Box::new(Fixture {
            boot: "boot-one".into(),
            path: dir.path().join("network.json"),
            kernel: kernel.clone(),
        }),
    )
    .unwrap();
    host.ensure(&topology).unwrap();
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let stage = stage(&topology, &policy);
    host.attach(&stage).unwrap();
    kernel.lock().unwrap().remote_down = true;
    let request = DetachVmNetworkRequest {
        project: topology.project.clone(),
        attachment: stage.attachment.key,
        intent_revision: stage.attachment.intent_revision + 1,
    };
    let proof = host.detach(&request).unwrap();
    assert_eq!(host.withdrawal(&request).unwrap(), Some(proof));
    assert!(kernel.lock().unwrap().state.staged.is_empty());
}

#[test]
fn revoked_guard_after_journal_sync_prevents_the_kernel_effect() {
    let dir = tempfile::tempdir().unwrap();
    let topology = topology();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let path = dir.path().join("network.json");
    let mut host = HostNetwork::open(
        &topology.target.node,
        dir.path(),
        Box::new(Fixture {
            boot: "boot-one".into(),
            path: path.clone(),
            kernel: kernel.clone(),
        }),
    )
    .unwrap();
    let guard = || {
        let journal: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(journal["projects"][&topology.project]["pending"], true);
        Err(NetError::Kernel("authorization fence changed".into()))
    };
    assert!(host.ensure_authorized(&topology, &guard).is_err());
    assert_eq!(kernel.lock().unwrap().calls, 0);
    host.ensure(&topology).unwrap();
}

#[test]
fn pending_activation_cannot_reopen_a_quarantined_tap() {
    let dir = tempfile::tempdir().unwrap();
    let topology = topology();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let mut host = HostNetwork::open(
        &topology.target.node,
        dir.path(),
        Box::new(Fixture {
            boot: "boot-one".into(),
            path: dir.path().join("network.json"),
            kernel: kernel.clone(),
        }),
    )
    .unwrap();
    host.ensure(&topology).unwrap();
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let stage = stage(&topology, &policy);
    host.attach(&stage).unwrap();
    let mut active = stage.clone();
    active.attachment.intent_revision += 1;
    active.admission = Some(ForwardingAdmission {
        project: topology.project.clone(),
        attachment: stage.attachment.key,
        session: topology.target.clone(),
        intent_revision: active.attachment.intent_revision,
        topology_revision: topology.revision,
        policy_generation: policy.generation,
        policy_digest: policy.digest().unwrap(),
    });
    let revoke = || {
        Err(NetError::Kernel(
            "authorization interrupted after journal sync".into(),
        ))
    };
    assert!(host.attach_authorized(&active, &revoke).is_err());
    // Lose the verified staged gate, while the pending activation is durable.
    kernel.lock().unwrap().state = KernelState::default();
    let calls = kernel.lock().unwrap().calls;
    assert!(matches!(host.attach(&active), Err(NetError::Stale(_))));
    assert_eq!(kernel.lock().unwrap().calls, calls);
    host.ensure(&topology).unwrap();
    assert!(host.attach(&active).is_err());

    let mut fresh = stage;
    fresh.attachment.intent_revision = active.attachment.intent_revision + 1;
    host.attach(&fresh).unwrap();
    active.attachment.intent_revision = fresh.attachment.intent_revision + 1;
    active.admission.as_mut().unwrap().intent_revision = active.attachment.intent_revision;
    assert_eq!(
        host.attach(&active).unwrap().active_attachments,
        [active.attachment.key]
    );
}

#[test]
fn topology_authority_cannot_recover_pending_firewall_and_restart_checks_installed_generation() {
    use cv_net::host::CommittedProject;

    let dir = tempfile::tempdir().unwrap();
    let mut topology = topology();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let open = |topology: &cv_net::model::ProjectSnapshot| {
        HostNetwork::open(
            &topology.target.node,
            dir.path(),
            Box::new(Fixture {
                boot: "boot-one".into(),
                path: dir.path().join("network.json"),
                kernel: kernel.clone(),
            }),
        )
        .unwrap()
    };

    let mut host = open(&topology);
    host.ensure(&topology).unwrap();
    let installed = policy(&topology);
    let mut pending = installed.clone();
    pending.generation += 1;
    host.apply_policy(&installed).unwrap();
    let revoked = || {
        Err(NetError::Kernel(
            "firewall authorization changed after journal sync".into(),
        ))
    };
    assert!(host.apply_policy_authorized(&pending, &revoked).is_err());

    topology.revision += 1;
    let observed = host.ensure(&topology).unwrap();
    assert_eq!(observed.policy.unwrap().generation, installed.generation);
    assert_eq!(
        kernel.lock().unwrap().state.policy,
        Some((installed.generation, installed.digest().unwrap()))
    );
    drop(host);

    let committed = |policy| CommittedProject {
        topology: topology.clone(),
        policy: Some(policy),
        admissions: Vec::new(),
    };
    let mut host = open(&topology);
    let mut mismatched_kernel = kernel.lock().unwrap().state.clone();
    host.confirm_committed(&topology.project, &committed(installed.clone()))
        .unwrap();
    assert_eq!(
        host.describe(&topology.project)
            .unwrap()
            .policy
            .unwrap()
            .generation,
        installed.generation
    );
    drop(host);

    let mut host = open(&topology);
    assert!(host
        .confirm_committed(&topology.project, &committed(pending.clone()))
        .is_err());
    assert!(host.needs_confirmation(&topology.project));

    // Even a kernel reporting the controller's desired policy must match the
    // last installed journal receipt before restart confirmation succeeds.
    mismatched_kernel.policy = Some((pending.generation, pending.digest().unwrap()));
    kernel.lock().unwrap().state = mismatched_kernel;
    assert!(host
        .confirm_committed(&topology.project, &committed(pending.clone()))
        .is_err());
    assert!(host.needs_confirmation(&topology.project));
    assert_eq!(
        host.apply_policy(&pending).unwrap().generation,
        pending.generation
    );
    host.confirm_committed(&topology.project, &committed(pending))
        .unwrap();
}

#[test]
fn firewall_authority_cannot_realize_pending_topology_stage_or_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    let topology = topology();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let open = || {
        HostNetwork::open(
            &topology.target.node,
            dir.path(),
            Box::new(Fixture {
                boot: "boot-one".into(),
                path: dir.path().join("network.json"),
                kernel: kernel.clone(),
            }),
        )
        .unwrap()
    };
    let revoked = || Err(NetError::Kernel("originating grant was revoked".into()));
    let mut host = open();
    let policy = policy(&topology);
    assert!(host.ensure_authorized(&topology, &revoked).is_err());
    drop(host);
    let mut host = open();
    assert!(host.apply_policy(&policy).is_err());
    assert_eq!(kernel.lock().unwrap().calls, 0);
    host.ensure(&topology).unwrap();
    host.apply_policy(&policy).unwrap();

    let stage = stage(&topology, &policy);
    let mut newer = policy.clone();
    newer.generation += 1;
    assert!(host.attach_authorized(&stage, &revoked).is_err());
    assert!(host.apply_policy(&newer).is_err());
    assert!(!kernel
        .lock()
        .unwrap()
        .state
        .staged
        .contains(&stage.attachment.key));
    host.attach(&stage).unwrap();

    let detach = DetachVmNetworkRequest {
        project: topology.project.clone(),
        attachment: stage.attachment.key,
        intent_revision: stage.attachment.intent_revision + 1,
    };
    assert!(host.detach_authorized(&detach, &revoked).is_err());
    let calls = kernel.lock().unwrap().calls;
    assert!(host.apply_policy(&newer).is_err());
    assert_eq!(kernel.lock().unwrap().calls, calls);
    assert!(kernel
        .lock()
        .unwrap()
        .state
        .staged
        .contains(&stage.attachment.key));
    assert_eq!(host.detach(&detach).unwrap().attachment, detach.attachment);
    assert_eq!(
        host.apply_policy(&newer).unwrap().generation,
        newer.generation
    );
}

#[test]
fn activation_requires_the_exact_committed_admission_at_the_gate() {
    use cv_net::host::CommittedProject;
    use std::cell::Cell;

    let dir = tempfile::tempdir().unwrap();
    let topology = topology();
    let kernel: Arc<Mutex<Kernel>> = Default::default();
    let mut host = HostNetwork::open(
        &topology.target.node,
        dir.path(),
        Box::new(Fixture {
            boot: "boot-one".into(),
            path: dir.path().join("network.json"),
            kernel: kernel.clone(),
        }),
    )
    .unwrap();
    host.ensure(&topology).unwrap();
    let policy = policy(&topology);
    host.apply_policy(&policy).unwrap();
    let mut activation = stage(&topology, &policy);
    host.attach(&activation).unwrap();
    activation.attachment.intent_revision += 1;
    let exact = ForwardingAdmission {
        project: topology.project.clone(),
        attachment: activation.attachment.key,
        session: topology.target.clone(),
        intent_revision: activation.attachment.intent_revision,
        topology_revision: activation.topology_revision,
        policy_generation: activation.policy_generation,
        policy_digest: activation.policy_digest,
    };
    activation.admission = Some(exact.clone());
    let mut committed = CommittedProject {
        topology,
        policy: Some(policy),
        admissions: vec![],
    };
    assert!(!committed.permits_activation(&activation).unwrap());
    let mut stale = exact.clone();
    stale.intent_revision -= 1;
    committed.admissions = vec![stale];
    assert!(!committed.permits_activation(&activation).unwrap());
    let mut altered = exact.clone();
    altered.policy_digest[0] ^= 1;
    committed.admissions = vec![altered];
    assert!(!committed.permits_activation(&activation).unwrap());
    committed.admissions = vec![exact];
    assert!(committed.permits_activation(&activation).unwrap());
    let checks = Cell::new(0);
    let loses_admission = || {
        checks.set(checks.get() + 1);
        if checks.get() == 1 && committed.permits_activation(&activation)? {
            Ok(())
        } else {
            Err(NetError::Stale(
                "controller withdrew admission at the gate".into(),
            ))
        }
    };
    assert!(host
        .attach_authorized(&activation, &loses_admission)
        .is_err());
    assert_eq!(checks.get(), 2);
    assert!(kernel.lock().unwrap().state.active.is_empty());
    assert_eq!(
        host.attach_authorized(&activation, &|| {
            assert!(committed.permits_activation(&activation)?);
            Ok(())
        })
        .unwrap()
        .active_attachments,
        [activation.attachment.key]
    );
}
