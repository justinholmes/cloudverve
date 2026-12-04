mod common;

use common::*;
use cv_node_inventory::storage::{MeasuredIo, PoolUsage, ThinPoolUsage};
use cv_registry::Role;
use cv_storage::{
    qos::{reproducible, within_mixed_envelope, PoolAlert, ThinPoolAlerts},
    StorageMutation,
};

#[tokio::test]
async fn qualification_invalidates_stale_profiles_and_alerts_pool_dimensions() {
    let f = Fixture::new().await;
    let mut inventories = Vec::new();
    for name in ["store-a", "store-b", "store-c"] {
        let (_, inventory, _) = f
            .node(name, Role::Storage, |inventory, _| {
                // Existing use fits the raw request. The approved reserve must
                // still make the disk ineligible on every diskful member.
                let pool = &mut inventory.storage.as_mut().unwrap().pools[0];
                pool.thin_pool.data.total_bytes = 11 * GIB;
                pool.thin_pool.data.used_bytes = 0;
            })
            .await;
        inventories.push(inventory);
    }
    assert!(matches!(
        f.repo
            .admit(
                &f.owner,
                &request(DISK, StorageMutation::Create { disk: create(10) }),
                &Checks,
            )
            .await,
        Err(cv_api::ApiError::InsufficientCapacity(_))
    ));

    let mut inventory = inventories.pop().unwrap();
    let pool = &mut inventory.storage.as_mut().unwrap().pools[0];
    let now = pool.measured_at_unix_ms;
    let profile = pool.profile.clone();
    assert!(pool.is_current(&pool.pool_id, &profile, now));
    assert!(!pool.is_current("other", &profile, now));
    assert!(!pool.is_current(&pool.pool_id, &profile, pool.valid_until_unix_ms));
    for changed in [
        cv_node_inventory::storage::DataPathProfile {
            pool_configuration: "new".into(),
            ..profile.clone()
        },
        cv_node_inventory::storage::DataPathProfile {
            link_mtu: 1500,
            ..profile.clone()
        },
        cv_node_inventory::storage::DataPathProfile {
            data_path_configuration: "new".into(),
            ..profile.clone()
        },
    ] {
        assert!(!pool.is_current(&pool.pool_id, &changed, now));
    }
    let mut point = pool.mixed_workload[0].clone();
    assert!(reproducible(&point));
    point.read = MeasuredIo {
        iops: 100,
        mbps: 20,
    };
    point.write = point.read;
    let mut second = point.clone();
    second.read = MeasuredIo {
        iops: 20,
        mbps: 100,
    };
    second.write = second.read;
    let points = [point.clone(), second];
    assert!(within_mixed_envelope(
        MeasuredIo { iops: 70, mbps: 14 },
        &points
    ));
    assert!(!within_mixed_envelope(
        MeasuredIo { iops: 70, mbps: 70 },
        &points
    ));
    point.direct_io = false;
    assert!(!reproducible(&point));
    assert!(!within_mixed_envelope(
        MeasuredIo { iops: 70, mbps: 14 },
        &[point]
    ));

    let usage = |used_bytes| PoolUsage {
        total_bytes: 100,
        used_bytes,
    };
    assert_eq!(
        ThinPoolAlerts::from(ThinPoolUsage {
            data: usage(70),
            metadata: usage(85)
        }),
        ThinPoolAlerts {
            data: Some(PoolAlert::Warning),
            metadata: Some(PoolAlert::Critical)
        },
    );
    assert_eq!(
        ThinPoolAlerts::from(ThinPoolUsage {
            data: usage(85),
            metadata: usage(69)
        }),
        ThinPoolAlerts {
            data: Some(PoolAlert::Critical),
            metadata: None
        },
    );
}

#[tokio::test]
async fn online_mutations_hide_absent_and_forbidden_disks() {
    let f = Fixture::new().await;
    f.storage_nodes().await;
    create_ready(&f, DISK, 10).await;
    let outsider = identity("outsider");
    let missing = "projects/tenant-one/zones/zone-one/disks/missing";
    for mutation in [
        StorageMutation::Grow { size_gib: 11 },
        StorageMutation::Performance {
            class: Default::default(),
            limits: Default::default(),
        },
    ] {
        let forbidden = f
            .repo
            .admit(&outsider, &request(DISK, mutation.clone()), &Checks)
            .await
            .unwrap_err();
        let absent = f
            .repo
            .admit(&outsider, &request(missing, mutation), &Checks)
            .await
            .unwrap_err();
        assert!(matches!(forbidden, cv_api::ApiError::NotFound(_)));
        assert_eq!(forbidden, absent);
    }
}

#[tokio::test]
async fn downstream_intent_requires_the_original_service_account_epoch() {
    use cv_iam::{Binding, Member, Principal, Provenance};
    use cv_meta::MetaStore;

    let f = Fixture::new().await;
    f.storage_nodes().await;
    create_ready(&f, DISK, 10).await;
    let service = f
        .iam
        .create_service_account(PROJECT, "resize-service")
        .await
        .unwrap();
    let member = Member::ServiceAccount {
        account: service.id(),
        uid: Some(service.uid.clone()),
    };
    let principal = Principal::new(member.clone(), vec![], Provenance::Native).unwrap();
    let mut policy = f.iam.get_iam_policy(DISK).await.unwrap();
    policy.bindings.push(Binding {
        role: "compute.disk-admin".into(),
        members: vec![member.clone()],
        import_pair: None,
    });
    f.iam.set_iam_policy(DISK, policy).await.unwrap();
    let operation = f
        .repo
        .admit(
            &principal,
            &request(DISK, StorageMutation::Grow { size_gib: 11 }),
            &Checks,
        )
        .await
        .unwrap();
    let identity = f.repo.delegation_submitter(&operation.name).await.unwrap();
    assert_eq!(identity.member, member);
    assert_eq!(identity.credential_epoch, principal.credential_epoch());

    let account_key = format!("/iam/service-accounts/{}", service.id()).into_bytes();
    let account = f.meta.get(&account_key).await.unwrap().unwrap();
    let mut account: serde_json::Value = serde_json::from_slice(&account.value).unwrap();
    account["credential_epoch"] = serde_json::json!(identity.credential_epoch + 1);
    f.meta
        .put(account_key, serde_json::to_vec(&account).unwrap(), None)
        .await
        .unwrap();

    assert!(f
        .iam
        .resolve_live_principal(&principal.clone().with_credential_epoch(1))
        .await
        .is_ok());
    assert!(matches!(
        f.repo.delegation_submitter(&operation.name).await,
        Err(cv_api::ApiError::Unauthenticated(_))
    ));
}
