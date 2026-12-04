//! Authorization observed while handling an authenticated request.

use std::{cell::RefCell, future::Future};

use cv_meta::Compare;
use serde::{Deserialize, Serialize};

use crate::{InstanceIdentity, Principal};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardGrant {
    pub resource: String,
    pub permissions: Vec<String>,
    pub direct_role: Option<String>,
    pub iam_epoch: Compare,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardServiceGrant {
    pub instance: InstanceIdentity,
    pub rpc: String,
    pub permission: String,
    pub envelope: Option<(String, String)>,
}

#[derive(Clone)]
pub struct ForwardOrigin {
    pub principal: Principal,
    pub grants: Vec<ForwardGrant>,
    pub services: Vec<ForwardServiceGrant>,
}

tokio::task_local! {
    static ORIGIN: RefCell<ForwardOrigin>;
}

pub async fn with_forward_origin<T>(principal: Principal, request: impl Future<Output = T>) -> T {
    ORIGIN
        .scope(
            RefCell::new(ForwardOrigin {
                principal,
                grants: Vec::new(),
                services: Vec::new(),
            }),
            request,
        )
        .await
}

pub fn forward_origin() -> Option<ForwardOrigin> {
    ORIGIN.try_with(|origin| origin.borrow().clone()).ok()
}

/// Record independently verified in-process service prerequisites for a
/// tenant request. These can supply comparison fences, never mutation scope.
pub fn record_forward_service(grant: ForwardServiceGrant) {
    let _ = ORIGIN.try_with(|origin| {
        let mut origin = origin.borrow_mut();
        if origin.services.len() < 4 && !origin.services.contains(&grant) {
            origin.services.push(grant);
        }
    });
}

pub(crate) fn record_forward_grant(principal: &Principal, grant: ForwardGrant) {
    let _ = ORIGIN.try_with(|origin| {
        let mut origin = origin.borrow_mut();
        if &origin.principal == principal && !origin.grants.contains(&grant) {
            origin
                .grants
                .retain(|previous| previous.iam_epoch == grant.iam_epoch);
            const MAX_GRANTS: usize = 12;
            if origin.grants.len() == MAX_GRANTS {
                origin.grants.remove(0);
            }
            origin.grants.push(grant);
        }
    });
}
