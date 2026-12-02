use std::sync::Arc;

use rustls::{
    pki_types::UnixTime,
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    RootCertStore,
};
use tonic::{metadata::MetadataMap, Request, Status};

use super::*;
use crate::{peer_certificates, valid_node_id, PeerIdentity};

const SENDER: &str = "sender-node-id";
const TARGET: &str = "target-node-id";

/// Verifies the kind of an authenticated fabric leaf via its dedicated issuing roots.
/// The receiving TLS transport must already require and verify the client's certificate.
pub struct NetworkCredentials {
    command: Arc<dyn ClientCertVerifier>,
    workload: Arc<dyn ClientCertVerifier>,
}

impl NetworkCredentials {
    pub fn new(
        ordinary: &RootCertStore,
        command: RootCertStore,
        workload: RootCertStore,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let overlaps = |left: &RootCertStore, right: &RootCertStore| {
            left.roots.iter().any(|left| {
                right
                    .roots
                    .iter()
                    .any(|right| left.subject_public_key_info == right.subject_public_key_info)
            })
        };
        if overlaps(ordinary, &command)
            || overlaps(ordinary, &workload)
            || overlaps(&command, &workload)
        {
            return Err("network credential kinds require separate issuing roots".into());
        }
        let verifier = |roots| {
            WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()
        };
        Ok(Self {
            command: verifier(command)?,
            workload: verifier(workload)?,
        })
    }

    /// Checks M4 metadata and the typed payload against the TLS peer and local node.
    /// Read both live registry sessions for every call, keyed by the certificate
    /// identity and the locally configured node. The service also checks the
    /// current roles, assignment, deadline and method grant before execution.
    #[allow(clippy::result_large_err)]
    pub fn bind_request<T: NetworkRequest>(
        &self,
        request: &Request<T>,
        local_node: &str,
        sender: &NodeSession,
        recipient: &NodeSession,
    ) -> Result<PeerIdentity, Status> {
        let peer = PeerIdentity::from_request(request)?;
        if header(request.metadata(), SENDER) != Some(peer.node_id())
            || !current_session(sender, peer.node_id())
        {
            return Err(Status::permission_denied(
                "network RPC sender does not match the authenticated session",
            ));
        }
        if header(request.metadata(), TARGET) != Some(local_node)
            || !current_session(recipient, local_node)
        {
            return Err(Status::permission_denied(
                "network RPC recipient does not match the receiving session",
            ));
        }
        let chain = peer_certificates(request)
            .ok_or_else(|| Status::unauthenticated("missing fabric certificate"))?;
        let [leaf, intermediates @ ..] = chain.as_slice() else {
            return Err(Status::unauthenticated("missing fabric certificate"));
        };
        let verifier = if T::WORKLOAD_MINT {
            &self.workload
        } else {
            &self.command
        };
        verifier
            .verify_client_cert(leaf, intermediates, UnixTime::now())
            .map_err(|_| {
                Status::permission_denied("network RPC credential has the wrong authority")
            })?;
        if !request.get_ref().matches_sessions(sender, recipient) {
            return Err(Status::permission_denied(
                "network RPC payload does not match the authenticated sessions",
            ));
        }
        Ok(peer)
    }
}

/// Checks the reply against the current registry session for the server identity
/// pinned by `ClientTls::for_node` when establishing the authenticated channel.
#[allow(clippy::result_large_err)]
pub fn bind_reply<T: NetworkReply>(
    reply: &T,
    authenticated_server: &str,
    current: &NodeSession,
) -> Result<(), Status> {
    if !current_session(current, authenticated_server) || !reply.matches_session(current) {
        return Err(Status::permission_denied(
            "network RPC reply does not match the authenticated session",
        ));
    }
    Ok(())
}

fn current_session(session: &NodeSession, node: &str) -> bool {
    session.node == node && session.generation != 0 && valid_node_id(node)
}

fn header<'a>(metadata: &'a MetadataMap, name: &'static str) -> Option<&'a str> {
    let mut values = metadata.get_all(name).into_iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

mod sealed {
    use super::*;

    pub trait RequestBinding {
        const WORKLOAD_MINT: bool = false;
        fn matches_sessions(&self, sender: &NodeSession, recipient: &NodeSession) -> bool;
    }

    pub trait ReplyBinding {
        fn matches_session(&self, current: &NodeSession) -> bool;
    }
}

/// One of the seven typed network RPC requests.
pub trait NetworkRequest: sealed::RequestBinding {}
impl<T: sealed::RequestBinding> NetworkRequest for T {}

/// A typed network RPC reply.
pub trait NetworkReply: sealed::ReplyBinding {}
impl<T: sealed::ReplyBinding> NetworkReply for T {}

use sealed::{ReplyBinding, RequestBinding};

impl RequestBinding for EnsureProjectNetworkCommand {
    fn matches_sessions(&self, sender: &NodeSession, recipient: &NodeSession) -> bool {
        self.target.as_ref() == Some(recipient)
            && self.intent.as_ref().is_some_and(|intent| {
                intent.target.as_ref() == Some(recipient)
                    && intent.endpoints.iter().all(|endpoint| {
                        endpoint.session.as_ref().is_some_and(|session| {
                            current_session(session, &session.node)
                                && (session.node != recipient.node || session == recipient)
                                && (session.node != sender.node || session == sender)
                        })
                    })
            })
    }
}

impl RequestBinding for AttachVmNetworkCommand {
    fn matches_sessions(&self, _: &NodeSession, recipient: &NodeSession) -> bool {
        self.target.as_ref() == Some(recipient)
            && self.intent.as_ref().is_some_and(|intent| {
                intent
                    .attachment
                    .as_ref()
                    .is_some_and(|attachment| attachment.node == recipient.node)
                    && intent
                        .admission
                        .as_ref()
                        .is_none_or(|admission| admission.session.as_ref() == Some(recipient))
            })
    }
}

macro_rules! target_commands {
    ($($command:ty),+ $(,)?) => {
        $(impl RequestBinding for $command {
            fn matches_sessions(&self, _: &NodeSession, recipient: &NodeSession) -> bool {
                self.target.as_ref() == Some(recipient) && self.intent.is_some()
            }
        })+
    };
}

target_commands!(
    DetachVmNetworkCommand,
    ApplyProjectFirewallCommand,
    RemoveProjectNetworkCommand
);

impl RequestBinding for DescribeProjectNetworkRequest {
    fn matches_sessions(&self, _: &NodeSession, _: &NodeSession) -> bool {
        // Both participants are already bound by the verified identity and M4 metadata.
        true
    }
}

impl RequestBinding for MintWorkloadIdentityRequest {
    const WORKLOAD_MINT: bool = true;

    fn matches_sessions(&self, sender: &NodeSession, _: &NodeSession) -> bool {
        self.registry_generation == sender.generation
    }
}

impl ReplyBinding for ProjectObservation {
    fn matches_session(&self, current: &NodeSession) -> bool {
        self.session.as_ref() == Some(current)
            && self
                .policy
                .as_ref()
                .is_none_or(|policy| policy.matches_session(current))
            && self
                .gateway_withdrawals
                .iter()
                .all(|proof| proof.session.as_ref() == Some(current))
    }
}

impl ReplyBinding for PolicyAck {
    fn matches_session(&self, current: &NodeSession) -> bool {
        self.session.as_ref() == Some(current)
    }
}

impl ReplyBinding for WithdrawalProof {
    fn matches_session(&self, current: &NodeSession) -> bool {
        self.node == current.node
    }
}

impl ReplyBinding for MintWorkloadIdentityReply {
    fn matches_session(&self, _: &NodeSession) -> bool {
        // The issuer is identified by the authenticated channel in bind_reply.
        true
    }
}
