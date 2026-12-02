//! Protobuf contracts shared by the fabric networking command endpoints.

pub use binding::{bind_reply, NetworkCredentials, NetworkReply, NetworkRequest};
pub use wire::*;

mod binding;

mod wire {
    tonic::include_proto!("cloudverve.network.v1");
}

/// Maximum encoded request or reply size for a fabric networking call.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Check the complete protobuf message, including the mutation envelope.
#[allow(clippy::result_large_err)]
pub fn preflight_message(message: &impl prost::Message) -> Result<(), tonic::Status> {
    if message.encoded_len() > MAX_MESSAGE_BYTES {
        return Err(tonic::Status::resource_exhausted(
            "Fabric networking message exceeds 4 MiB",
        ));
    }
    Ok(())
}

const DELEGATION_REJECTED: &str = "cv-delegation-rejected";

/// Preserve the authentication status code while identifying a rejected proof.
pub fn delegation_rejected() -> tonic::Status {
    let mut status = tonic::Status::unauthenticated("Invalid workload delegation");
    status.metadata_mut().insert(
        DELEGATION_REJECTED,
        tonic::metadata::MetadataValue::from_static("true"),
    );
    status
}

pub fn is_delegation_rejected(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Unauthenticated
        && status
            .metadata()
            .get(DELEGATION_REJECTED)
            .is_some_and(|value| value.as_bytes() == b"true")
}

// The message implementation requires Debug. Keep the issued token out of it.
impl std::fmt::Debug for MintWorkloadIdentityReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MintWorkloadIdentityReply")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RefreshWorkloadDelegationReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RefreshWorkloadDelegationReply")
            .field("expires_at_unix_s", &self.expires_at_unix_s)
            .field("renewable", &self.renewable)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn assert_message_limit<M: Message>(build: impl Fn(usize) -> M) -> M {
        let mut fits = 0;
        let mut exceeds = MAX_MESSAGE_BYTES;
        while exceeds - fits > 1 {
            let padding = fits + (exceeds - fits) / 2;
            if build(padding).encoded_len() <= MAX_MESSAGE_BYTES {
                fits = padding;
            } else {
                exceeds = padding;
            }
        }
        let boundary = exceeds;
        let fits = build(boundary - 1);
        let too_large = build(boundary);
        assert_eq!(fits.encode_to_vec().len(), MAX_MESSAGE_BYTES);
        assert_eq!(too_large.encode_to_vec().len(), MAX_MESSAGE_BYTES + 1);
        assert!(preflight_message(&fits).is_ok());
        assert_eq!(
            preflight_message(&too_large).unwrap_err().code(),
            tonic::Code::ResourceExhausted,
        );
        too_large
    }

    #[test]
    fn network_fabric_sizes_cover_complete_messages() {
        let session = NodeSession {
            node: "compute-01".into(),
            generation: 7,
        };
        let topology = ProjectSnapshot {
            project: "example-project".into(),
            target: Some(session.clone()),
            vni: 37,
            revision: 15,
            mtu: 1450,
            metadata_ip: 0xa9fe_a9fe,
            ..ProjectSnapshot::default()
        };
        let oversized_topology = assert_message_limit(|padding| {
            let mut intent = topology.clone();
            intent
                .endpoint_ingress_paths
                .insert(0x0a00_0002, "p".repeat(padding));
            EnsureProjectNetworkCommand {
                idempotency_key: "request-1".into(),
                intent_digest: vec![1; 32],
                target: Some(session.clone()),
                intent: Some(intent),
            }
        });
        assert!(preflight_message(&oversized_topology.intent.unwrap()).is_ok());

        assert_message_limit(|padding| ApplyProjectFirewallCommand {
            idempotency_key: "p".repeat(padding),
            intent_digest: vec![2; 32],
            target: Some(session.clone()),
            intent: Some(FirewallSnapshot {
                project: "example-project".into(),
                generation: 9,
                rules: vec![FirewallRule {
                    name: "projects/example-project/firewalls/example".into(),
                    priority: 100,
                    direction: Direction::Ingress.into(),
                    action: Action::Allow.into(),
                    protocol: Protocol::Tcp.into(),
                    destination_ports: Some(PortRange {
                        first: 80,
                        last: 80,
                    }),
                    ..FirewallRule::default()
                }],
            }),
        });

        assert_message_limit(|padding| ProjectObservation {
            project: "p".repeat(padding),
            session: Some(session.clone()),
            topology_revision: 15,
            policy: Some(PolicyAck {
                project: "example-project".into(),
                generation: 9,
                digest: vec![2; 32],
                session: Some(session.clone()),
            }),
            staged_attachments: vec![AttachmentKey {
                id: vec![5; 16],
                generation: 3,
            }],
            ..ProjectObservation::default()
        });

        assert_message_limit(|padding| MintWorkloadIdentityReply {
            token: "t".repeat(padding),
        });
    }

    #[test]
    fn mint_reply_debug_omits_the_token() {
        let reply = MintWorkloadIdentityReply {
            token: "secret-value".into(),
        };
        assert!(!format!("{reply:?}").contains(&reply.token));
    }
}
