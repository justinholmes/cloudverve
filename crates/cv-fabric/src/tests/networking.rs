use super::*;
use crate::network::*;

fn session(node: &str, generation: u64) -> NodeSession {
    NodeSession {
        node: node.into(),
        generation,
    }
}

struct Peers {
    credentials: NetworkCredentials,
    sender: NodeSession,
    recipient: NodeSession,
    verified: TlsConnectInfo<()>,
    ordinary: TlsConnectInfo<()>,
}

impl Peers {
    async fn new(mint: bool) -> Self {
        let (ordinary_roots, ordinary) = ca("fabric-ca");
        let (command_roots, command) = ca("command-ca");
        let (workload_roots, workload) = ca("workload-ca");
        let mut client_roots = ordinary_roots.clone();
        client_roots.extend(command_roots.roots.clone());
        client_roots.extend(workload_roots.roots.clone());
        let credentials =
            NetworkCredentials::new(&ordinary_roots, command_roots, workload_roots).unwrap();
        let (sender, recipient, authority) = if mint {
            (session("compute-a", 8), session("control-b", 3), &workload)
        } else {
            (session("control-b", 3), session("compute-a", 8), &command)
        };
        let (_, server) = leaf(&ordinary, &recipient.node, &[FABRIC_NAME, &recipient.node]);
        let server =
            cv_tls::server_config(server, cv_tls::ClientAuth::Required(client_roots)).unwrap();
        let connect = |issuer: &Issuer<'_, KeyPair>| {
            let (_, leaf) = leaf(issuer, &sender.node, &[FABRIC_NAME, &sender.node]);
            let client = ClientTls::new(ordinary_roots.clone(), leaf, vec![])
                .for_node(&recipient.node)
                .unwrap();
            let server = server.clone();
            async move {
                let (server_io, client_io) = duplex(16 * 1024);
                let (server, client) = tokio::join!(
                    TlsAcceptor::from(server).accept(server_io),
                    TlsConnector::from(client)
                        .connect(ServerName::try_from("127.0.0.1").unwrap(), client_io)
                );
                client.unwrap();
                server.unwrap().connect_info()
            }
        };
        let verified = connect(authority).await;
        let ordinary = connect(&ordinary).await;
        Self {
            credentials,
            sender,
            recipient,
            verified,
            ordinary,
        }
    }

    fn request<T>(&self, body: T) -> Request<T> {
        let mut request = Request::new(body);
        request.extensions_mut().insert(self.verified.clone());
        request
            .metadata_mut()
            .insert("sender-node-id", self.sender.node.parse().unwrap());
        request
            .metadata_mut()
            .insert("target-node-id", self.recipient.node.parse().unwrap());
        request
    }

    fn bind<T: NetworkRequest>(&self, request: &Request<T>) -> Result<PeerIdentity, Code> {
        self.credentials
            .bind_request(request, &self.recipient.node, &self.sender, &self.recipient)
            .map_err(|status| status.code())
    }

    fn check_metadata<T: NetworkRequest + Clone>(&self, body: T) {
        let request = self.request(body.clone());
        assert_eq!(self.bind(&request).unwrap().node_id(), self.sender.node);
        assert_eq!(
            self.credentials
                .bind_request(&request, "another-node", &self.sender, &self.recipient)
                .unwrap_err()
                .code(),
            Code::PermissionDenied,
        );
        for header in ["sender-node-id", "target-node-id"] {
            let mut request = self.request(body.clone());
            request
                .metadata_mut()
                .insert(header, "another-node".parse().unwrap());
            assert_eq!(self.bind(&request).unwrap_err(), Code::PermissionDenied);
            let mut request = self.request(body.clone());
            request
                .metadata_mut()
                .append(header, "another-node".parse().unwrap());
            assert_eq!(self.bind(&request).unwrap_err(), Code::PermissionDenied);
            request.metadata_mut().remove(header);
            assert_eq!(self.bind(&request).unwrap_err(), Code::PermissionDenied);
        }
        let mut request = self.request(body);
        request.extensions_mut().insert(self.ordinary.clone());
        assert_eq!(self.bind(&request).unwrap_err(), Code::PermissionDenied);
        request.extensions_mut().remove::<TlsConnectInfo<()>>();
        assert_eq!(self.bind(&request).unwrap_err(), Code::Unauthenticated);
    }

    fn rejects_payload(&self, body: impl NetworkRequest) {
        assert_eq!(
            self.bind(&self.request(body)).unwrap_err(),
            Code::PermissionDenied
        );
    }
}

#[test]
fn network_credentials_reject_shared_issuing_roots() {
    let (ordinary, _) = ca("ordinary");
    let (command, _) = ca("command");
    let (workload, _) = ca("workload");
    assert!(NetworkCredentials::new(&ordinary, ordinary.clone(), workload.clone()).is_err());
    assert!(NetworkCredentials::new(&ordinary, command.clone(), command).is_err());
    assert!(NetworkCredentials::new(&ordinary, workload, ordinary.clone()).is_err());
}

#[tokio::test]
async fn topology_and_attachment_rpc_families_bind_nested_sessions() {
    let peers = Peers::new(false).await;
    let recipient = peers.recipient.clone();
    let stale = session(&recipient.node, recipient.generation - 1);
    let mut ensure = EnsureProjectNetworkCommand {
        target: Some(recipient.clone()),
        intent: Some(ProjectSnapshot {
            target: Some(recipient.clone()),
            endpoints: vec![
                Endpoint {
                    session: Some(recipient.clone()),
                    ..Endpoint::default()
                },
                Endpoint {
                    session: Some(session("compute-c", 21)),
                    ..Endpoint::default()
                },
            ],
            ..ProjectSnapshot::default()
        }),
        ..EnsureProjectNetworkCommand::default()
    };
    peers.check_metadata(ensure.clone());
    ensure.intent.as_mut().unwrap().endpoints[0].session = Some(stale.clone());
    peers.rejects_payload(ensure.clone());
    ensure.intent.as_mut().unwrap().endpoints[0].session = Some(recipient.clone());
    ensure.intent.as_mut().unwrap().target = Some(stale.clone());
    peers.rejects_payload(ensure.clone());
    ensure.intent.as_mut().unwrap().target = Some(recipient.clone());
    ensure.target = None;
    peers.rejects_payload(ensure);

    let mut attach = AttachVmNetworkCommand {
        target: Some(recipient.clone()),
        intent: Some(AttachVmNetworkRequest {
            attachment: Some(Attachment {
                node: recipient.node.clone(),
                ..Attachment::default()
            }),
            admission: Some(ForwardingAdmission {
                session: Some(recipient.clone()),
                ..ForwardingAdmission::default()
            }),
            ..AttachVmNetworkRequest::default()
        }),
        ..AttachVmNetworkCommand::default()
    };
    peers.check_metadata(attach.clone());
    attach
        .intent
        .as_mut()
        .unwrap()
        .admission
        .as_mut()
        .unwrap()
        .session = Some(stale);
    peers.rejects_payload(attach.clone());
    attach.intent.as_mut().unwrap().admission = None;
    assert!(peers.bind(&peers.request(attach.clone())).is_ok());
    attach
        .intent
        .as_mut()
        .unwrap()
        .attachment
        .as_mut()
        .unwrap()
        .node = peers.sender.node.clone();
    peers.rejects_payload(attach);
}

#[tokio::test]
async fn detach_firewall_remove_and_describe_bind_the_recipient() {
    let peers = Peers::new(false).await;
    let target = Some(peers.recipient.clone());
    let stale = Some(session(&peers.recipient.node, 1));
    let mut detach = DetachVmNetworkCommand {
        target: target.clone(),
        intent: Some(DetachVmNetworkRequest::default()),
        ..DetachVmNetworkCommand::default()
    };
    peers.check_metadata(detach.clone());
    detach.target = stale.clone();
    peers.rejects_payload(detach);

    let mut firewall = ApplyProjectFirewallCommand {
        target: target.clone(),
        intent: Some(FirewallSnapshot::default()),
        ..ApplyProjectFirewallCommand::default()
    };
    peers.check_metadata(firewall.clone());
    firewall.target = stale.clone();
    peers.rejects_payload(firewall);

    let mut remove = RemoveProjectNetworkCommand {
        target,
        intent: Some(RemoveProjectNetworkRequest::default()),
        ..RemoveProjectNetworkCommand::default()
    };
    peers.check_metadata(remove.clone());
    remove.target = stale;
    peers.rejects_payload(remove);

    let describe = peers.request(DescribeProjectNetworkRequest::default());
    peers.check_metadata(DescribeProjectNetworkRequest::default());
    assert_eq!(
        peers
            .credentials
            .bind_request(
                &describe,
                &peers.recipient.node,
                &session(&peers.sender.node, 0),
                &peers.recipient,
            )
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
    );
}

#[tokio::test]
async fn workload_mint_binds_the_compute_credential_and_sender_session() {
    let peers = Peers::new(true).await;
    let mint = MintWorkloadIdentityRequest {
        registry_generation: peers.sender.generation,
        assignment_generation: 99,
        ..MintWorkloadIdentityRequest::default()
    };
    peers.check_metadata(mint.clone());
    peers.rejects_payload(MintWorkloadIdentityRequest {
        registry_generation: 99,
        ..mint.clone()
    });

    let command_peers = Peers::new(false).await;
    command_peers.rejects_payload(MintWorkloadIdentityRequest {
        registry_generation: command_peers.sender.generation,
        ..mint
    });
    peers.rejects_payload(DescribeProjectNetworkRequest::default());
}

#[test]
fn network_replies_bind_the_emitting_session() {
    let current = session("compute-a", 8);
    let stale = session("compute-a", 7);
    let mut ack = PolicyAck {
        session: Some(current.clone()),
        ..PolicyAck::default()
    };
    let mut observation = ProjectObservation {
        session: Some(current.clone()),
        policy: Some(ack.clone()),
        gateway_withdrawals: vec![NatRetirementProof {
            session: Some(current.clone()),
            ..NatRetirementProof::default()
        }],
        ..ProjectObservation::default()
    };
    assert!(bind_reply(&observation, &current.node, &current).is_ok());
    assert!(bind_reply(&observation, "compute-b", &current).is_err());
    assert!(bind_reply(&observation, &current.node, &stale).is_err());
    assert!(bind_reply(&ack, &current.node, &current).is_ok());
    ack.session = Some(stale.clone());
    assert!(bind_reply(&ack, &current.node, &current).is_err());
    observation.policy = Some(ack);
    assert!(bind_reply(&observation, &current.node, &current).is_err());
    observation.policy = None;
    observation.gateway_withdrawals[0].session = Some(stale);
    assert!(bind_reply(&observation, &current.node, &current).is_err());

    let mut proof = WithdrawalProof {
        node: current.node.clone(),
        ..WithdrawalProof::default()
    };
    assert!(bind_reply(&proof, &current.node, &current).is_ok());
    proof.node = "compute-b".into();
    assert!(bind_reply(&proof, &current.node, &current).is_err());

    let issuer = session("control-b", 3);
    let mint = MintWorkloadIdentityReply {
        token: "token".into(),
    };
    assert!(bind_reply(&mint, &issuer.node, &issuer).is_ok());
    assert!(bind_reply(&mint, "control-c", &issuer).is_err());
}
