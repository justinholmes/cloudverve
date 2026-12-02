# cv-node

The regional node agent loads TOML with `CV_NODE__` overrides. Its ordinary node
identity comes from `cv-node-pki` and registers through the control plane's registry
service. Each configured control endpoint supplies an address and the expected
certificate node ID. Registry calls and command checks share the last good control
endpoint and bounded per-endpoint backoff.

Command grants require a leaf with `cloudverve-command` and the node ID as its
two DNS SANs. The command issuer and grant must authorize the method, and the live
registry must authorize the caller and target on each call or stream message.
MetaStore uses a service-private `meta-peer` credential with the
`cloudverve-meta` marker. Keep that credential, its private key, and its
issuance and renewal access with the control-plane service user.

## Recovery and deployment

Registry retirement fences the assignment on the registry and command services.
If the node had Raft membership, remove it. Remove every retired node's certificate
node ID from `meta.peer_identities` on all MetaStore nodes and restart them with the
updated configuration. Follow the [regional bootstrap and retirement procedure](../cv-control/BOOTSTRAP.md)
for OpenBao provisioning, credential scopes and retiring an assignment.

The built-in diagnostics are side-effect free. Workload mutations can use the
durable `cv_node::idempotency` journal. Open the journal in a trusted directory on
local storage. After authenticating and authorizing the call, pass its scoped key,
canonical arguments and a reconciliation hook that checks the workload's durable
state. A pending command can run again only when the hook confirms that its side
effect was never applied. Workload survival and reattachment across agent restart
will be tested in M7, when managed workloads exist.
