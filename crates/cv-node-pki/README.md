# Node PKI

Configure `NodePkiConfig::node_ca_pem` with the fabric node CA trust anchors in PEM format. `OpenBaoConfig::ca_pem` supplies trust for the OpenBao HTTPS endpoint. Both issued and cached node certificates must chain to the configured node CA. Configure the signing role to issue the node ID as CN, exactly the `cloudverve-fabric` and node ID DNS SANs, the `digitalSignature` key usage, and the `serverAuth` and `clientAuth` extended key usages.

The node requests a 72-hour leaf certificate. It accepts at most five minutes of additional lifetime for CA backdating and up to 60 seconds of local clock skew at the start of validity. The certificate expires at its `notAfter` timestamp. Renewal is scheduled around two-thirds of the leaf lifetime with ±10% jitter on that renewal age. After a failure, the worker draws a retry delay uniformly from zero to an exponential limit that starts at one second and caps at 60 seconds. Before expiry, the limit also cannot exceed the remaining certificate lifetime. The worker warns if an attempt fails with less than one-third of the lifetime remaining.

Fabric mTLS depends on `cv-tls` (M3.6) disabling TLS session resumption so each new connection performs fresh certificate authentication through the node resolvers.

Set the assignment UUID and instance UUID to the deployment values. The node
checks both CA-signed attributes and the `node-agent` component on every issued
or cached identity. [Regional bootstrap](../cv-control/BOOTSTRAP.md) describes
the OpenBao roles, trust bundles, and retirement workflow.

## Re-bootstrap after expiry

An outage that outlasts both the node certificate and its OpenBao session prevents cert-auth recovery. The expired identity stops resolving for new TLS handshakes. Boot with the expired cache returns `NeedsBootstrap` and requires a fresh response-wrapped AppRole `secret_id`.

1. Restore OpenBao connectivity and stop the node. Move the expired identity cache out of the configured cache path. Keep any retained copy at mode `0600` in a private directory because it contains a private key.
2. Obtain a fresh single-use, response-wrapped AppRole `secret_id` for the configured bootstrap role. Write the wrapping token to `AppRoleConfig::secret_id_file` with mode `0600` and configure the corresponding `role_id`.
3. Start the node. It bootstraps through AppRole, verifies the issued chain against the node CA, writes the replacement cache, and switches to background cert auth. Remove the consumed wrapping-token file after successful bootstrap.
