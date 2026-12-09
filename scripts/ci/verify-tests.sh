#!/usr/bin/env bash
# Workspace tests plus the #[ignore] tests that need a real OpenBao.
# Starts disposable OpenBao dev servers (HTTP for general tests, HTTPS for openbao_* PKI tests).
# The dev root token is a public fixture for these throwaway servers only.
set -euo pipefail

BAO_VERSION=2.7.3
BAO_SHA256=131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd
TOKEN=cv-ci-openbao
# The ignored host smoke test (cv-node-inventory real_host_smoke) shells out to `ip`.
if ! command -v ip >/dev/null; then
  apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 >/dev/null
fi

work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

archive="openbao_${BAO_VERSION}_linux_amd64.tar.gz"
curl --fail --silent --show-error --location --output "$work/$archive" \
  "https://github.com/openbao/openbao/releases/download/v${BAO_VERSION}/${archive}"
echo "${BAO_SHA256}  $work/$archive" | sha256sum --check --quiet
tar -xzf "$work/$archive" -C "$work" bao
bao="$work/bao"

# wait_for <addr> <log>: on timeout, print the server log so CI shows why it failed.
wait_for() {
  for _ in $(seq 1 60); do curl -sk "$1/v1/sys/health" >/dev/null && return 0; sleep 1; done
  echo "OpenBao at $1 did not start; server log:" >&2
  tail -n 40 "$2" >&2 || true
  return 1
}

# Each dev server writes its root token to $HOME/.vault-token via a temp-file rename;
# separate homes stop the two servers racing on that rename.
mkdir -p "$work/home-http" "$work/home-https"
# Dev servers also bind a cluster listener on API port + 1, so the HTTPS server
# must not sit on 8201.
HOME="$work/home-http" "$bao" server -dev -dev-listen-address=127.0.0.1:8200 -dev-root-token-id=$TOKEN >"$work/bao-http.log" 2>&1 &
mkdir -p "$work/tls"
HOME="$work/home-https" "$bao" server -dev -dev-tls -dev-tls-cert-dir="$work/tls" -dev-listen-address=127.0.0.1:8300 \
  -dev-root-token-id=$TOKEN >"$work/bao-https.log" 2>&1 &
wait_for http://127.0.0.1:8200 "$work/bao-http.log"
wait_for https://127.0.0.1:8300 "$work/bao-https.log"
test -s "$work/tls/vault-ca.pem"

status=0
cargo test --workspace --no-fail-fast || status=1
BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=$TOKEN \
  cargo test --workspace --no-fail-fast -- --ignored --skip linux_ --skip kernel_ --skip lab:: --skip openbao_ || status=1
BAO_ADDR=https://127.0.0.1:8300 BAO_TOKEN=$TOKEN BAO_CACERT="$work/tls/vault-ca.pem" \
  cargo test --workspace --no-fail-fast -- --ignored openbao_ --skip linux_ --skip kernel_ --skip lab:: || status=1
exit $status
