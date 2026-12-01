#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd -- "$repo_root"

fixtures=$(mktemp -d)
trap 'rm -rf -- "$fixtures"' EXIT

make_fixture() {
    local dir=$1 license=$2
    mkdir -p -- "$dir/src" "$dir/dependency/src"
    cat > "$dir/Cargo.toml" <<'TOML'
[package]
name = "license-fixture"
version = "0.1.0"
edition = "2021"
license = "MIT"

[dependencies]
fixture-dependency = { path = "dependency" }

[workspace]
TOML
    cat > "$dir/dependency/Cargo.toml" <<TOML
[package]
name = "fixture-dependency"
version = "0.1.0"
edition = "2021"
license = "$license"
TOML
    touch -- "$dir/src/lib.rs" "$dir/dependency/src/lib.rs"
}

check_licenses() {
    cargo deny --offline --color never --manifest-path "$1/Cargo.toml" \
        --config "$repo_root/deny.toml" check licenses
}

make_fixture "$fixtures/mit" MIT
make_fixture "$fixtures/gpl" GPL-3.0-only

if ! check_licenses "$fixtures/mit"; then
    echo 'Expected the MIT dependency to pass the licence check.' >&2
    exit 1
fi

if gpl_output=$(check_licenses "$fixtures/gpl" 2>&1); then
    echo 'Expected the GPL-3.0-only dependency to fail the licence check.' >&2
    exit 1
fi
if ! grep -Fq 'error[rejected]' <<< "$gpl_output"; then
    printf 'Expected a licence rejection for the GPL-3.0-only dependency.\n%s\n' "$gpl_output" >&2
    exit 1
fi

echo 'Licence policy passed (MIT accepted, GPL-3.0-only rejected).'
