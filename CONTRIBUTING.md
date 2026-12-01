# Contributing

Start with a [specification](specs/), turn it into an implementation plan, then break the plan into ordered issues. Every pull request must reference an issue. Sign the contributor licence agreement through CLA Assistant on your first pull request.

Formatting, Clippy and tests must pass before a pull request can merge.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Never include environment-specific data or secrets in contributions. This includes real IP addresses, internal hostnames and credentials. Use `example.internal` for hostname examples and RFC 5737 addresses for IPv4 examples.
