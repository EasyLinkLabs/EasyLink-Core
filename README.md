# EasyLink-Core

English · [简体中文](README.zh-CN.md)

Rust networking library for [EasyLink](https://github.com/EasyLinkLabs/EasyLink). It reuses the LocalSend v2 discovery and HTTPS components. The app calls the library through a [C ABI](ABI.md).

## How a transfer works

1. [Discovery](src/scan.rs) listens for nearby devices, removes duplicates by certificate fingerprint and excludes the local device.
2. [Identity](src/device.rs) checks the certificate and private key supplied by the client. A device name alone does not authenticate the peer.
3. The [sender](src/sender.rs) offers files to the [receiver](src/receiver.rs). Check the device identity before granting access.
4. [Verification](src/verify.rs) supports checking received data. See the [trust model and limitations](README.zh-CN.md#限制与信任边界) in Chinese.

## Build and test

Use a Rust toolchain with Cargo. The preparation step fetches the pinned upstream source.

```sh
sh prepare.sh
cargo fetch --locked
cargo build --locked --offline
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets --no-deps -- -D warnings
```

To observe announcements, enable receiving on another device on the same trusted network and run `cargo run --locked --offline --example nearby`.

## Upstream

See [LocalSend core](https://github.com/localsend/localsend/tree/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core), the [preparation script](prepare.sh) and [locked dependencies](Cargo.lock) for provenance. Third-party components retain their original licenses.
