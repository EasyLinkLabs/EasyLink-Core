# EasyLink-Core

English · [简体中文](README.zh-CN.md)

EasyLink Core is the Rust networking library behind [EasyLink](https://github.com/EasyLinkLabs/EasyLink). It discovers nearby devices, verifies their identities and transfers files over HTTPS on the local network.

The client calls the library through a [C interface](ABI.md). The library reuses discovery and HTTPS components from [LocalSend](https://github.com/localsend/localsend/tree/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core).
