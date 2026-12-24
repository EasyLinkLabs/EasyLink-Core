# EasyLink-Core

[English](README.md) · 简体中文

EasyLink Core 是 [易连](https://github.com/EasyLinkLabs/EasyLink) 的 Rust 网络库，负责在局域网内发现附近设备、核验设备身份，并通过 HTTPS 传输文件。

客户端通过 [C 接口](ABI.md) 调用这个库。设备发现和 HTTPS 通信复用了 [LocalSend](https://github.com/localsend/localsend/tree/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core) 的部分组件。
