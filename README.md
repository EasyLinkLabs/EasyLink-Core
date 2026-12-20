# EasyLink-Core

EasyLink（易连）的 Rust 通信核心。当前版本验证能否在独立于 Flutter 的工程中复用 LocalSend 的设备发现与文件模型。

| 已实现 | 验证范围 |
| --- | --- |
| 附近设备 | 监听 LocalSend v2 组播通告，预览声明使用 HTTPS 的设备并按指纹去重。支持 IPv4 与 IPv6 作用域。 |
| 接收前检查 | 将 `prepare-upload` 请求中的 `files` 转为确认清单，检查文件 ID、跨平台文件名、总大小和剩余空间。同名文件按 ID 区分。 |
| 本地读取测试 | 通过上游 `FileContent` 流式读出真实文件，逐字节核对内容，并验证无法打开文件时返回错误。 |

尚未实现主动注册、对端身份校验、HTTPS 收发、落盘及 Flutter 桥接。设备通告只用于展示，不能作为自动接收依据。首版预检只支持单层文件名。

## 本地运行

需要 Git、Rust 稳定版、原生链接器和 POSIX shell。Windows 可使用 Git Bash。首次准备依赖需要联网，在项目根目录执行以下命令。

```sh
sh prepare.sh
cargo fetch --locked
cargo test --locked --offline
```

准备脚本只检出所需的 LocalSend 核心目录及根文件，不初始化上游 Flutter 子模块。依赖缓存完成后，最后一条命令可重复离线运行，无需手机或局域网。上游关闭 WebRTC 等功能时可能报告未使用代码警告。

### 观察附近设备

```sh
cargo run --locked --offline --example nearby
```

示例监听 UDP 53317 端口 15 秒。在同一局域网另一台设备上打开 LocalSend，刷新附近设备。示例只显示本次监听期间收到的 HTTPS 通告，不主动广播或建立连接。没有通告时结果可能为零。Cargo 的 `--offline` 只限制依赖下载，示例运行时需要局域网。

## 上游版本与许可

- [LocalSend packages/core](https://github.com/localsend/localsend/tree/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core) 的 crate 版本为 0.1.0，目前只启用 `multicast` 功能。上游提交固定在 [prepare.sh](prepare.sh)，其余 Rust 依赖由 [Cargo.lock](Cargo.lock) 锁定。
- 更新依赖时先审查上游变化，在干净的 `.upstream` 目录上重新运行准备脚本，核对锁文件和离线测试结果。勿提交 `.upstream` 或 `target`。
- 本项目按 [Apache License 2.0](LICENSE) 发布。LocalSend 由 LocalSend 项目贡献者维护，遵循[上游许可](https://github.com/localsend/localsend/blob/c9c3e3fc01fbf96a835838b067a30f51787344bc/LICENSE)。本仓库通过路径依赖引用上游，未复制上游源文件。
