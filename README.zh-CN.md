# EasyLink-Core

[English](README.md) · 简体中文

[EasyLink](https://github.com/EasyLinkLabs/EasyLink) 的 Rust 通信核心，复用 LocalSend v2 的设备通告、HTTPS 客户端和服务端。当前为早期开发版本，仅建议在可信局域网测试。

| 模块 | 当前行为 |
| --- | --- |
| [发现](src/scan.rs) | 监听 8 秒，按证书指纹去重并排除本机。已开启接收时，同时复用其周期组播和 LocalSend 注册回复。 |
| [文件身份与图标](src/device.rs) | 支持客户端从系统安全存储传入证书与私钥，校验匹配后复用本机指纹。手机、平板、电脑和笔记本图标通过 LocalSend 标准字段传播。 |
| [发送](src/sender.rs) | 只向用户选择并核对指纹的接收端请求传输。先计算 SHA-256，再从同一打开的文件句柄分块读取，逐个发送对方批准的文件。哈希和发送均按实际分块字节报告进度。 |
| [接收](src/receiver.rs) | 默认每次启动生成临时证书。用户明确批准后检查所选磁盘的可用空间并写入临时文件，核对长度及对方提供的 SHA-256，完成后独占保存。同名文件使用序号保留两份。 |
| [扫码核对](src/verify.rs) | 仅向指定私网地址请求设备信息，TLS 握手时先核对二维码里的证书指纹。 |
| [Flutter 接口](ABI.md) | C ABI v1 使用后台工作线程及 JSON 事件，文件内容留在 Rust。客户端和动态库需要配套构建。 |

## 限制与信任边界

- 仅在用户打开接收时监听。接收服务会在本机网络接口上开放临时端口。设备名称不代表身份，必须在发送前核对接收设备显示的指纹。临时证书在重新开启接收时更新。
- 稳定文件身份是可选项。私钥仅可留在本机的安全存储和运行内存中，不得在日志、二维码或分享内容中包含完整身份对象。稳定指纹有助于识别常用设备，也会让观察者关联不同会话。接收时仍须逐次确认。音视频预览继续使用独立的临时身份。详见[原生接口与安全边界](ABI.md)。
- 仅支持单层普通文件，每次至多 512 个。接收端要求客户端证书，不支持 PIN、文件夹或断点续传。关闭会话不会回滚已经保存的文件。
- 接收确认、等待下一文件及接收数据块的空闲超时为 120 秒。检查可用空间不等于预留空间，传输中仍可能因其他程序占用空间或磁盘配额而中断。发送端按收到确认的文件索引排除已完成项，客户端可据此重试其余项。
- [官方 LocalSend CLI 1.19.1](https://github.com/EasyLinkLabs/EasyLink-Docs/blob/main/localsend-check.md) 已完成 Linux 同机隔离网络双向测试。图形客户端、不同系统的真机仍待验证。

[核心持续集成](https://github.com/EasyLinkLabs/EasyLink-Core/actions/workflows/core.yml) · [三平台双进程测试](https://github.com/EasyLinkLabs/EasyLink-Docs/actions/workflows/duplex.yml)

## 本地运行

需要 Git、Rust 稳定版、原生链接器和 POSIX shell。Windows 可使用 Git Bash。首次准备依赖需要联网，在项目根目录执行以下命令。

```sh
sh prepare.sh
cargo fetch --locked
cargo build --locked --offline
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets --no-deps -- -D warnings
```

准备脚本只检出所需的 LocalSend 核心目录及根文件，不初始化上游 Flutter 子模块。依赖缓存完成后，最后一条命令可重复离线运行，无需手机或局域网。HTTPS 测试会在本机启动临时接收端，测试模式关闭组播通告，使用回环地址验证握手、收发、取消、同名文件和空间不足。[身份测试](src/identity_tests.rs) 通过 C 接口验证身份复用、设备改名、拒收后重新确认、证书与私钥不匹配以及无凭证时的临时身份。请在可信网络运行。上游关闭 WebRTC 等功能时可能报告未使用代码警告。

### 观察附近设备

```sh
cargo run --locked --offline --example nearby
```

示例监听 UDP 53317 端口 15 秒。在同一局域网另一台设备上打开 LocalSend，刷新附近设备。示例只显示本次监听期间收到的 HTTPS 通告，不主动广播或建立连接。没有通告时结果可能为零。Cargo 的 `--offline` 只限制依赖下载，示例运行时需要局域网。

## 上游版本与许可

- [LocalSend packages/core](https://github.com/localsend/localsend/tree/c9c3e3fc01fbf96a835838b067a30f51787344bc/packages/core) 的 crate 版本为 0.1.0，启用 `discovery` 功能，包含组播与 HTTPS。上游提交固定在 [prepare.sh](prepare.sh)，其余 Rust 依赖由 [Cargo.lock](Cargo.lock) 锁定。
- 更新依赖时先审查上游变化，在干净的 `.upstream` 目录上重新运行准备脚本，核对锁文件和离线测试结果。勿提交 `.upstream` 或 `target`。
- 本项目按 [Apache License 2.0](LICENSE) 发布。LocalSend 由 LocalSend 项目贡献者维护，遵循[上游许可](https://github.com/localsend/localsend/blob/c9c3e3fc01fbf96a835838b067a30f51787344bc/LICENSE)。本仓库通过路径依赖引用上游，未复制上游源文件。
