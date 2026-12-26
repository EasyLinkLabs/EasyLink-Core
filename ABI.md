# EasyLink 原生接口 v1

[桥接层](src/bridge.rs) 从调用者复制以 NUL 结尾的 UTF-8 JSON。每个任务独立运行，同一指针上的操作须串行执行。

| 导出函数 | 使用方式 |
| --- | --- |
| `el_start_v1(request)` | 启动任务并返回句柄。返回空指针表示请求无效或工作线程启动失败。 |
| `el_poll(job)` | 取一条 JSON 事件，空指针表示暂时没有事件。收到 `finished` 或 `failed` 后停止轮询。 |
| `el_free(event)` | 释放每条非空事件字符串，仅释放一次。 |
| `el_command(job, command)` | 返回值表示命令是否入队。操作结果以事件为准。 |
| `el_close(job)` | 释放一次句柄。运行中关闭会触发异步清理，关闭后不得再使用该句柄。 |

## 发现与连接

- `{"action":"scan"}` 监听附近的 HTTPS 设备，最多 8 秒或 128 个。每台设备产生一条 `peer` 事件，包含 `alias`、`icon`、`mobile`、`endpoint` 和 `fingerprint`。重名设备按指纹区分。组播通告中的名称和指纹都是对方声明，用户仍需核对。
- `{"action":"verify","endpoint":"192.168.1.20:53317","fingerprint":"…"}` 使用二维码内的地址和 64 位十六进制指纹发起双向 TLS 认证。只接受 RFC 1918 IPv4 地址和 1024 以上（含）的端口。只请求 LocalSend v2 的设备信息，不走代理、不跟随重定向，最多读取 8 KiB 响应体，网络超时 5 秒，生成临时证书另计。
- 核对成功返回 `peer`。调用方仍应检查二维码格式、时效和设备别名，送出文件时再次使用相同指纹。失败返回 `failed` 及可展示的 `message`。

## 本机文件身份与图标

`listen` 和 `send` 接受可选的 `identity` 与 `icon`。省略身份（或传入 `null`）时，每个任务仍创建新的临时证书。使用稳定身份的客户端应先确保平台提供安全存储。

1. 首次配置时单独调用 `{"action":"fileIdentity"}`。它每次生成一份新的 LocalSend 自签证书，仅通过当前本机句柄返回 `fileIdentity` 和 `finished`。事件包括 `certificate`（单张 PEM 证书）、`key`（PKCS#8 PEM 私钥）和 `fingerprint`（证书 DER 的 SHA-256，64 位大写十六进制）。私钥由系统随机源生成，当前上游采用 RSA-2048。
2. 在系统安全存储中保存这三个字段。恢复时可向 `checkFileIdentity` 请求传入 `identity`，值为这三个字段组成的对象，或完整的 `fileIdentity` 事件。成功仅返回 `{"type":"fileIdentityChecked","fingerprint":"…"}` 和 `finished`。生成和预检都不会启动网络服务。
3. 将上述对象作为 `listen` 或 `send` 请求的 `identity` 传入。两端都复用各自的本机身份，可让同一台设备在发送和接收时使用同一指纹。`send.fingerprint` 始终是**对方**的证书指纹，`send.identity.fingerprint` 是**本机**的指纹。
4. 每次接入时会核对证书有效期、自签名、证书指纹及私钥匹配关系。材料损坏、替换或用途标记错误会被拒绝，格式无法解析时直接返回空句柄。客户端不应自动覆盖旧身份或延续旧信任，应让用户明确选择恢复、重置或临时使用。重置时关闭旧任务，删除安全存储里的旧身份，重新生成并与对端核对。

**保密要求**　只有调用者负责持久化，核心不会将私钥写入文件。不得在二维码、组播、网络请求、普通偏好设置、日志或异常上报中包含身份对象、含身份的请求或生成事件。分享时按需构造只含地址、名称和公开指纹等必要字段的新对象。及时调用 `el_free` 和 `el_close`，并清理调用方的临时数据。桥接层会擦除交还的事件缓冲区，但无法保证 Dart、TLS 库或其他进程内副本被同步清除。稳定指纹会随接收服务通告，局域网内的观察者可据此关联设备。

| `icon` | `mobile` | LocalSend `deviceType` | LocalSend `deviceModel` |
| --- | --- | --- | --- |
| `phone` | true | mobile | EasyLink Phone |
| `tablet` | true | mobile | EasyLink Tablet |
| `desktop` | false | desktop | EasyLink Desktop |
| `laptop` | false | desktop | EasyLink Laptop |

省略图标时，Android 和 iOS 默认用 `phone`，其他系统默认用 `desktop`。例如 `{"action":"listen","alias":"我的笔记本","icon":"laptop"}`。本机通告、设备信息和发送请求使用标准 LocalSend v2 字段。对方没有易连型号时按 `deviceType` 回退为手机或电脑。图标、名称和地址均不可用于授权。

## 文件传输

发送任务使用 `{"action":"send","alias":"手机","endpoint":"192.168.1.20:53317","fingerprint":"…","files":["/path/a","/path/b"]}`。事件依次覆盖准备进度、`waiting` 等待确认、每个获批文件的 `sending`、发送进度及 `sent`。一次最多 512 个普通文件。

接收任务使用 `{"action":"listen","alias":"电脑"}`。持续监听直到关闭句柄，单次会话结束后可继续接收其他请求。

| 事件 | 数据和含义 |
| --- | --- |
| `listening` | `port`、`icon`、`mobile` 和当前接收实例的 `fingerprint`。 |
| `offer` | `id`、`alias`、`icon`、`mobile`、`fingerprint`、`files`。每个文件包含 `name` 和 `size`。客户端逐个会话询问用户。 |
| `prepare` | 接受时设置 `onDemand: true` 后，按 id 和 index 请求目标，最多同时处理四个。回复 `{"action":"prepared","id":"…","index":0,"handle":{"fd":9,"dev":1,"ino":2}}`，无法直写时 handle 为 null。 |
| `publish` | `id` 和 `index`。安卓直写的单个文件已校验、同步，等待本机发布。 |
| `received` | `id`、`index` 和 `direct`。普通接收返回最终 `path`，同名自动加序号。直写时 `direct: true`、`path: null`，客户端按索引使用本机存储句柄。 |
| `done` | 收到会话 `id` 下的所有文件。 |
| `error` | `id` 和 `message`。预检空间不足另含 `code="insufficient_space"`、`required` 和 `available`（字节）。 |

`offer.fingerprint` 取自发送方在双向 TLS 握手中实际出示的证书。未出示证书或声明与证书不符时不会产生 `offer`。这证明了证书持有关系，仍需用户确认首次配对和每次收件。普通 `scan` 返回的 `peer` 不能作为已认证设备，稳定身份也不授予音视频权限。

接收任务通过 `{"action":"accept","id":"…","directory":"/existing/directory"}` 选择已有文件夹，通过 `{"action":"reject","id":"…"}` 拒绝。取消接收使用 `{"action":"cancel","id":"…"}`，取消发送使用 `{"action":"cancel"}`。发送端取消后以 `failed` 结束，接收端当前会话用 `error` 报告中断。已保存的完整文件会保留，尚未发布的临时文件会清理。网络中断时，对端可能需要等到超时后才能释放会话。

### 存储与校验

- 对端通告 EL3 时可在发送命令中设置 `streaming: true`。达到 8 MiB 的文件随数据流附加 SHA-256，其余走标准预校验路径。每次都从头传输，不再保存或协商断点。
- Windows 可在 `accept` 中提供随机的 32 位十六进制 `stagingKey`，仅用于标识本次写入的临时文件。
- Android 可在 `accept` 中提供与文件顺序一致的 `downloads` 数组。每项为本机新建的待发布文件的 `{fd,dev,ino}` 或 `null`。这些字段不得从远端取得。客户端保持原描述符打开，核心独立打开并检查文件身份和空文件状态。无法使用时走普通接收路径，客户端应丢弃未使用的待发布文件。
- 收到 `publish` 后，客户端发布该项并回复 `{"action":"published","id":"…","index":0,"ok":true}`，发布失败传 `false`。只有成功后核心才确认上传。会话中断时客户端需关闭剩余描述符并清除未发布项。

### 进度与重试

```json
{"type":"progress","phase":"send","bytes":262144,"total":524288,"index":0,"count":2,"name":"照片.jpg","fileBytes":262144,"fileTotal":400000}
```

- `phase` 为 `hash`、`send` 或 `receive`。接收事件另含会话 `id`。每阶段整批约每 100 毫秒最多一次更新，最后一块立即通知。空文件批次的 `total` 可以为零。
- `bytes` 表示该阶段累计哈希、交给 HTTP 层或写入临时文件的字节数。`total` 表示该阶段总字节数。`hash` 阶段只统计发送前检查的文件，跳过随传输校验的文件，`index` 和 `count` 仍按原批次计算。发送阶段统计所有获准发送的文件。进度到达总量后仍需等待确认。
- `index` 从 0 开始。发送端按原始 `files` 编号，接收端按本机的 `offer.files` 编号。两端顺序可能不同。`count` 是该列表长度。多个写入并发进行时，`fileBytes` 与 `fileTotal` 只描述当前更新的文件。
- `sending` 和 `sent` 均含 `name` 与 `index`。仅在收到 `sent` 后标记该索引完成。失败时用未确认的索引构造新的发送列表，重试任务重新从 0 编号。若最后一次确认在网络中丢失，重试可能产生副本，但不会覆盖同名文件。

## 仅本机媒体服务使用的临时身份

`{"action":"identity"}` 每次新建独立的临时 TLS 身份，通过当前句柄返回一条 `identity` 事件和 `finished`。`certificate` 和 `key` 分别为 PEM 证书和私钥，`fingerprint` 为证书 SHA-256 的十六进制表示。调用方不得保存、转发、打印或记录私钥及整条事件。此操作不启动网络服务，不复用文件传输身份。

## 实况照片

`action: "motion"` 只在本机发起。文件传输协议和原件内容保持不变。输入为本地绝对路径 `path`，Android 也可使用带设备号、inode 和大小的已验证只读文件描述符引用。相册、系统文件提供方的授权与资源回收由客户端管理。识别、提取视频和转换使用可寻址文件，媒体内容按 128 KiB 分块读写，不限制文件总大小。单个元数据表有独立的安全预算，目标容器的长度字段、可用空间及文件系统仍可能限制导出。核心在目标目录写入临时文件，写完后以新名称发布，失败时清理未完成的产物。

| operation | 输入 | motion 事件 |
| --- | --- | --- |
| inspect | path | embedded、identifier、format、timestampUs、hdr、still、movie、directTargets、audio、audioCodec、audioRate |
| preview | path、可选的配对视频 video、临时目录 directory | paths 包含一段未转码的视频 |
| export | path、可选的配对视频 video、directory、target | paths 包含新的单文件或照片与 MOV |

inspect 的 directTargets 仅包含经元数据和视频位置校验、可以直接保留的目标。format 仅说明识别出的容器。audio 为 none、unknown、compatible 或 nonstandard，兼容性提示不会触发转码。导出相同格式时重新校验原件，符合条件的文件原样复制到新文件。荣耀 JPEG 使用 Google 格式，旧机型可选择华为格式。

target 支持 google、xiaomi、samsung、vivo、oppo、oneplus、huawei、honor、apple。配对标识互相冲突时拒绝转换。目录必须已存在。发生重名时，配对文件统一使用新后缀，已有文件不会被覆盖。客户端不会把本地路径、配对标识或预览文件附加到网络协议中。

接收端可以在 `listen` 中设置可选的 `motionTarget`，取值与 `target` 相同。只有 HTTPS 设备信息包含这个格式提示，例如 `EasyLink Phone MP1/xiaomi EL3`，组播发现保持原有格式。发送端执行 `verify` 并核对证书指纹后，可以从 `peer` 事件读取 `motionTarget`。格式提示只用于推荐转换方式，不能授予文件访问权限。对端未提供或给出未知值时省略该字段，智能发送保留原件。
