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

- `{"action":"scan"}` 监听附近的 HTTPS 设备，最多 8 秒或 128 个。每台设备产生一条 `peer` 事件，包含 `alias`、`mobile`、`endpoint` 和 `fingerprint`。重名设备按指纹区分。组播通告中的名称和指纹都是对方声明，用户仍需核对。
- `{"action":"verify","endpoint":"192.168.1.20:53317","fingerprint":"…"}` 使用二维码内的地址和 64 位十六进制指纹发起双向 TLS 认证。只接受 RFC 1918 IPv4 地址和 1024 以上（含）的端口。只请求 LocalSend v2 的设备信息，不走代理、不跟随重定向，最多读取 8 KiB 响应体，网络超时 5 秒，生成临时证书另计。
- 核对成功返回 `peer`。调用方仍应检查二维码格式、时效和设备别名，送出文件时再次使用相同指纹。失败返回 `failed` 及可展示的 `message`。

## 文件传输

发送任务使用 `{"action":"send","alias":"手机","endpoint":"192.168.1.20:53317","fingerprint":"…","files":["/path/a","/path/b"]}`。事件依次覆盖准备进度、`waiting` 等待确认、每个获批文件的 `sending`、发送进度及 `sent`。一次最多 512 个普通文件。

接收任务使用 `{"action":"listen","alias":"电脑"}`。持续监听直到关闭句柄，单次会话结束后可继续接收其他请求。

| 事件 | 数据和含义 |
| --- | --- |
| `listening` | `port` 和当前接收实例的 `fingerprint`。 |
| `offer` | `id`、`alias`、`fingerprint`、`files`。每个文件包含 `name` 和 `size`。客户端逐个会话询问用户。 |
| `received` | `id`、`index` 和最终实际保存的 `path`。同名冲突自动加序号。 |
| `done` | 收到会话 `id` 下的所有文件。 |
| `error` | `id` 和 `message`。预检空间不足另含 `code="insufficient_space"`、`required` 和 `available`（字节）。 |

接收任务通过 `{"action":"accept","id":"…","directory":"/existing/directory"}` 选择已有文件夹，通过 `{"action":"reject","id":"…"}` 拒绝。取消接收使用 `{"action":"cancel","id":"…"}`，取消发送使用 `{"action":"cancel"}`。发送端取消后以 `failed` 结束，接收端当前会话用 `error` 报告中断。已保存的完整文件会保留，尚未发布的临时文件会清理。网络中断时，对端可能需要等到超时后才能释放会话。

### 进度与重试

```json
{"type":"progress","phase":"send","bytes":262144,"total":524288,"index":0,"count":2,"name":"照片.jpg","fileBytes":262144,"fileTotal":400000}
```

- `phase` 为 `hash`、`send` 或 `receive`。接收事件另含会话 `id`。每阶段整批约每 100 毫秒最多一次更新，最后一块立即通知。空文件批次的 `total` 可以为零。
- `bytes` 表示该阶段累计哈希、交给 HTTP 层或写入临时文件的字节数。`total` 表示该阶段总字节数，若对方仅批准部分文件，发送阶段只统计已批准的部分。进度到达总量后仍需等待确认。
- `index` 从 0 开始。发送端按原始 `files` 编号，接收端按本机的 `offer.files` 编号。两端顺序可能不同。`count` 是该列表长度。多个写入并发进行时，`fileBytes` 与 `fileTotal` 只描述当前更新的文件。
- `sending` 和 `sent` 均含 `name` 与 `index`。仅在收到 `sent` 后标记该索引完成。失败时用未确认的索引构造新的发送列表，重试任务重新从 0 编号。若最后一次确认在网络中丢失，重试可能产生副本，但不会覆盖同名文件。

## 仅本机媒体服务使用的临时身份

`{"action":"identity"}` 每次新建独立的临时 TLS 身份，通过当前句柄返回一条 `identity` 事件和 `finished`。`certificate` 和 `key` 分别为 PEM 证书和私钥，`fingerprint` 为证书 SHA-256 的十六进制表示。调用方不得保存、转发、打印或记录私钥及整条事件。此操作不启动网络服务，不复用文件传输身份。
