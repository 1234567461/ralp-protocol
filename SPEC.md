# RALP 协议规格

**RALP — Remote Security Login Terminal/Desktop Protocol**
远程登录终端/桌面协议（客户端 A ↔ 服务端 B），规格版本 **v1.1**

> 本规格把拟人化对话流程翻译为计算机可实现的握手、认证、会话与断线恢复规则。
> 参考实现见 `ralp/`（Python）。
>
> **命名提示**：Intel 的 CPU 功耗接口叫 RAPL（Running Average Power Limit），
> 与本协议的 RALP 无关；搜索资料时注意字母顺序。

## 0. v1.1 相对 v1.0 的变更（安全相关）

| 变更 | 原因 |
|------|------|
| 会话密钥改为 X25519 ECDHE + HKDF-SHA256 | v1.0 用明文 nonce 拼 SHA-256 派生，任何看到握手的人都能算出密钥，没有前向保密 |
| 新增 `HOST_PROOF`：Ed25519 对 transcript 签名 | v1.0 的"指纹"是硬编码常量，无法检测 MITM，且没有把身份绑定到会话 |
| 主机核验前移到 `AUTH` 之前 | v1.0 先交密码再验身份，顺序是反的 |
| 新增 `CLIENT_FINISHED` / `SERVER_FINISHED` | 确认双方派生出同一把密钥，并绑定 transcript |
| 帧长度上限 `MAX_FRAME`、读超时 | v1.0 无上限无超时，一条畸形帧或挂起的半帧即可耗尽内存/占死槽位 |
| 会话 ID 128 bit + 格式校验，重连一次性 token | v1.0 32 bit ID 可枚举，且 `previous_session_id` 直接拼路径，可路径穿越 |
| 严格状态机 + `PROTOCOL_ERROR` | v1.0 接受任意顺序消息，缺字段直接 `KeyError` 崩线程 |
| `CLIENT_HELLO.versions` 版本协商 + v1.0 兼容层 | 过渡期要让旧部署能连上，且降级必须显式、可审计、可关闭（第 11 节） |

## 1. 设计目标

- 协商双方支持的算法与协议版本；
- 用 ECDHE 协商每会话独立密钥，具备前向保密；
- 用户名 + 密码凭证经会话加密传输，且只能在主机身份核验通过后提交；
- 服务端用慢哈希存储密码，不存明文；
- 失败次数限速、来源记录、超限拉黑、全程审计日志；
- 主机身份用长期公钥签名核验，不匹配判定中间人并拒绝；
- 断线保存会话日志与状态，重连凭一次性令牌恢复；
- 会话可承载终端（Terminal）或图形桌面（Desktop）两种形态。

## 2. 算法分工（必须区分）

| 角色 | 算法 | 性质 | 在 RALP 中的用途 |
|------|------|------|------------------|
| 密钥协商 | X25519（ECDHE） | 双方各出临时密钥，得同一共享秘密 | 提供前向保密，密钥不经线路传输 |
| 密钥派生 | HKDF-SHA256 | 从共享秘密派生定长密钥 | 分别派生会话密钥与确认密钥（不同 `info`） |
| 密钥确认 | HMAC-SHA256 | 带密钥的完整性校验 | `CLIENT_FINISHED` / `SERVER_FINISHED` |
| 主机身份 | Ed25519 | 签名/验签 | 对握手 transcript 签名，指纹 = 公钥 SHA-256 |
| 摘要 | SHA-256 | 单向不可逆 | 指纹、transcript、盐 |
| 会话加密 | AES-256-GCM | 可逆，带认证标签 | 加密凭证与后续会话数据 |
| 密码存储 | bcrypt（慢哈希） | 单次成本高、逆向极慢 | 服务端保存登录密码 |

注意：SHA-256 **不是加密算法**，不能用于可逆加密；密码不能只用 SHA-256 存储。
SHA-256 也不能用来"把双方 nonce 拼起来当密钥"——那不是密钥协商。

## 3. 消息帧格式

所有消息为 JSON 文本，前缀 4 字节大端长度，便于流式读取。

```
[4 字节长度 N][N 字节 UTF-8 JSON]
```

- `N` 必须满足 `0 < N <= MAX_FRAME`（默认 1 MiB），否则立即以
  `PROTOCOL_ERROR: frame_too_large` 断开，**不得先按 N 分配缓冲**；
- 读取方必须有读超时：握手阶段 20 s，认证后空闲 900 s（实现可调）；
- 帧体必须是合法 UTF-8 JSON 对象，否则 `bad_json`；声明为字符串数组的字段必须是字符串列表，必填字符串字段不得为空，类型不符按 `bad_frame` 拒绝。

JSON 通用字段：

| 字段 | 类型 | 说明 |
|------|------|------|
| `type` | string | 消息类型（见第 5 节） |
| `session_id` | string | 32 位小写 hex（128 bit）；握手阶段可为空 |
| `seq` | int | 递增序号，用于排序、丢包检测与 AUTH 的附加认证数据 |
| `payload` | object | 各类型具体字段 |

## 4. 状态机

```
INIT ──CLIENT_HELLO──▶ NEGOTIATE ──SERVER_HELLO + HOST_PROOF──▶ HOST_VERIFY
                                                                   │
                                                     CLIENT_FINISHED / SERVER_FINISHED
                                                                   ▼
                                                                 AUTH
                                                     AUTH_OK  ─────┴───── AUTH_FAIL（计数/锁定）
                                                                   ▼
                                                                SESSION
                                                     SESSION_START / RECONNECT / DISCONNECT
```

**顺序不可交换**：主机身份（`HOST_PROOF`）必须在 `AUTH` 之前完成；
任何阶段收到不属于该阶段的消息，一律 `PROTOCOL_ERROR: unexpected_message` 并断开。

## 5. 消息类型与流程

### 5.1 CLIENT_HELLO（A → B）

```json
{
  "type": "CLIENT_HELLO",
  "seq": 1,
  "session_id": "",
  "payload": {
    "client_os": "macOS",
    "client_suite_version": "1.1",
    "algorithms": ["AES-256-GCM"],
    "versions": ["1.1", "1.0"],
    "client_nonce": "<base64, 32 字节随机>",
    "client_ecdh_pub": "<base64, X25519 公钥 32 字节>"
  }
}
```

`versions` 是版本声明（第 11 节）；v1.0 客户端不带该字段，也不带 `client_ecdh_pub`。

### 5.2 SERVER_HELLO（B → A）

```json
{
  "type": "SERVER_HELLO",
  "seq": 1,
  "session_id": "<新会话 ID>",
  "payload": {
    "server_suite_version": "1.1",
    "shared_algorithms": ["AES-256-GCM"],
    "server_nonce": "<base64, 32 字节随机>",
    "server_ecdh_pub": "<base64, X25519 公钥 32 字节>",
    "session_id": "<同上>",
    "negotiated_version": "1.1",
    "supported_versions": ["1.1", "1.0"]
  }
}
```

密钥派生（双方独立计算，不传输密钥本身）：

```
shared      = X25519(own_private, peer_public)
salt        = SHA-256("RALP-v1|salt|" ‖ client_nonce ‖ "|" ‖ server_nonce)
session_key = HKDF-SHA256(shared, salt, "RALP-v1 session key", 32)
finished_key= HKDF-SHA256(shared, salt, "RALP-v1 finished key", 32)
```

transcript（规范化，按字段名排序，供签名与密钥确认绑定）：

```
version, client_nonce, server_nonce, client_ecdh, server_ecdh, session_id
transcript = SHA-256("RALP-v1|transcript|\n" ‖ 每行 key=value)
```

### 5.3 HOST_PROOF（B → A）主机身份证明

紧跟在 `SERVER_HELLO` 之后发出，**先于任何凭证提交**：

```json
{
  "type": "HOST_PROOF",
  "seq": 2,
  "session_id": "<会话 ID>",
  "payload": {
    "fingerprint": "<SHA-256(host_public) hex>",
    "host_public": "<base64, Ed25519 公钥 32 字节>",
    "signature": "<base64, Ed25519(transcript)>"
  }
}
```

客户端校验三步，任一失败立即断开（`bad host signature` / `fingerprint mismatch`）：

1. `SHA-256(host_public) == fingerprint`（消息内自洽）；
2. `Ed25519.verify(host_public, signature, transcript)`（绑定本次会话）；
3. `fingerprint == 本地 pin`；首次连接无 pin 时按 TOFU 记录，并提示需带外确认。

签名把主机身份绑到 `client_nonce + server_nonce + 双方临时公钥 + session_id`，
攻击者替换临时公钥就无法复用原签名；替换主机公钥则指纹不匹配。

### 5.4 CLIENT_FINISHED / SERVER_FINISHED 密钥确认

```
CLIENT_FINISHED.mac = HMAC-SHA256(finished_key, "client finished|" ‖ transcript)  (base64)
SERVER_FINISHED.mac = HMAC-SHA256(finished_key, "server finished|" ‖ transcript)  (base64)
```

服务端先校验客户端 MAC，再回自己的 MAC；客户端校验失败视为中间人或派生不一致并断开。
两方向标签不同，防止反射。

### 5.5 AUTH（A → B）提交凭证

```json
{
  "type": "AUTH",
  "seq": 3,
  "session_id": "<会话 ID>",
  "payload": {
    "username": "root",
    "credential": { "nonce": "<base64>", "ciphertext": "<base64>" }
  }
}
```

- 附加认证数据 `AD = "AUTH|<session_id>|<seq>"`，把密文绑定到会话与序号；
- 服务端校验流程：
  1. 用 `session_key` 解密并校验 GCM 标签与 AD；
  2. 取该用户慢哈希摘要，用相同参数校验提交密码；
  3. 用户不存在或密文非法时，**仍执行一次等时慢哈希**，避免用户名枚举；
  4. 一致 → 成功；不一致 → 计入失败次数。

### 5.6 AUTH_OK / AUTH_FAIL（B → A）

```json
{ "type": "AUTH_OK", "seq": 3, "session_id": "<会话 ID>", "payload": { "message": "welcome" } }
```

```json
{ "type": "AUTH_FAIL", "seq": 3, "session_id": "<会话 ID>",
  "payload": { "attempts_left": 2, "reason": "bad_credential" } }
```

防护规则：

- 单连接剩余尝试 3 次，用尽断开；
- 同一来源 1 小时内失败超过 100 次 → 拉黑（带过期时间，到期自动解除）；
- 同一账号 1 小时内失败超过 10 次 → 锁定该账号（独立维度，防止换 IP 继续刷）；
- `reason` 不区分"用户不存在"与"密码错误"；拉黑时返回同一个 `bad_credential`；
- 全部事件写入审计日志（时间、来源、用户、结果、会话 ID）。

### 5.7 SESSION_START（A → B）

```json
{ "type": "SESSION_START", "seq": 4, "session_id": "<会话 ID>",
  "payload": { "mode": "terminal" } }
```

`mode` 只接受 `terminal` / `desktop`，其它值返回 `PROTOCOL_ERROR: unsupported_mode`。
成功后服务端下发一次性重连令牌：

```json
{ "type": "SESSION_START", "seq": 4, "session_id": "<会话 ID>",
  "payload": { "session_id": "<会话 ID>", "mode": "terminal",
               "status": "ready", "reconnect_token": "<32 字节随机>",
               "negotiated_version": "1.1" } }
```

服务端只保存令牌的 SHA-256，不保存明文。

### 5.8 断线与 RECONNECT

断线处理：

1. 中断时把当前日志、会话状态、断开原因写入持久化存储；
2. 重连必须重新完成 5.1–5.6（握手、主机核验、密钥确认、重新认证）；
3. 然后发送：

```json
{ "type": "RECONNECT", "seq": 6, "session_id": "<新会话 ID>",
  "payload": { "previous_session_id": "<旧会话 ID>", "reconnect_token": "<上次下发的令牌>" } }
```

4. 服务端校验四件事才允许恢复：会话 ID 格式合法、令牌哈希匹配、
   **该会话属于当前已认证用户**、令牌未被使用过；
5. 返回上次断开原因与会话状态：

```json
{ "type": "RECONNECT", "seq": 6, "session_id": "<新会话 ID>",
  "payload": { "found": true, "previous_reason": "simulated drop",
               "previous_state": { "mode": "terminal", "username": "root" } } }
```

6. 令牌一次性：使用后即失效，重放返回 `found: false`；
7. 旧会话密钥随旧连接销毁，重连使用新密钥。

## 6. 安全要求（实现注意）

- **传输层**：RALP 消息帧应跑在 TLS 1.2+ 隧道之上；原型使用本地自签证书并关闭链校验，生产环境必须使用受信任 CA 证书，开启证书链校验与主机名校验；
- **前向保密**：会话密钥来自 X25519 ECDHE 的临时密钥，连接结束即丢弃；不依赖任何明文材料可直接计算；
- **主机身份**：Ed25519 长期私钥存 `data/host_key.pem`（0600）；指纹首次带外确认（TOFU），之后每次连接校验，变更即告警；
- **凭证**：只在主机身份核验通过后提交；AES-GCM 的 AD 绑定 `session_id + seq`，跨会话重放会解密失败；
- **密码存储**：bcrypt + 唯一随机盐；禁止明文、禁止裸 SHA-256 存密码；
- **审计**：登录成功/失败、锁定、协议错误、断线与重连均落日志；内存审计日志保留最近 10000 条；
- **枚举防护**：会话 ID 128 bit 随机；错误提示统一；用户不存在时做等时慢哈希。

### 6.1 未覆盖的攻击面（明确列出）

- 不防御对端主机被完全控制（此时长期私钥已泄露）；
- 不做流量分析防护（消息长度与时间特征仍可观察）；
- TOFU 首次连接仍可能被中间人利用，需要带外核对指纹；
- 队列与并发限制只能缓解，不能阻止分布式拒绝服务；
- 开启 v1.0 兼容时，主动 MITM 可以把连接压回无前向保密的旧档位（第 11.3 节）。

## 7. 并发与性能

- **连接模型**：每条连接独立处理（原型为守护线程），accept 循环不被单条连接阻塞；
- **槽位与排队**：`MAX_CONCURRENT` 限制同时处理的连接数（含 TLS 握手，避免绕过）；
  槽位占满后新连接进入 FIFO 队列，分配票号与位置，前一条释放槽位后按顺序唤醒；
  队列超 `MAX_QUEUE` 直接拒绝，排队超过 `QUEUE_TIMEOUT`（默认 30 s）放弃；
- **共享状态**：失败计数、拉黑集合、审计日志、会话表、等待队列由互斥锁保护；
- **帧读取**：`FrameReader` 用读偏移 + 周期性整理复用缓冲，避免逐帧整块拷贝；
- **传输选项**：`TCP_NODELAY` 关闭 Nagle，握手与认证小包即时发出；
- **成本边界**：认证吞吐主要受慢哈希（bcrypt/Argon2）约束；帧序列化与连接调度不是瓶颈；
- **扩展方向**：更高并发可切换 asyncio/NIO 或有界线程池；消息格式保持长度前缀 JSON，便于跨语言实现。

## 8. 用户与密码存储

- 用户表持久化到 `data/users.json`；密码仅存慢哈希摘要（bcrypt + 随机盐）；
- 服务端在认证前检测 `users.json` 修改时间，变更即热重载，改密码无需重启；
- 管理命令先做本地管理员鉴权（密码不回显，可用 `RALP_ADMIN_PASSWORD` 环境变量传入）；
- 管理员哈希单独存 `data/admin.json`；生产环境应叠加系统级执行权限限制。

## 9. 目录与原型

```
ralp-protocol/
├── SPEC.md            # 本规格
├── README.md          # 运行说明
├── bin/
│   ├── ralp-admin     # 管理命令包装脚本
│   └── build-zip.sh   # 构建源码 zip 打包
├── tests/             # 帧、密码学、端到端握手与版本互通测试
├── web/
│   ├── index.html     # 公开下载页（静态）
│   └── serve.py       # 静态文件服务
├── requirements.txt
└── ralp/
    ├── crypto.py      # X25519/HKDF/Ed25519/AES-GCM/bcrypt
    ├── protocol.py    # 消息帧、FrameReader、状态机常量、严格解析
    ├── legacy_v10.py  # v1.0 兼容握手（显式开启，无前向保密）
    ├── tlsutil.py     # TLS 上下文、自签证书生成
    ├── server.py      # 服务端: 版本协商/握手/认证/限速/会话/重连
    ├── client.py      # 客户端原型
    ├── applog.py      # 控制台 + 文件双写日志
    ├── admin.py       # 用户与密码管理命令
    └── bench.py       # 并发吞吐与延迟基准
```

## 10. 与 SSH / TLS 的关系

RALP 的握手与认证目标与 SSH 高度重叠，实现时应能回答"为什么不直接用 SSH"：

| 能力 | SSH | RALP |
|------|-----|------|
| 密钥协商 | curve25519-sha256 等 | X25519 + HKDF（同类） |
| 主机身份 | Ed25519 host key + known_hosts | Ed25519 host key + TOFU pin（同类） |
| 用户认证 | 公钥/密码/键盘交互 | 密码，慢哈希入库 |
| 会话形态 | 终端、端口转发、X11 | 终端 + 桌面（协议内声明） |
| 断线恢复 | 无（靠 tmux 等） | 协议内保存状态与原因，一次性令牌恢复 |
| 并发排队 | 无（靠 sshd MaxStartups） | 内建槽位 + FIFO 票号 |

RALP 的差异化价值在**协议内的会话状态恢复 + 桌面形态 + 内建排队限流**，
不在重新发明密钥协商。除非这些能力是刚需，生产环境优先选 SSH。

## 11. 版本协商与 v1.0 兼容

### 11.1 协商规则

- 客户端在 `CLIENT_HELLO` 中携带 `versions`（如 `["1.1","1.0"]`）与 `client_ecdh_pub`；
- 服务端从"客户端声明 ∩ 服务端支持"中取最高版本，并把它写进 `SERVER_HELLO.negotiated_version`；
- 无公共版本时回 `PROTOCOL_ERROR(code=no_shared_version)`，不得猜测。

判定逻辑（服务端）：

| 收到的 `CLIENT_HELLO` | 服务端允许 v1.0 | 结果 |
|----------------------|-----------------|------|
| 有 `client_ecdh_pub`，`versions` 含 `1.1` 或缺失 | — | v1.1 流程 |
| 无 `client_ecdh_pub`，`versions` 含 `1.0` | 是 | v1.0 兼容流程 |
| 无 `client_ecdh_pub` | 否 | `no_shared_version` |

客户端对应的判定：`SERVER_HELLO` 中缺少 `server_ecdh_pub` 即视为服务端只会 v1.0；
若客户端 `allow_legacy=False` 或 `require_v11=True`，必须直接断开而不是继续。

### 11.2 v1.0 兼容流程（`legacy_v10.py`）

`CLIENT_HELLO → SERVER_HELLO(server_nonce) → KEY_EXCHANGE(client_nonce) → KEY_EXCHANGE(salt, session_id) → AUTH → AUTH_OK → FINGERPRINT → SESSION_START`

- 会话密钥：`SHA-256(salt ‖ client_nonce ‖ server_nonce ‖ "RALP-v1")`，与 v1.0 逐字节一致；
- `AUTH` 的 GCM 关联数据为常量 `b"AUTH"`（v1.0 无 `session_id`/`seq` 绑定）；
- 主机指纹为公开常量 `b"ralp-server-host-key-material-v1"` 的摘要，不构成身份认证；
- 认证、限速、锁定、会话持久化、重连令牌沿用 v1.1 实现，因此兼容路径不会顺带削弱账号风控。

### 11.3 降级风险与开关

v1.0 路径**没有前向保密**，攻击者抓包即可重算会话密钥，也可对会话做主动 MITM；
更关键的是，允许降级本身给了攻击者"剥离 1.1 能力"的施力点。因此：

- 服务端 `RALP_REQUIRE_V11=1`（或 `RalpServer(allow_v1_0=False)`）关闭 v1.0；
- 客户端 `--require-v11` / `require_v11=True` 拒绝回落；
- 任何一次降级都必须写审计日志（`legacy_v10` 事件），客户端本地日志同时给出告警；
- 全部节点升级完成后应关闭兼容，把 v1.0 支持当作过渡特性而非长期能力。

## 12. 许可证

MIT License，见 `LICENSE`。
