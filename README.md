# RALP

**RALP — Remote Security Login Terminal/Desktop Protocol** — 远程安全登录终端 / 桌面协议的 Python 参考实现与协议规格。

> 名称注意：Intel 的 CPU 功耗接口叫 **RAPL**（Running Average Power Limit），
> 与本协议 RALP 字母顺序不同、毫无关系。

## 功能

- X25519 ECDHE + HKDF-SHA256 协商每会话密钥，具备前向保密；AES-256-GCM 加密会话数据；
- Ed25519 主机身份：对握手 transcript 签名，指纹来自真实公钥，**在提交密码之前**完成核验；
- HMAC 双向密钥确认（`CLIENT_FINISHED` / `SERVER_FINISHED`），绑定 transcript；
- bcrypt 慢哈希认证，失败按来源 + 账号双维度限速、带过期拉黑，全程审计日志；
- 断线状态与原因持久化，重连凭**一次性令牌**恢复，且必须绑定同一已认证用户；
- 帧长度上限、读超时、严格状态机、统一 `PROTOCOL_ERROR`，畸形帧不会拖死服务；
- TLS 1.2+ 传输加密通道，本地自签证书自动生成；协议层会话密钥与认证保持独立；
- 多线程并发处理 + FIFO 排队取票（槽位上限、队列容量、票号位置、排队超时）；
- 用户与密码本地管理命令，管理员鉴权，`users.json` 热重载；
- 并发吞吐 / 延迟基准；静态下载页 `web/`。

## 协议版本

当前规格 **v1.1**，相对 v1.0 的破坏性变更（全长说明见 `SPEC.md` 第 0 节）：

| 项 | v1.0 | v1.1 |
|----|------|------|
| 会话密钥 | 明文 nonce 拼 SHA-256（无前向保密） | X25519 ECDHE + HKDF |
| 主机核验 | 硬编码"指纹"，且在 AUTH 之后 | Ed25519 签名 + TOFU pin，在 AUTH 之前 |
| 密钥确认 | 无 | 双向 HMAC Finished |
| 会话 ID | 32 bit，可枚举、可路径穿越 | 128 bit + 格式校验 |
| 重连 | 报 ID 即可 | 一次性令牌 + 用户绑定 |
| 帧/超时 | 无上限无超时 | 1 MiB 上限 + 读超时 |

### 版本协商与 1.0 ↔ 1.1 双向兼容

`CLIENT_HELLO` 增加 `versions` 字段声明自己支持的版本，服务端在公共版本里取最高者：

- **1.1 ↔ 1.1**：走 ECDHE + `HOST_PROOF` + 双向 Finished；
- **1.0 客户端 → 1.1 服务端**：旧客户端不带 `versions` 和 `client_ecdh_pub`，服务端判定为 v1.0，回落旧握手（`KEY_EXCHANGE` / 明文 nonce 派生 / 后置 `FINGERPRINT`），复用同一套用户表、限速、会话持久化；
- **1.1 客户端 → 1.0 服务端**：客户端收到不带 `server_ecdh_pub` 的 `SERVER_HELLO` 后自动回落 v1.0 流程，并在日志里打印"无前向保密、无主机签名"告警。

降级可控、可审计，不会静默发生：

```bash
# 服务端强制只接 1.1，旧客户端会收到 PROTOCOL_ERROR(no_shared_version)
RALP_REQUIRE_V11=1 python3 -m ralp.server
# 客户端拒绝降级 / 只按 v1.0 连
python3 -m ralp.client root 1ASGE32WW --require-v11
python3 -m ralp.client root 1ASGE32WW --v10
```

> **安全提醒**：v1.0 路径没有前向保密，主机"指纹"是公开常量、无法发现 MITM。
> 兼容模式只为老部署过渡；一旦全部升级，请用 `RALP_REQUIRE_V11=1` 关掉降级，
> 否则攻击者可以剥离 1.1 能力把连接压回弱档位。

> 原型用于协议设计与学习；传输层为自签证书的 TLS 演示，生产环境需使用 CA 证书并校验主机名与证书链，同时限制管理命令的执行权限。

## 文件

| 文件 | 作用 |
|------|------|
| `SPEC.md` | 协议规格：消息帧、状态机、密钥协商、主机身份、认证、断线恢复规则 |
| `ralp/crypto.py` | X25519 ECDHE、HKDF、HMAC 密钥确认、Ed25519 签名、AES-256-GCM、bcrypt |
| `ralp/protocol.py` | 长度前缀消息帧、帧上限、读超时、严格解析、状态机常量 |
| `ralp/tlsutil.py` | TLS 上下文、自签证书生成、服务端/客户端 socket 包装 |
| `ralp/server.py` | 服务端：版本协商、握手、主机证明、认证、限速/锁定、会话持久化、重连校验 |
| `ralp/legacy_v10.py` | v1.0 兼容层：旧握手、旧密钥派生、固定指纹，仅在显式允许时启用 |
| `ralp/client.py` | 客户端原型：ECDHE、主机身份核验、密钥确认、加密凭证、重连 |
| `ralp/applog.py` | 服务端/客户端双写日志（控制台 + `data/logs/` 文件） |
| `ralp/bench.py` | 并发性能基准：统计认证吞吐、平均/p50/p95/最大延迟 |
| `ralp/admin.py` | 本地管理命令：列用户、添加用户、修改密码 |
| `ralp/parser.py` | 离线解析二进制 RALP 帧流，输出帧序号、长度、类型、会话 ID 与 payload |
| `ralp/cli.py` | 统一命令行入口：`parse` / `server` / `client` / `admin` / `bench` |
| `tests/` | 帧与畸形帧、ECDHE/HKDF/签名、端到端握手与重连、1.0/1.1 互通测试 |
| `bin/ralp` | 源码目录直接运行的 `ralp` 命令包装脚本 |
| `bin/ralp-admin` | 管理命令包装脚本，解压后可直接调用 |
| `bin/build-zip.sh` | 构建 `web/ralp-prototype.zip` 源码打包 |
| `install.sh` | 创建本地虚拟环境、可编辑安装包并链接 `ralp` 命令 |
| `pyproject.toml` | Python 包元数据、运行依赖与 `ralp` 控制台入口 |
| `requirements.txt` | Python 运行依赖清单 |

## 依赖

```bash
pip install -r requirements.txt
# 等价于: pip install bcrypt cryptography
```

## 安装与命令行工具

### 安装脚本

```bash
./install.sh
```

脚本会在仓库内创建 `.venv`，以可编辑方式安装当前包，并把 `ralp` 命令链接到
`~/.local/bin/ralp`。如果该目录不在 `PATH` 中，可直接使用 `$HOME/.local/bin/ralp`。

```bash
ralp --version
ralp --help
```

### 解析二进制帧流

`parse` 子命令离线读取长度前缀 RALP 帧，不需要启动服务端或客户端：

```bash
# 解析捕获到的二进制文件，输出 JSON 与完整 payload
ralp parse capture.bin --json --show-payload

# 从标准输入读取
cat capture.bin | ralp parse --json
```

输出包含每帧的序号、原始帧长度、消息类型、序号、会话 ID、payload 字段名和 payload 内容。

### 源码目录免安装运行

不执行安装脚本时，也可以直接调用 Python 模块：

```bash
PYTHONPATH=. python3 -m ralp.cli parse capture.bin --json
PYTHONPATH=. python3 -m ralp.cli server
PYTHONPATH=. python3 -m ralp.cli client root 1ASGE32WW
```

## TLS 传输层

服务端和客户端在裸 TCP 之上先建立 TLS 隧道，RALP 消息帧照常跑在加密通道里：

- 证书首次运行自动生成到 `data/certs/`（`server.crt` / `server.key`，运行时目录，不进 Git）；
- 手动生成或重新生成证书：

```bash
PYTHONPATH=. python3 -m ralp.tlsutil
```

- `ralp/tlsutil.py` 里的 `USE_TLS` 置为 `False` 可退回裸 TCP，仅用于本地调试；
- 原型为自签证书，客户端关闭了链校验与主机名校验；生产环境必须换成受信任 CA 签发的证书，开启证书链校验和主机名校验，并妥善保管私钥。

TLS 只负责传输通道加密；会话密钥派生、凭证 AES 加密、密码慢哈希认证仍由 `crypto.py` 负责。

## 运行

在仓库根目录 `ralp/` 下执行（外层目录即包含 `ralp/` 包的目录）。开两个终端。

### 终端 1：启动服务端

```bash
cd ralp
PYTHONPATH=. python3 -m ralp.server
```

服务端预置用户 `root` / 密码 `1ASGE32WW`；密码以 bcrypt 慢哈希入库。

### 终端 2：启动客户端（正确密码）

```bash
cd ralp
PYTHONPATH=. python3 -m ralp.client root 1ASGE32WW
# 第三个参数可选会话模式: terminal（默认）或 desktop
PYTHONPATH=. python3 -m ralp.client root 1ASGE32WW desktop
```

### 测试错误密码（触发失败计数）

```bash
PYTHONPATH=. python3 -m ralp.client root wrongpass
```

## 单元测试

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

覆盖消息帧编解码、帧长度上限与畸形帧拒绝、X25519 协商与 HKDF 密钥分离、
HMAC 密钥确认、Ed25519 签名与主机密钥持久化、AES-GCM 加解密与 AD 绑定、
bcrypt 慢哈希、会话 ID 格式校验，以及端到端握手 / 认证 / 重连 / 路径穿越 / 版本降级测试。

## 日志

每次连接的流程同时写到控制台和文件：

- 服务端日志：`data/logs/server.log`（连接、收发消息、审计、断开）
- 客户端日志：`data/logs/client.log`（发起握手、收发消息、指纹核验、断开）

## 并发性能基准

```bash
PYTHONPATH=. python3 -m ralp.bench 40
```

输出示例（数值随机器变化）：

```
workers=40 success=40 fail=0
elapsed=2.996s  throughput=13.4 auth/s
latency avg=2511.8ms p50=2729.3ms p95=2981.4ms max=2991.9ms
```

### 性能设计要点

- **线程处理每条连接**：服务端 accept 后起一个守护线程处理该连接，多个客户端可并发接入，不再排队等待上一条连接结束；
- **共享状态加锁**：失败计数、拉黑集合、审计日志、会话表由同一把锁保护，避免多线程竞争；
- **帧缓冲复用**：`FrameReader` 在一条连接内保留接收缓冲，帧之间不重复分配 `bytearray`、不整块拷贝；
- **关闭 Nagle 算法**：连接设置 `TCP_NODELAY`，小包（握手/认证消息）立即发出，降低交互延迟；
- **认证成本定位**：吞吐瓶颈主要来自 bcrypt 慢哈希（设计上就该慢，用于抵抗暴力破解），不在消息帧或连接调度上。

### 排队模型（取票）

并发不是无限放开：

- `MAX_CONCURRENT`：同时在处理的连接数上限（默认 8）；
- 槽位空闲：新连接直接放行；
- 槽位占满：新连接进入 FIFO 等待队列，拿到票号（ticket）和排队位置；前面的连接办完释放槽位后，按顺序唤醒下一个；
- 队列超过 `MAX_QUEUE`：直接拒绝该连接；
- 排队中的连接会收到 `QUEUED` 消息（票号、位置），客户端日志里能看到自己在队伍里的位置。

## 用户与密码管理

用户和密码存到 `data/users.json`，密码只保存 bcrypt 慢哈希摘要；服务端启动加载，运行中检测文件变更自动热重载。

### 管理命令

```bash
# 列出用户
PYTHONPATH=. python3 -m ralp.admin list

# 添加用户
PYTHONPATH=. python3 -m ralp.admin add <user> <password>

# 修改密码
PYTHONPATH=. python3 -m ralp.admin passwd <user> <new-password>
```

解压后也可以直接用 `bin/` 下的包装脚本：

```bash
RALP_ADMIN_PASSWORD=<admin-password> ./bin/ralp-admin list
RALP_ADMIN_PASSWORD=<admin-password> ./bin/ralp-admin passwd root NewPass123
```

### 管理鉴权与热重载

- 管理命令先要求管理员密码：交互输入不回显，或用环境变量 `RALP_ADMIN_PASSWORD` 提供；
- 管理员密码哈希单独存在 `data/admin.json`，与业务用户表分开；首次运行自动生成并显示一次；
- 服务端在每次认证前检测 `users.json` 是否变更，变了就热重载，**改密码后无需重启服务端**；
- 生产环境还应给管理命令加上系统级权限限制（仅本地管理员可执行）。

### 原型与生产的差距

- 当前为线程模型；高并发生产环境可替换为 asyncio/NIO 或有界线程池；
- 传输层已内置 TLS 原型（自签证书、演示关闭链校验）；生产环境需使用 CA 证书并开启主机名与证书链校验；
- 慢哈希可在安全与性能之间调整 rounds，或换成 Argon2；
- 主机指纹首次信任（TOFU）需带外核对；长期身份私钥 `data/host_key.pem` 应放在受限目录并备份；
- 重连已改为一次性令牌 + 用户绑定，旧会话密钥随旧连接销毁。

## 下载网页

`web/` 目录提供一个静态下载页，访客打开即可下载最新源码。GitHub Pages 公开地址：

https://1234567461.github.io/ralp-protocol/web/

- `web/index.html`：下载页面（终端风格）；按钮指向 GitHub 标准源码打包地址，部署到静态托管后也不会因本地 zip 缺失而 404；
- `web/serve.py`：静态文件服务，绑定 `0.0.0.0`，支持并发访问；
- `bin/build-zip.sh`：本地演示用，生成 `web/ralp-prototype.zip`，排除 `.git/`、`data/` 与缓存目录；该 zip 是构建产物，不进 Git。

本地启动：

```bash
python3 web/serve.py 8080
# 页面: http://<本机IP>:8080/web/index.html
# 本地打包: http://<本机IP>:8080/web/ralp-prototype.zip
```

`web/serve.py` 只用于本机或局域网预览；公网下载页由上面的 GitHub Pages 提供。

## 流程对照

1. `CLIENT_HELLO`：客户端给出支持的版本、随机 nonce 与 X25519 临时公钥，声明算法；
2. `SERVER_HELLO`：服务端选定版本并给出自己的 nonce、临时公钥与会话 ID；双方用 ECDHE + HKDF 派生会话密钥；
3. `HOST_PROOF`：服务端用 Ed25519 对握手 transcript 签名；客户端先校验签名与指纹 pin，**再**提交凭证；
4. `CLIENT_FINISHED` / `SERVER_FINISHED`：双向 HMAC 确认双方算出同一把密钥；
5. `AUTH`：AES-256-GCM 加密提交密码（AD 绑定会话与序号），服务端 bcrypt 校验；
6. 失败：按来源与账号双维度记录，超限锁定并带过期；全程审计日志；
7. `SESSION_START`：进入 terminal / desktop 会话，下发一次性重连令牌；
8. 断线保存会话状态与原因；`RECONNECT` 凭令牌恢复，令牌用后即焚；
9. 1.0 客户端进来时走 `legacy_v10.py` 的兼容握手，同样受限于同一套账号风控。

## 许可证

本项目以 [MIT License](LICENSE) 开源。
