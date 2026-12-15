# RALP

**Remote Safety Login Terminal/Desktop Protocol** — 远程安全登录终端 / 桌面协议的 Python 参考实现与协议规格。

## 功能

- 握手协商算法与版本；每会话独立密钥，AES-256-GCM 加密会话数据；
- bcrypt 慢哈希认证，失败限速、来源记录、超限拉黑，全程审计日志；
- 主机指纹核验，不匹配判定中间人并断开；断线状态与原因持久化，重连恢复；
- TLS 1.2+ 传输加密通道，本地自签证书自动生成；协议层会话密钥与认证保持独立；
- 多线程并发处理 + FIFO 排队取票（槽位上限、队列容量、票号位置）；
- 用户与密码本地管理命令，管理员鉴权，`users.json` 热重载；
- 并发吞吐 / 延迟基准；静态下载页 `web/`。

> 原型用于协议设计与学习；传输层为自签证书的 TLS 演示，生产环境需使用 CA 证书并校验主机名与证书链，同时限制管理命令的执行权限。

## 文件

| 文件 | 作用 |
|------|------|
| `SPEC.md` | 协议规格：消息帧、状态机、认证、指纹、断线恢复规则 |
| `ralp/crypto.py` | KDF（SHA-256 派生）、AES-256-GCM、主机指纹、bcrypt 慢哈希 |
| `ralp/protocol.py` | 长度前缀消息帧、可复用缓冲的 `FrameReader`、消息类型 |
| `ralp/tlsutil.py` | TLS 上下文、自签证书生成、服务端/客户端 socket 包装 |
| `ralp/server.py` | 服务端：多线程连接处理、握手、认证、失败限速/拉黑、日志、会话持久化 |
| `ralp/client.py` | 客户端原型：握手、加密凭证、指纹校验、会话与重连 |
| `ralp/applog.py` | 服务端/客户端双写日志（控制台 + `data/logs/` 文件） |
| `ralp/bench.py` | 并发性能基准：统计认证吞吐、平均/p50/p95/最大延迟 |
| `ralp/admin.py` | 本地管理命令：列用户、添加用户、修改密码 |
| `tests/` | 协议帧、KDF、AES-GCM、指纹与慢哈希单元测试 |
| `bin/ralp-admin` | 管理命令包装脚本，解压后可直接调用 |
| `bin/build-zip.sh` | 构建 `web/ralp-prototype.zip` 源码打包 |
| `requirements.txt` | Python 运行依赖清单 |

## 依赖

```bash
pip install -r requirements.txt
# 等价于: pip install bcrypt cryptography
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

覆盖消息帧编解码、会话密钥派生、AES-GCM 加解密与完整性校验、主机指纹比较、bcrypt 慢哈希校验，以及 `terminal` / `desktop` 会话模式校验。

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
- 主机指纹首次信任需带外确认；重连应作废旧会话密钥并重派。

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

1. `CLIENT_HELLO` / `SERVER_HELLO`：算法与版本协商；
2. `KEY_EXCHANGE`：双方 nonce，派生每会话独立密钥，生成随机会话 ID；
3. `AUTH`：AES 加密提交用户名密码，服务端 bcrypt 校验；
4. 失败：记录来源、剩余次数、1 小时超 100 次拉黑；全程审计日志；
5. `FINGERPRINT`：主机指纹核验，不匹配判定中间人并断开；
6. `SESSION_START`：进入 terminal / desktop 会话；
7. 断线保存会话状态与原因；`RECONNECT` 反馈上次断开原因并恢复。

## 许可证

本项目以 [MIT License](LICENSE) 开源。
