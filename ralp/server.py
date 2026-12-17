"""RALP 服务端原型 (协议 v1.1).

握手顺序 (安全关键):
  CLIENT_HELLO(带临时公钥) -> SERVER_HELLO(带临时公钥 + 会话 ID)
  -> HOST_PROOF(Ed25519 对 transcript 签名, 先验主机身份)
  -> CLIENT_FINISHED / SERVER_FINISHED(密钥确认)
  -> AUTH(密码密文) -> SESSION_START / RECONNECT

硬化点:
- X25519 ECDHE + HKDF: 会话密钥不依赖明文 nonce 拼接, 具备前向保密;
- 主机身份为 Ed25519 长期密钥, 指纹来自真实公钥, 且验在 AUTH 之前;
- 会话 ID 128 bit 且严格格式校验, 重连凭一次性 token 且绑定已认证用户;
- 帧长度上限、读超时、严格状态机、协议级错误码;
- 失败计数按来源 + 账号双维度, 拉黑带过期; 用户不存在时做等时慢哈希.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import threading
import time
from collections import defaultdict, deque

from . import crypto, legacy_v10, protocol, tlsutil
from .applog import FileLogger
from .protocol import (
    AUTH,
    AUTH_FAIL,
    AUTH_OK,
    CLIENT_FINISHED,
    CLIENT_HELLO,
    DISCONNECT,
    HOST_PROOF,
    PROTOCOL_ERROR,
    Message,
    ProtocolError,
    RECONNECT,
    SERVER_FINISHED,
    SERVER_HELLO,
    SESSION_START,
    STAGE_AUTH,
    STAGE_HOST_VERIFY,
    STAGE_INIT,
    STAGE_SESSION,
)

HOST = "127.0.0.1"
PORT = 51820

WINDOW_SECONDS = 3600        # 失败计数窗口: 1 小时
MAX_FAILS_PER_WINDOW = 100   # 单来源窗口内失败上限, 超过拉黑
ACCOUNT_MAX_FAILS = 10       # 单账号窗口内失败上限, 超过锁账号
BLOCK_SECONDS = 3600         # 拉黑/锁定持续时间
ATTEMPTS_LEFT = 3            # 单连接剩余尝试次数

MAX_CONCURRENT = 8           # 同时在处理的连接数上限
MAX_QUEUE = 128              # 等待队列容量; 超出直接拒绝
QUEUE_TIMEOUT = 30.0         # 排队最长等待时间

AUDIT_MAX_ENTRIES = 10000    # 内存审计日志上限

DEFAULT_DATA_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "data")
)


class QueueFullError(Exception):
    """等待队列已满, 新连接被拒绝。"""


class QueueTimeoutError(Exception):
    """排队超时, 连接被放弃。"""


class RalpServer:
    #: 兼容旧代码 (admin.py 用它定位 data 目录)
    DATA_DIR = DEFAULT_DATA_DIR

    def __init__(
        self,
        host: str = HOST,
        port: int = PORT,
        data_dir: str | None = None,
        allow_v1_0: bool | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.bind_port = 0
        self.data_dir = os.path.abspath(data_dir or self.DATA_DIR)
        os.makedirs(self.data_dir, exist_ok=True)
        self.USERS_FILE = os.path.join(self.data_dir, "users.json")
        self.SESSIONS_DIR = os.path.join(self.data_dir, "sessions")
        os.makedirs(self.SESSIONS_DIR, exist_ok=True)

        self.logger = FileLogger("server.log")
        # v1.0 兼容开关: 默认开启以兼容旧客户端; RALP_REQUIRE_V11=1 可强制关闭
        if allow_v1_0 is None:
            allow_v1_0 = os.environ.get("RALP_REQUIRE_V11") != "1"
        self.allow_v1_0 = allow_v1_0
        self.supported_versions = ["1.1"] + (["1.0"] if self.allow_v1_0 else [])
        self._stopping = False
        self._listener: socket.socket | None = None
        # 用户: 用户名 -> bcrypt 慢哈希摘要
        self.users: dict[str, str] = {}

        # 主机长期身份 (Ed25519); 指纹来自真实公钥, 不是硬编码常量
        self.host_key = crypto.load_or_create_host_key(
            os.path.join(self.data_dir, "host_key.pem")
        )
        self.host_public = crypto.host_public_raw(self.host_key)
        self.host_fingerprint = crypto.fingerprint_from_public(self.host_public)

        # 失败记录: 来源 / 账号 -> 失败时间戳队列
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.account_failures: dict[str, deque[float]] = defaultdict(deque)
        self.blocked: dict[str, float] = {}          # 来源 -> 解封时间
        self.blocked_accounts: dict[str, float] = {}  # 账号 -> 解锁时间

        # 会话存储: session_id -> 会话记录
        self.sessions: dict[str, dict] = {}
        self.audit_log: deque[dict] = deque(maxlen=AUDIT_MAX_ENTRIES)
        # 会话密钥: session_id -> key
        self.session_keys: dict[str, bytes] = {}

        # 多线程下保护共享状态的锁
        self._lock = threading.Lock()

        # 并发槽位 + FIFO 排队队列 (取票模型)
        self.active = 0
        self.waiting: deque[dict] = deque()
        self._ticket_seq = 0

        # users.json 文件变更时间戳, 用于热重载
        self._users_mtime = 0.0

    # ---------- 审计日志 ----------

    def log(
        self, event: str, source: str, username: str, session_id: str, detail: str
    ) -> None:
        entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "event": event,
            "source": source,
            "username": username,
            "session_id": session_id,
            "detail": detail,
        }
        with self._lock:
            self.audit_log.append(entry)
        self.logger.log(
            f"[audit] {event} user={username} src={source} sid={session_id} {detail}"
        )

    # ---------- 失败防护 (双维度 + 过期) ----------

    def _purge_expired(self, now: float) -> None:
        for source, until in list(self.blocked.items()):
            if until <= now:
                del self.blocked[source]
        for account, until in list(self.blocked_accounts.items()):
            if until <= now:
                del self.blocked_accounts[account]

    def is_blocked(self, source: str) -> bool:
        with self._lock:
            self._purge_expired(time.time())
            return source in self.blocked

    def is_account_blocked(self, username: str) -> bool:
        with self._lock:
            self._purge_expired(time.time())
            return username in self.blocked_accounts

    def _record_failure(self, source: str, username: str) -> int:
        """记一次失败, 返回本连接的剩余尝试次数。"""
        now = time.time()
        with self._lock:
            q = self.failures[source]
            q.append(now)
            while q and now - q[0] > WINDOW_SECONDS:
                q.popleft()
            if len(q) > MAX_FAILS_PER_WINDOW:
                self.blocked[source] = now + BLOCK_SECONDS

            if username:
                a = self.account_failures[username]
                a.append(now)
                while a and now - a[0] > WINDOW_SECONDS:
                    a.popleft()
                if len(a) > ACCOUNT_MAX_FAILS:
                    self.blocked_accounts[username] = now + BLOCK_SECONDS
        return 0

    # ---------- 并发槽位与 FIFO 排队（取票模型） ----------

    def acquire_slot(self, source: str) -> dict:
        """取号等待一个处理槽位。

        - 槽位空闲：直接放行;
        - 槽位占满：进入 FIFO 队列, 前面的连接释放槽位后按顺序放行;
        - 队列超出容量：抛 QueueFullError; 等待超时抛 QueueTimeoutError。
        """
        with self._lock:
            ticket = self._ticket_seq
            self._ticket_seq += 1
            if self.active < MAX_CONCURRENT:
                self.active += 1
                slot = {"ticket": ticket, "queued": False, "position": 0}
                self.logger.log(
                    f"[queue] ticket={ticket} admitted active={self.active} "
                    f"waiting={len(self.waiting)}"
                )
                return slot
            if len(self.waiting) >= MAX_QUEUE:
                raise QueueFullError(source)

            entered = threading.Event()
            entry = {
                "ticket": ticket,
                "event": entered,
                "source": source,
                "admitted": False,
            }
            self.waiting.append(entry)
            slot = {"ticket": ticket, "queued": True, "position": len(self.waiting)}
            self.logger.log(
                f"[queue] ticket={ticket} queued position={slot['position']} "
                f"active={self.active} waiting={len(self.waiting)}"
            )

        if not entered.wait(QUEUE_TIMEOUT):
            with self._lock:
                try:
                    self.waiting.remove(entry)
                except ValueError:
                    pass
            raise QueueTimeoutError(source)

        with self._lock:
            self.active += 1
            self.logger.log(
                f"[queue] ticket={ticket} admitted from queue active={self.active} "
                f"waiting={len(self.waiting)}"
            )
        return slot

    def release_slot(self) -> None:
        """处理结束释放槽位, 唤醒队列中下一个等待者。"""
        with self._lock:
            self.active = max(0, self.active - 1)
            if self.waiting:
                nxt = self.waiting.popleft()
                nxt["admitted"] = True
                nxt["event"].set()

    # ---------- 用户与密码持久化 ----------

    def _load_users(self) -> None:
        self._users_mtime = 0.0
        if os.path.exists(self.USERS_FILE):
            with open(self.USERS_FILE, encoding="utf-8") as f:
                self.users = json.load(f)
            self._users_mtime = os.path.getmtime(self.USERS_FILE)

    def _reload_users_if_changed(self) -> None:
        """检测 users.json 是否被管理命令改动, 变了就热重载, 无需重启服务端。"""
        try:
            mtime = os.path.getmtime(self.USERS_FILE)
        except OSError:
            return
        with self._lock:
            if mtime == self._users_mtime:
                return
            try:
                with open(self.USERS_FILE, encoding="utf-8") as f:
                    self.users = json.load(f)
                self._users_mtime = mtime
                self.logger.log("[users] reloaded users.json")
            except (OSError, json.JSONDecodeError) as exc:
                self.logger.log(f"[users] reload failed: {exc}")

    def _save_users(self) -> None:
        tmp = self.USERS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.users, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.USERS_FILE)

    def change_password(self, username: str, new_password: str) -> None:
        if username not in self.users:
            raise KeyError(f"unknown user: {username}")
        self.users[username] = crypto.hash_password(new_password)
        self._save_users()

    def add_user(self, username: str, password: str) -> None:
        self.users[username] = crypto.hash_password(password)
        self._save_users()

    # ---------- 会话持久化 ----------

    def _session_path(self, session_id: str) -> str:
        """会话文件路径; session_id 必须通过格式校验, 阻断路径穿越。"""
        if not protocol.valid_session_id(session_id):
            raise ProtocolError("bad_session_id", session_id)
        return os.path.join(self.SESSIONS_DIR, f"{session_id}.json")

    def save_session(
        self,
        session_id: str,
        state: dict,
        reason: str,
        username: str = "",
        token_hash: str = "",
    ) -> None:
        if not protocol.valid_session_id(session_id):
            return
        path = self._session_path(session_id)
        with self._lock:
            record = dict(self.sessions.get(session_id) or {})
            record.update(
                {
                    "state": state,
                    "closed_reason": reason,
                    "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
            if username:
                record["username"] = username
            if token_hash:
                record["reconnect_token_hash"] = token_hash
            self.sessions[session_id] = record

        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)

    def load_session(self, session_id: str) -> dict | None:
        if not protocol.valid_session_id(session_id):
            return None
        with self._lock:
            cached = self.sessions.get(session_id)
        if cached is not None:
            return cached
        path = self._session_path(session_id)
        if not os.path.exists(path):
            return None
        try:
            with open(path, encoding="utf-8") as f:
                record = json.load(f)
        except (OSError, json.JSONDecodeError):
            return None
        with self._lock:
            self.sessions[session_id] = record
        return record

    # ---------- 主连接处理 ----------

    def handle(self, raw: socket.socket, addr: tuple[str, int]) -> None:
        """连接入口: 先占槽位再握 TLS, 避免 TLS 握手绕过并发限制。"""
        source = f"{addr[0]}:{addr[1]}"
        slot: dict | None = None
        conn: socket.socket | None = None
        try:
            try:
                slot = self.acquire_slot(source)
            except QueueFullError:
                self.logger.log(f"[queue] rejected {source}: waiting queue full")
                return
            except QueueTimeoutError:
                self.logger.log(f"[queue] rejected {source}: queue timeout")
                return

            try:
                raw.settimeout(protocol.READ_TIMEOUT)
                conn = tlsutil.wrap_server(raw) if tlsutil.USE_TLS else raw
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError as exc:
                self.logger.log(f"[tls] handshake failed from {source}: {exc}")
                return

            cipher_info = getattr(conn, "cipher", lambda: None)()
            if cipher_info:
                self.logger.log(f"[tls] cipher={cipher_info[0]} version={cipher_info[1]}")
            self.logger.log(f"[connect] new connection from {source}")
            self._run(conn, source, slot)
        finally:
            if slot is not None:
                self.release_slot()
            for sock in (conn, raw):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            self.logger.log(f"[close] connection closed: {source}")

    def _run(self, conn: socket.socket, source: str, slot: dict) -> None:
        reader = protocol.FrameReader()
        stage = STAGE_INIT
        session_id = ""
        username = ""
        state: dict = {}
        seq = 0

        client_nonce = b""
        server_nonce = b""
        session_key: bytes | None = None
        finished_key: bytes | None = None
        transcript = b""
        attempts_left = ATTEMPTS_LEFT

        def send(msg_type: str, payload: dict) -> None:
            nonlocal seq
            seq += 1
            conn.sendall(
                protocol.encode_message(Message(msg_type, seq, session_id, payload))
            )

        if slot.get("queued"):
            send(
                protocol.QUEUED,
                {"ticket": slot["ticket"], "position": slot["position"]},
            )

        try:
            while True:
                timeout = (
                    protocol.IDLE_TIMEOUT
                    if stage == STAGE_SESSION
                    else protocol.READ_TIMEOUT
                )
                msg = reader.read_message(conn, timeout=timeout)
                if msg is None:
                    break

                if session_id and msg.session_id and msg.session_id != session_id:
                    raise ProtocolError("session_mismatch", msg.session_id)

                self.logger.log(
                    f"[recv] {msg.type} sid={session_id} stage={stage} src={source}"
                )

                # ---- 1. 协商 + 密钥交换 + 主机证明 ----
                if msg.type == CLIENT_HELLO:
                    if stage != STAGE_INIT:
                        raise ProtocolError("unexpected_message", msg.type)

                    payload = msg.payload
                    versions = protocol.require_string_list(payload, "versions")
                    client_ecdh_pub = payload.get("client_ecdh_pub")
                    offers_v11 = (
                        isinstance(client_ecdh_pub, str)
                        and bool(client_ecdh_pub)
                        and ("1.1" in versions or not versions)
                    )
                    if not offers_v11:
                        if self.allow_v1_0 and ("1.0" in versions or not versions):
                            # 旧客户端: 走 v1.0 兼容握手 (无前向保密, 已在审计日志留痕)
                            legacy_v10.serve_connection(self, conn, reader, source, payload)
                            return
                        raise ProtocolError(
                            "no_shared_version",
                            f"client offers {versions}, server supports {self.supported_versions}",
                        )
                    client_nonce_b64 = protocol.require_nonempty_str(payload, "client_nonce")
                    client_ecdh_pub = protocol.require_nonempty_str(payload, "client_ecdh_pub")
                    try:
                        client_nonce = crypto._b64d(client_nonce_b64)
                    except ValueError as exc:
                        raise ProtocolError("bad_hello", "bad client_nonce") from exc

                    if not 16 <= len(client_nonce) <= 64:
                        raise ProtocolError("bad_hello", "bad client_nonce length")

                    algorithms = protocol.require_string_list(payload, "algorithms")
                    if "AES-256-GCM" not in algorithms:
                        raise ProtocolError(
                            "no_shared_algorithm", "AES-256-GCM is required"
                        )

                    ecdh_priv = crypto.generate_ecdh_keypair()
                    try:
                        shared = crypto.ecdh_shared_secret(ecdh_priv, client_ecdh_pub)
                    except (ValueError, TypeError) as exc:
                        raise ProtocolError("bad_hello", "bad client_ecdh_pub") from exc

                    server_nonce = secrets.token_bytes(32)
                    salt = crypto.handshake_salt(client_nonce, server_nonce)
                    session_key, finished_key = crypto.derive_session_keys(
                        shared, salt
                    )
                    session_id = crypto.new_session_id()
                    with self._lock:
                        self.session_keys[session_id] = session_key

                    transcript = crypto.transcript_hash(
                        {
                            "version": crypto.PROTOCOL_VERSION,
                            "client_nonce": crypto._b64e(client_nonce),
                            "server_nonce": crypto._b64e(server_nonce),
                            "client_ecdh": client_ecdh_pub,
                            "server_ecdh": crypto.ecdh_public_b64(ecdh_priv),
                            "session_id": session_id,
                        }
                    )

                    send(
                        SERVER_HELLO,
                        {
                            "server_suite_version": crypto.PROTOCOL_VERSION,
                            "shared_algorithms": ["AES-256-GCM"],
                            "server_nonce": crypto._b64e(server_nonce),
                            "server_ecdh_pub": crypto.ecdh_public_b64(ecdh_priv),
                            "session_id": session_id,
                            "negotiated_version": "1.1",
                            "supported_versions": self.supported_versions,
                        },
                    )
                    # 先证明主机身份, 再允许客户端提交任何凭证
                    send(
                        HOST_PROOF,
                        {
                            "fingerprint": self.host_fingerprint,
                            "host_public": crypto._b64e(self.host_public),
                            "signature": crypto.sign_transcript(
                                self.host_key, transcript
                            ),
                        },
                    )
                    stage = STAGE_HOST_VERIFY
                    self.log("key_exchange", source, "", session_id, "ECDHE shared secret established")

                # ---- 2. 密钥确认 ----
                elif msg.type == CLIENT_FINISHED:
                    if stage != STAGE_HOST_VERIFY or finished_key is None:
                        raise ProtocolError("unexpected_message", msg.type)
                    mac = msg.payload.get("mac", "")
                    if not crypto.verify_finished(
                        finished_key, transcript, b"client finished", mac
                    ):
                        raise ProtocolError("finished_mismatch", "client finished")
                    send(
                        SERVER_FINISHED,
                        {
                            "mac": crypto.finished_mac(
                                finished_key, transcript, b"server finished"
                            )
                        },
                    )
                    stage = STAGE_AUTH
                    self.log("key_confirm", source, "", session_id, "both sides confirmed session key")

                # ---- 3. 认证 ----
                elif msg.type == AUTH:
                    if stage != STAGE_AUTH or session_key is None:
                        raise ProtocolError("unexpected_message", msg.type)

                    username = str(msg.payload.get("username", ""))
                    if not username or len(username) > 64:
                        raise ProtocolError("bad_credential", "invalid username")
                    if self.is_blocked(source) or self.is_account_blocked(username):
                        self.log("blocked", source, username, session_id, "locked")
                        send(AUTH_FAIL, {"attempts_left": 0, "reason": "bad_credential"})
                        break

                    try:
                        plaintext = crypto.aes_decrypt(
                            session_key,
                            msg.payload["credential"],
                            associated=crypto.auth_associated_data(session_id, msg.seq),
                        ).decode("utf-8")
                    except Exception:
                        # 密文/AD 不合法一律按凭证错误处理, 不提供额外信息
                        plaintext = None

                    self._reload_users_if_changed()
                    stored = self.users.get(username)
                    if plaintext is not None and stored is not None:
                        ok = crypto.verify_password(plaintext, stored)
                    else:
                        # 用户不存在或密文非法: 仍做一次等时慢哈希, 抵抗枚举
                        crypto.dummy_verify(plaintext or "")
                        ok = False

                    if ok:
                        state = {
                            "mode": None,
                            "username": username,
                            "protocol_version": "1.1",
                            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                        }
                        self.log("auth_ok", source, username, session_id, "authentication success")
                        send(AUTH_OK, {"message": "welcome", "session_id": session_id})
                        stage = STAGE_SESSION
                    else:
                        attempts_left -= 1
                        self._record_failure(source, username)
                        self.log(
                            "auth_fail", source, username, session_id,
                            f"attempts_left={max(0, attempts_left)}",
                        )
                        send(
                            AUTH_FAIL,
                            {"attempts_left": max(0, attempts_left), "reason": "bad_credential"},
                        )
                        if attempts_left <= 0:
                            break

                # ---- 4. 会话 ----
                elif msg.type == SESSION_START:
                    if stage != STAGE_SESSION:
                        raise ProtocolError("unexpected_message", msg.type)
                    mode = msg.payload.get("mode", "terminal")
                    if not protocol.valid_mode(mode):
                        raise ProtocolError("unsupported_mode", str(mode))

                    token = crypto.new_reconnect_token()
                    state["mode"] = mode
                    self.save_session(
                        session_id,
                        state,
                        "active",
                        username=username,
                        token_hash=crypto.hash_token(token),
                    )
                    self.log("session_start", source, username, session_id, f"mode={mode}")
                    send(
                        SESSION_START,
                        {
                            "session_id": session_id,
                            "mode": mode,
                            "status": "ready",
                            "reconnect_token": token,
                            "negotiated_version": "1.1",
                        },
                    )

                elif msg.type == RECONNECT:
                    if stage != STAGE_SESSION:
                        raise ProtocolError("unexpected_message", msg.type)
                    prev_id = str(msg.payload.get("previous_session_id", ""))
                    token = str(msg.payload.get("reconnect_token", ""))
                    record = self.load_session(prev_id) if protocol.valid_session_id(prev_id) else None

                    found = False
                    if record:
                        stored_hash = record.get("reconnect_token_hash", "")
                        owner = record.get("username", "")
                        # 必须: 令牌匹配 + 同一已认证用户 + 非空令牌 (一次性)
                        if (
                            stored_hash
                            and token
                            and owner
                            and owner == username
                            and secrets.compare_digest(stored_hash, crypto.hash_token(token))
                        ):
                            found = True
                            record["reconnect_token_hash"] = ""
                            self.save_session(prev_id, record.get("state", {}), record.get("closed_reason", ""))

                    if found:
                        self.log(
                            "reconnect", source, username, prev_id,
                            f"previous reason={record.get('closed_reason')}",
                        )
                        send(
                            RECONNECT,
                            {
                                "found": True,
                                "previous_reason": record.get("closed_reason", ""),
                                "previous_state": record.get("state", {}),
                                "session_id": session_id,
                            },
                        )
                    else:
                        self.log("reconnect_denied", source, username, prev_id, "no matching token")
                        send(RECONNECT, {"found": False, "session_id": session_id})

                elif msg.type == DISCONNECT:
                    reason = str(msg.payload.get("reason", "client closed"))[:200]
                    self.save_session(session_id, state, reason)
                    self.log("disconnect", source, username, session_id, reason)
                    break

                else:
                    raise ProtocolError("unexpected_message", msg.type)

        except ProtocolError as exc:
            self.log("protocol_error", source, username, session_id, exc.code)
            try:
                send(PROTOCOL_ERROR, {"code": exc.code, "detail": exc.detail[:200]})
            except OSError:
                pass
        except protocol.ConnectionClosed as exc:
            self.save_session(session_id, state, f"connection closed: {exc}")
            self.log("disconnect", source, username, session_id, "truncated frame")
        except (ConnectionError, OSError) as exc:
            self.save_session(session_id, state, f"connection error: {exc}")
            self.log("disconnect", source, username, session_id, f"connection error")
            self.logger.log(f"[error] {source} sid={session_id} {exc}")
        finally:
            if session_id:
                with self._lock:
                    self.session_keys.pop(session_id, None)

    # ---------- 监听 ----------

    def stop(self) -> None:
        """停止监听 (供测试/嵌入式调用; 已建立的连接由各自线程收尾)。"""
        self._stopping = True
        sock = self._listener
        self._listener = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def serve(self) -> None:
        if tlsutil.USE_TLS:
            tlsutil.ensure_certificates()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port))
            self.bind_port = srv.getsockname()[1]
            srv.listen(128)
            self._listener = srv
            tls_state = "on" if tlsutil.USE_TLS else "off"
            self.logger.log(
                f"RALP server v{crypto.PROTOCOL_VERSION} listening on "
                f"{self.host}:{self.bind_port} (TLS={tls_state}, thread-per-connection)"
            )
            self.logger.log(f"host fingerprint: {self.host_fingerprint}")
            while not self._stopping:
                try:
                    raw, addr = srv.accept()
                except OSError:
                    return
                threading.Thread(
                    target=self.handle, args=(raw, addr), daemon=True
                ).start()


if __name__ == "__main__":
    server = RalpServer()
    server._load_users()
    if not server.users:
        server.add_user("root", "1ASGE32WW")
    server.serve()
