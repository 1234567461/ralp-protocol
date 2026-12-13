"""RALP 服务端原型.

职责: 握手协商 -> 密钥交换 -> 认证(慢哈希校验) -> 失败限速/拉黑/日志
      -> 主机指纹 -> 会话管理 -> 断线保存与重连恢复.

演示用途: 本地自签证书 TLS; 生产环境需使用受信任 CA 证书并校验主机名与证书链。
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from collections import defaultdict, deque

from . import crypto, protocol, tlsutil
from .applog import FileLogger
from .protocol import (
    AUTH,
    AUTH_FAIL,
    AUTH_OK,
    CLIENT_HELLO,
    FINGERPRINT,
    KEY_EXCHANGE,
    Message,
    RECONNECT,
    SERVER_HELLO,
    SESSION_START,
)

HOST = "127.0.0.1"
PORT = 51820
WINDOW_SECONDS = 3600      # 失败计数窗口: 1 小时
MAX_FAILS_PER_WINDOW = 100  # 窗口内失败上限, 超过拉黑
ATTEMPTS_LEFT = 3

MAX_CONCURRENT = 8         # 同时在处理的连接数上限
MAX_QUEUE = 128            # 等待队列容量; 超出直接拒绝


class QueueFullError(Exception):
    """等待队列已满, 新连接被拒绝。"""

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
os.makedirs(DATA_DIR, exist_ok=True)


class RalpServer:
    DATA_DIR = DATA_DIR
    USERS_FILE = os.path.join(DATA_DIR, "users.json")

    def __init__(self, host: str = HOST, port: int = PORT) -> None:
        self.host = host
        self.port = port
        self.bind_port = 0
        self.logger = FileLogger("server.log")
        # 用户: 用户名 -> bcrypt 慢哈希摘要
        self.users: dict[str, str] = {}
        # 主机指纹 (演示: 用固定公钥材料派生)
        self.host_public = b"ralp-server-host-key-material-v1"
        self.host_fingerprint = crypto.fingerprint_from_public(self.host_public)
        # 失败记录: source -> 失败时间戳队列
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.blocked: set[str] = set()
        # 会话存储: session_id -> 会话状态/日志
        self.sessions: dict[str, dict] = {}
        self.audit_log: list[dict] = []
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

    def log(self, event: str, source: str, username: str, session_id: str, detail: str) -> None:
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

    # ---------- 失败防护 ----------

    def _record_failure(self, source: str) -> int:
        now = time.time()
        with self._lock:
            q = self.failures[source]
            q.append(now)
            # 清理窗口外记录
            while q and now - q[0] > WINDOW_SECONDS:
                q.popleft()
            if len(q) > MAX_FAILS_PER_WINDOW:
                self.blocked.add(source)
            return max(0, ATTEMPTS_LEFT - len(q))

    def is_blocked(self, source: str) -> bool:
        with self._lock:
            return source in self.blocked

    # ---------- 并发槽位与 FIFO 排队（取票模型） ----------

    def acquire_slot(self, source: str) -> dict:
        """取号等待一个处理槽位。

        - 槽位空闲：直接放行;
        - 槽位占满：进入 FIFO 队列, 前面的连接办完释放槽位后按顺序放行;
        - 队列超出容量：抛 QueueFullError。
        """
        with self._lock:
            if len(self.waiting) >= MAX_QUEUE:
                raise QueueFullError(source)
            ticket = self._ticket_seq
            self._ticket_seq += 1
            if self.active < MAX_CONCURRENT:
                self.active += 1
                slot = {"ticket": ticket, "queued": False, "position": 0}
                self.logger.log(
                    f"[queue] ticket={ticket} admitted active={self.active} waiting={len(self.waiting)}"
                )
                return slot
            entered = threading.Event()
            entry = {"ticket": ticket, "event": entered, "source": source}
            self.waiting.append(entry)
            slot = {"ticket": ticket, "queued": True, "position": len(self.waiting)}
            self.logger.log(
                f"[queue] ticket={ticket} queued position={slot['position']} "
                f"active={self.active} waiting={len(self.waiting)}"
            )

        entered.wait()

        with self._lock:
            self.active += 1
            self.logger.log(
                f"[queue] ticket={ticket} admitted from queue active={self.active} waiting={len(self.waiting)}"
            )
        return slot

    def release_slot(self) -> None:
        """处理结束释放槽位, 唤醒队列中下一个等待者。"""
        with self._lock:
            self.active -= 1
            if self.waiting:
                nxt = self.waiting.popleft()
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

    # ---------- 会话持久化 ----------

    def save_session(self, session_id: str, state: dict, reason: str) -> None:
        record = {
            "state": state,
            "closed_reason": reason,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        with self._lock:
            self.sessions[session_id] = record
        path = os.path.join(DATA_DIR, f"{session_id}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)

    def load_session(self, session_id: str) -> dict | None:
        if session_id in self.sessions:
            return self.sessions[session_id]
        path = os.path.join(DATA_DIR, f"{session_id}.json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.sessions[session_id] = json.load(f)
            return self.sessions[session_id]
        return None

    # ---------- 主连接处理 ----------

    def handle(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        source = f"{addr[0]}:{addr[1]}"
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        reader = protocol.FrameReader()
        cipher_info = getattr(conn, "cipher", lambda: None)()
        if cipher_info:
            self.logger.log(
                f"[tls] cipher={cipher_info[0]} version={cipher_info[1]}"
            )
        self.logger.log(f"[connect] new connection from {source}")
        seq = 0
        client_nonce = b""
        server_nonce = crypto.nonce_b64()
        session_id = ""
        session_key: bytes | None = None
        state = {"mode": None, "started_at": None}

        def send(msg_type: str, payload: dict) -> None:
            nonlocal seq
            seq += 1
            conn.sendall(protocol.encode_message(Message(msg_type, seq, session_id, payload)))

        slot: dict | None = None
        try:
            try:
                slot = self.acquire_slot(source)
            except QueueFullError:
                self.logger.log(f"[queue] rejected {source}: waiting queue full")
                conn.close()
                return
            if slot["queued"]:
                send(protocol.QUEUED, {
                    "ticket": slot["ticket"],
                    "position": slot["position"],
                })

            while True:
                msg = reader.read_message(conn)
                if msg is None:
                    break
                self.logger.log(f"[recv] {msg.type} sid={session_id} src={source}")

                if msg.type == CLIENT_HELLO:
                    self.log("negotiate", source, msg.payload.get("username", ""), "", "client hello")
                    send(SERVER_HELLO, {
                        "server_suite_version": "1.0.0",
                        "shared_algorithms": ["SHA-256", "AES-256-GCM"],
                        "server_nonce": server_nonce,
                    })

                elif msg.type == KEY_EXCHANGE:
                    client_nonce = crypto._b64d(msg.payload["client_nonce"])
                    server_raw = crypto._b64d(server_nonce)
                    salt = crypto.secrets.token_bytes(16)
                    session_key = crypto.derive_session_key(client_nonce, server_raw, salt)
                    session_id = crypto.new_session_id()
                    with self._lock:
                        self.session_keys[session_id] = session_key
                    self.log("key_exchange", source, "", session_id, "session key derived")
                    send(KEY_EXCHANGE, {
                        "server_nonce": server_nonce,
                        "salt": crypto._b64e(salt),
                        "session_id": session_id,
                    })

                elif msg.type == AUTH:
                    if self.is_blocked(source):
                        self.log("blocked", source, msg.payload.get("username", ""), session_id, "source blocked")
                        send(AUTH_FAIL, {"attempts_left": 0, "source": source, "reason": "blocked"})
                        break

                    username = msg.payload["username"]
                    cred_packet = msg.payload["credential"]
                    self._reload_users_if_changed()
                    plaintext_pw = crypto.aes_decrypt(
                        session_key, cred_packet, associated=b"AUTH"
                    ).decode("utf-8")

                    stored = self.users.get(username)
                    ok = stored is not None and crypto.verify_password(plaintext_pw, stored)

                    if ok:
                        state["started_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        self.log("auth_ok", source, username, session_id, "authentication success")
                        send(AUTH_OK, {"message": "welcome", "session_id": session_id})
                    else:
                        left = self._record_failure(source)
                        self.log("auth_fail", source, username, session_id, f"attempts_left={left}")
                        send(AUTH_FAIL, {"attempts_left": left, "source": source, "reason": "bad_credential"})
                        if left <= 0:
                            break

                elif msg.type == FINGERPRINT:
                    # 服务端出示指纹; 客户端比对 (原型在此回传确认结果)
                    send(FINGERPRINT, {"fingerprint": self.host_fingerprint})

                elif msg.type == SESSION_START:
                    mode = msg.payload.get("mode", "terminal")
                    if not protocol.valid_mode(mode):
                        self.log("bad_mode", source, msg.payload.get("username", ""), session_id,
                                 f"unsupported mode={mode}")
                        send(SESSION_START, {
                            "session_id": session_id,
                            "mode": mode,
                            "status": "unsupported_mode",
                        })
                        break
                    state["mode"] = mode
                    self.save_session(session_id, state, "active")
                    self.log("session_start", source, msg.payload.get("username", ""), session_id,
                             f"mode={state['mode']}")
                    send(SESSION_START, {"session_id": session_id, "mode": state["mode"], "status": "ready"})

                elif msg.type == RECONNECT:
                    old_id = msg.payload.get("previous_session_id", "")
                    old = self.load_session(old_id)
                    if old:
                        self.log("reconnect", source, "", old_id,
                                 f"previous reason={old['closed_reason']}")
                        send(RECONNECT, {
                            "found": True,
                            "previous_reason": old["closed_reason"],
                            "previous_state": old["state"],
                            "session_id": session_id,
                        })
                    else:
                        send(RECONNECT, {"found": False, "session_id": session_id})

                elif msg.type == protocol.DISCONNECT:
                    reason = msg.payload.get("reason", "client closed")
                    self.save_session(session_id, state, reason)
                    self.log("disconnect", source, "", session_id, reason)
                    break

        except (ConnectionError, OSError) as exc:
            self.save_session(session_id, state, f"connection error: {exc}")
            self.log("disconnect", source, "", session_id, f"connection error: {exc}")
            self.logger.log(f"[error] {source} sid={session_id} {exc}")
        finally:
            if slot is not None:
                self.release_slot()
            conn.close()
            self.logger.log(f"[close] connection closed: {source}")

    def add_user(self, username: str, password: str) -> None:
        self.users[username] = crypto.hash_password(password)
        self._save_users()

    def serve(self) -> None:
        if tlsutil.USE_TLS:
            tlsutil.ensure_certificates()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port))
            self.bind_port = srv.getsockname()[1]
            srv.listen(128)
            tls_state = "on" if tlsutil.USE_TLS else "off"
            self.logger.log(
                f"RALP server listening on {self.host}:{self.bind_port} "
                f"(TLS={tls_state}, thread-per-connection)"
            )
            while True:
                raw, addr = srv.accept()
                try:
                    conn = tlsutil.wrap_server(raw) if tlsutil.USE_TLS else raw
                except OSError as exc:
                    self.logger.log(f"[tls] handshake failed from {addr[0]}:{addr[1]}: {exc}")
                    raw.close()
                    continue
                threading.Thread(
                    target=self.handle, args=(conn, addr), daemon=True
                ).start()


if __name__ == "__main__":
    server = RalpServer()
    server._load_users()
    if not server.users:
        server.add_user("root", "1ASGE32WW")
    server.serve()
