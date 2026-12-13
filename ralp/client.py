"""RALP 客户端原型.

流程: 握手 -> 密钥交换 -> 加密提交凭证 -> 接收指纹并校验 -> 进入会话 -> 断线/重连演示.
"""

from __future__ import annotations

import socket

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
    QUEUED,
    RECONNECT,
    SERVER_HELLO,
    SESSION_START,
)

HOST = "127.0.0.1"
PORT = 51820


class RalpClient:
    def __init__(
        self,
        username: str,
        password: str,
        trusted_fingerprint: str | None = None,
        host: str = HOST,
        port: int = PORT,
        mode: str = "terminal",
    ) -> None:
        self.username = username
        self.password = password
        self.trusted_fingerprint = trusted_fingerprint
        self.host = host
        self.port = port
        self.mode = mode
        self.logger = FileLogger("client.log")
        self.reader = protocol.FrameReader()
        self.sock: socket.socket | None = None
        self.seq = 0
        self.session_id = ""
        self.session_key: bytes | None = None
        self.server_nonce = ""

    def _send(self, msg_type: str, payload: dict) -> None:
        self.seq += 1
        self.logger.log(f"[send] {msg_type} sid={self.session_id}")
        self.sock.sendall(protocol.encode_message(Message(msg_type, self.seq, self.session_id, payload)))

    def _recv(self) -> Message:
        msg = self.reader.read_message(self.sock)
        if msg is not None:
            self.logger.log(f"[recv] {msg.type} sid={self.session_id}")
        return msg

    def connect(self) -> bool:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.logger.log(f"[connect] {self.host}:{self.port} user={self.username}")
        self.sock.connect((self.host, self.port))

        if tlsutil.USE_TLS:
            self.sock = tlsutil.wrap_client(self.sock)
            der = self.sock.getpeercert(binary_form=True)
            if der:
                fp = tlsutil.certificate_fingerprint(der)
                self.logger.log(f"[tls] certificate fingerprint={fp[:16]}...")

        # 1. 握手协商
        self._send(CLIENT_HELLO, {
            "client_os": "macOS",
            "client_suite_version": "1.0.0",
            "algorithms": ["SHA-256", "AES-256-GCM"],
        })
        hello = self._recv()
        while hello.type == QUEUED:
            self.logger.log(
                f"[queue] ticket={hello.payload['ticket']} position={hello.payload['position']}"
            )
            hello = self._recv()
        assert hello.type == SERVER_HELLO
        self.server_nonce = hello.payload["server_nonce"]
        self.logger.log(f"server hello: v{hello.payload['server_suite_version']}")

        # 2. 密钥交换
        client_nonce = crypto.nonce_b64()
        self._send(KEY_EXCHANGE, {"client_nonce": client_nonce})
        key_msg = self._recv()
        salt = crypto._b64d(key_msg.payload["salt"])
        server_raw = crypto._b64d(self.server_nonce)
        self.session_key = crypto.derive_session_key(crypto._b64d(client_nonce), server_raw, salt)
        self.session_id = key_msg.payload["session_id"]
        self.logger.log(f"session established: {self.session_id}")

        # 3. 加密提交凭证
        cred = crypto.aes_encrypt(self.session_key, self.password.encode("utf-8"), associated=b"AUTH")
        self._send(AUTH, {"username": self.username, "credential": cred})
        auth = self._recv()

        if auth.type == AUTH_FAIL:
            self.logger.log(f"auth failed: {auth.payload['reason']}, left={auth.payload['attempts_left']}")
            self.sock.close()
            self.sock = None
            return False
        self.logger.log("auth OK, welcome")

        # 4. 主机指纹核验
        self._send(FINGERPRINT, {})
        fp_msg = self._recv()
        fingerprint = fp_msg.payload["fingerprint"]
        if self.trusted_fingerprint is not None:
            if not crypto.verify_fingerprint(self.trusted_fingerprint, fingerprint):
                self.logger.log("fingerprint mismatch: possible MITM, disconnecting")
                self._send(protocol.DISCONNECT, {"reason": "fingerprint mismatch"})
                self.sock.close()
                return False
        self.logger.log(f"fingerprint verified: {fingerprint[:16]}...")
        self.trusted_fingerprint = fingerprint

        # 5. 进入会话
        self._send(SESSION_START, {"mode": self.mode, "username": self.username})
        session = self._recv()
        self.logger.log(f"session ready: mode={session.payload['mode']}")
        return True

    def reconnect(self, previous_session_id: str) -> None:
        """断线后重连, 请求恢复上次会话。"""
        self.logger.log(f"[reconnect] previous session={previous_session_id}")
        self.connect()
        self._send(RECONNECT, {"previous_session_id": previous_session_id})
        resp = self._recv()
        if resp.payload.get("found"):
            self.logger.log(f"recovered previous session, reason={resp.payload['previous_reason']}")
        else:
            self.logger.log("previous session not found")

    def close(self, reason: str = "client closed") -> None:
        self.logger.log(f"[close] {reason}")
        if self.sock:
            self._send(protocol.DISCONNECT, {"reason": reason})
            self.sock.close()


if __name__ == "__main__":
    import sys

    user = sys.argv[1] if len(sys.argv) > 1 else "root"
    pwd = sys.argv[2] if len(sys.argv) > 2 else "1ASGE32WW"
    mode = sys.argv[3] if len(sys.argv) > 3 else "terminal"
    client = RalpClient(user, pwd, mode=mode)
    ok = client.connect()
    if ok:
        client.close("demo finished")
    else:
        sys.exit(1)
