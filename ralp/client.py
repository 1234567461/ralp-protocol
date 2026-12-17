"""RALP 客户端原型 (协议 v1.1).

流程: CLIENT_HELLO(临时公钥) -> SERVER_HELLO -> 校验 HOST_PROOF(指纹 + 签名)
      -> FINISHED 密钥确认 -> 加密提交凭证 -> 会话 / 重连.
"""

from __future__ import annotations

import socket

from . import crypto, legacy_v10, protocol, tlsutil
from .applog import FileLogger
from .protocol import (
    AUTH,
    AUTH_FAIL,
    AUTH_OK,
    CLIENT_FINISHED,
    CLIENT_HELLO,
    FINGERPRINT,
    HOST_PROOF,
    KEY_EXCHANGE,
    PROTOCOL_ERROR,
    QUEUED,
    RECONNECT,
    SERVER_FINISHED,
    SERVER_HELLO,
    SESSION_START,
    Message,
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
        timeout: float = protocol.READ_TIMEOUT,
        versions: tuple[str, ...] = ("1.1", "1.0"),
        allow_legacy: bool = True,
        require_v11: bool = False,
    ) -> None:
        self.username = username
        self.password = password
        self.trusted_fingerprint = trusted_fingerprint
        self.host = host
        self.port = port
        self.mode = mode
        self.timeout = timeout
        self.logger = FileLogger("client.log")
        self.reader = protocol.FrameReader()
        self.sock: socket.socket | None = None
        self.seq = 0
        self.session_id = ""
        self.session_key: bytes | None = None
        self.finished_key: bytes | None = None
        self.transcript = b""
        self.reconnect_token = ""
        self.versions = versions
        self.allow_legacy = allow_legacy and not require_v11
        self.require_v11 = require_v11
        self.negotiated_version: str | None = None
        self.legacy_used = False

    def _send(self, msg_type: str, payload: dict) -> int:
        """发送一帧, 返回本帧序号。"""
        self.seq += 1
        self.sock.sendall(
            protocol.encode_message(
                Message(msg_type, self.seq, self.session_id, payload)
            )
        )
        self.logger.log(f"[send] {msg_type} seq={self.seq} sid={self.session_id}")
        return self.seq

    def _recv(self) -> Message | None:
        msg = self.reader.read_message(self.sock, timeout=self.timeout)
        if msg is not None:
            self.logger.log(f"[recv] {msg.type} sid={self.session_id}")
        return msg

    def connect(self) -> bool:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.logger.log(f"[connect] {self.host}:{self.port} user={self.username}")
        self.sock.connect((self.host, self.port))

        if tlsutil.USE_TLS:
            self.sock = tlsutil.wrap_client(self.sock)
            der = self.sock.getpeercert(binary_form=True)
            if der:
                fp = tlsutil.certificate_fingerprint(der)
                self.logger.log(f"[tls] certificate fingerprint={fp[:16]}...")

        # 1. 生成临时密钥与 nonce, 发起协商
        ecdh_priv = crypto.generate_ecdh_keypair()
        client_nonce = crypto.nonce_b64()
        self._send(
            CLIENT_HELLO,
            {
                "client_os": "macOS",
                "client_suite_version": crypto.PROTOCOL_VERSION,
                "algorithms": ["AES-256-GCM"],
                "versions": list(self.versions),
                "client_nonce": client_nonce,
                "client_ecdh_pub": crypto.ecdh_public_b64(ecdh_priv),
            },
        )

        hello = self._recv()
        while hello is not None and hello.type == QUEUED:
            self.logger.log(
                f"[queue] ticket={hello.payload['ticket']} "
                f"position={hello.payload['position']}"
            )
            hello = self._recv()
        if hello is None or hello.type != SERVER_HELLO:
            self.logger.log(f"handshake failed: {getattr(hello, 'type', 'closed')}")
            self._abort()
            return False

        # 1.5 版本协商: 服务端未给临时公钥 => 它只会 v1.0
        server_supports_v11 = "server_ecdh_pub" in hello.payload
        if not server_supports_v11:
            if self.require_v11 or not self.allow_legacy or "1.0" not in self.versions:
                self.logger.log(
                    "server offered v1.0 only; legacy disabled -> refusing downgrade"
                )
                self._abort()
                return False
            return self._legacy_handshake(hello)
        self.negotiated_version = "1.1"

        # 2. 派生会话密钥 (ECDHE + HKDF)
        self.session_id = hello.payload.get("session_id")
        server_nonce = hello.payload.get("server_nonce")
        server_pub = hello.payload.get("server_ecdh_pub")
        if (
            not protocol.valid_session_id(self.session_id)
            or not isinstance(server_nonce, str)
            or not server_nonce
            or not isinstance(server_pub, str)
            or not server_pub
        ):
            self.logger.log("malformed server hello")
            self._abort()
            return False
        try:
            shared = crypto.ecdh_shared_secret(ecdh_priv, server_pub)
            salt = crypto.handshake_salt(
                crypto._b64d(client_nonce), crypto._b64d(server_nonce)
            )
            self.session_key, self.finished_key = crypto.derive_session_keys(
                shared, salt
            )
        except (KeyError, ValueError, TypeError) as exc:
            self.logger.log(f"key exchange failed: {exc}")
            self._abort()
            return False

        self.transcript = crypto.transcript_hash(
            {
                "version": crypto.PROTOCOL_VERSION,
                "client_nonce": client_nonce,
                "server_nonce": server_nonce,
                "client_ecdh": crypto.ecdh_public_b64(ecdh_priv),
                "server_ecdh": server_pub,
                "session_id": self.session_id,
            }
        )

        # 3. 先验主机身份, 再提交任何凭证
        proof = self._recv()
        if proof is None or proof.type != HOST_PROOF:
            self.logger.log("missing host proof")
            self._abort()
            return False

        try:
            host_public = crypto._b64d(proof.payload["host_public"])
            fingerprint = crypto.fingerprint_from_public(host_public)
        except (KeyError, ValueError):
            self.logger.log("malformed host proof")
            self._abort()
            return False

        if not crypto.verify_transcript_signature(
            host_public, proof.payload.get("signature", ""), self.transcript
        ):
            self.logger.log("host signature invalid: possible MITM, disconnecting")
            self._send(protocol.DISCONNECT, {"reason": "bad host signature"})
            self._abort()
            return False

        reported = proof.payload.get("fingerprint", "")
        if not crypto.verify_fingerprint(reported, fingerprint):
            self.logger.log("fingerprint mismatch inside host proof")
            self._abort()
            return False

        if self.trusted_fingerprint is not None:
            if not crypto.verify_fingerprint(self.trusted_fingerprint, fingerprint):
                self.logger.log("fingerprint mismatch: possible MITM, disconnecting")
                self._send(protocol.DISCONNECT, {"reason": "fingerprint mismatch"})
                self._abort()
                return False
        else:
            self.logger.log("no pinned fingerprint: TOFU, remember it out of band")
        self.trusted_fingerprint = fingerprint
        self.logger.log(f"host verified: {fingerprint[:16]}...")

        # 4. 密钥确认
        self._send(
            CLIENT_FINISHED,
            {"mac": crypto.finished_mac(self.finished_key, self.transcript, b"client finished")},
        )
        finished = self._recv()
        if finished is None or finished.type != SERVER_FINISHED:
            self.logger.log("key confirmation failed")
            self._abort()
            return False
        if not crypto.verify_finished(
            self.finished_key,
            self.transcript,
            b"server finished",
            finished.payload.get("mac", ""),
        ):
            self.logger.log("server finished MAC invalid: possible MITM")
            self._abort()
            return False
        self.logger.log("session key confirmed by both sides")

        # 5. 加密提交凭证 (AD 绑定会话与序号)
        next_seq = self.seq + 1
        credential = crypto.aes_encrypt(
            self.session_key,
            self.password.encode("utf-8"),
            associated=crypto.auth_associated_data(self.session_id, next_seq),
        )
        self._send(AUTH, {"username": self.username, "credential": credential})
        auth = self._recv()
        if auth is None or auth.type == PROTOCOL_ERROR:
            self.logger.log("protocol error during auth")
            self._abort()
            return False
        if auth.type == AUTH_FAIL:
            self.logger.log(
                f"auth failed: {auth.payload.get('reason')}, "
                f"left={auth.payload.get('attempts_left')}"
            )
            self._abort()
            return False
        self.logger.log("auth OK, welcome")

        # 6. 进入会话
        self._send(SESSION_START, {"mode": self.mode, "username": self.username})
        session = self._recv()
        if session is None or session.type != SESSION_START:
            self.logger.log("session start failed")
            self._abort()
            return False
        if session.payload.get("status") != "ready":
            self.logger.log(f"session rejected: {session.payload.get('status')}")
            self._abort()
            return False
        self.negotiated_version = session.payload.get("negotiated_version", "1.1")
        self.reconnect_token = session.payload.get("reconnect_token", "")
        self.logger.log(f"session ready: mode={session.payload.get('mode')}")
        return True


    def _legacy_handshake(self, hello: Message) -> bool:
        """v1.0 兼容握手: 仅 nonce 拼 SHA-256, 无前向保密、无主机签名。

        只在显式允许时进入 (allow_legacy), 日志里明确告警。
        """
        self.negotiated_version = legacy_v10.LEGACY_VERSION
        self.legacy_used = True
        self.logger.log(
            "WARNING: negotiated protocol v1.0 — no forward secrecy and no host signature; "
            "an active MITM cannot be detected on this connection"
        )

        client_nonce = crypto.nonce_b64()
        self._send(KEY_EXCHANGE, {"client_nonce": client_nonce})
        key_msg = self._recv()
        if key_msg is None or key_msg.type != KEY_EXCHANGE:
            self.logger.log("legacy key exchange failed")
            self._abort()
            return False

        self.session_id = key_msg.payload["session_id"]
        try:
            salt = crypto._b64d(key_msg.payload["salt"])
            server_nonce = crypto._b64d(
                key_msg.payload.get("server_nonce") or hello.payload["server_nonce"]
            )
        except (KeyError, ValueError):
            self.logger.log("malformed legacy key exchange")
            self._abort()
            return False

        self.session_key = legacy_v10.derive_session_key(
            crypto._b64d(client_nonce), server_nonce, salt
        )

        credential = crypto.aes_encrypt(
            self.session_key, self.password.encode("utf-8"), associated=b"AUTH"
        )
        self._send(AUTH, {"username": self.username, "credential": credential})
        auth = self._recv()
        if auth is None or auth.type != AUTH_OK:
            reason = getattr(auth, "payload", {}).get("reason", "closed")
            self.logger.log(f"legacy auth failed: {reason}")
            self._abort()
            return False
        self.logger.log("legacy auth OK")

        # v1.0 的"指纹": 固定常量, 只能防呆, 不防 MITM
        self._send(FINGERPRINT, {})
        fp_msg = self._recv()
        if fp_msg is not None and fp_msg.type == FINGERPRINT:
            fingerprint = fp_msg.payload.get("fingerprint", "")
            if self.trusted_fingerprint and not crypto.verify_fingerprint(
                self.trusted_fingerprint, fingerprint
            ):
                self.logger.log(
                    "legacy fingerprint differs from pin: server rebuilt its identity "
                    "(v1.0 has no verifiable host key)"
                )
            self.trusted_fingerprint = fingerprint or self.trusted_fingerprint

        self._send(SESSION_START, {"mode": self.mode, "username": self.username})
        session = self._recv()
        if session is None or session.type != SESSION_START:
            self.logger.log("legacy session start failed")
            self._abort()
            return False
        if session.payload.get("status") != "ready":
            self.logger.log(f"legacy session rejected: {session.payload.get('status')}")
            self._abort()
            return False

        self.reconnect_token = session.payload.get("reconnect_token", "")
        self.logger.log(f"legacy session ready: mode={session.payload.get('mode')}")
        return True

    def reconnect(self, previous_session_id: str, reconnect_token: str = "") -> bool:
        """断线后重连: 重新完成握手与认证, 再凭一次性令牌恢复上次会话。"""
        self.logger.log(f"[reconnect] previous session={previous_session_id}")
        if not self.connect():
            return False
        self._send(
            RECONNECT,
            {
                "previous_session_id": previous_session_id,
                "reconnect_token": reconnect_token or self.reconnect_token,
            },
        )
        resp = self._recv()
        if resp is not None and resp.payload.get("found"):
            self.logger.log(
                f"recovered previous session, reason={resp.payload.get('previous_reason')}"
            )
            return True
        self.logger.log("previous session not found or token rejected")
        return False

    def _abort(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def close(self, reason: str = "client closed") -> None:
        self.logger.log(f"[close] {reason}")
        if self.sock:
            try:
                self._send(protocol.DISCONNECT, {"reason": reason})
            except OSError:
                pass
            self.sock.close()
            self.sock = None


if __name__ == "__main__":
    import os
    import sys

    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    require_v11 = "--require-v11" in flags or os.environ.get("RALP_REQUIRE_V11") == "1"
    only_v10 = "--v10" in flags

    user = args[0] if len(args) > 0 else "root"
    pwd = args[1] if len(args) > 1 else "1ASGE32WW"
    mode = args[2] if len(args) > 2 else "terminal"
    client = RalpClient(
        user,
        pwd,
        mode=mode,
        versions=("1.0",) if only_v10 else ("1.1", "1.0"),
        allow_legacy=not require_v11,
        require_v11=require_v11,
    )
    ok = client.connect()
    if ok:
        print(f"negotiated protocol version: {client.negotiated_version}")
        client.close("demo finished")
    else:
        sys.exit(1)
