"""RALP v1.0 兼容层（遗留握手）。

v1.0 的会话密钥是 `SHA-256(salt ‖ client_nonce ‖ server_nonce ‖ "RALP-v1")`，
所有材料都在线上明文传输，**没有前向保密**；主机"指纹"是硬编码常量，无法检测 MITM。
因此本模块只能在显式开启时使用（服务端 `allow_v1_0=True` 或环境变量
`RALP_ALLOW_V1_0=1`，客户端 `allow_legacy=True`），并在审计日志里留痕。

保留它的唯一目的：让已部署的 v1.0 客户端/服务端能在过渡期继续连上，
而不是让新部署默认降到弱安全档位。
"""

from __future__ import annotations

import hashlib
import secrets
import time

from . import crypto, protocol
from .protocol import (
    AUTH,
    AUTH_FAIL,
    AUTH_OK,
    CLIENT_FINISHED,
    DISCONNECT,
    FINGERPRINT,
    KEY_EXCHANGE,
    Message,
    ProtocolError,
    RECONNECT,
    SERVER_HELLO,
    SESSION_START,
)

LEGACY_VERSION = "1.0"
#: v1.0 用的主机"指纹"材料：公开常量，仅用于与旧实现互通，不具备任何身份保证
LEGACY_HOST_MATERIAL = b"ralp-server-host-key-material-v1"


def legacy_fingerprint() -> str:
    """v1.0 时代的固定指纹。"""
    return crypto.fingerprint_from_public(LEGACY_HOST_MATERIAL)


def derive_session_key(client_nonce: bytes, server_nonce: bytes, salt: bytes) -> bytes:
    """v1.0 的密钥派生：仅用公开材料拼 SHA-256，无前向保密。"""
    digest = hashlib.sha256()
    digest.update(salt)
    digest.update(client_nonce)
    digest.update(server_nonce)
    digest.update(b"RALP-v1")
    return digest.digest()


def serve_connection(srv, conn, reader, source: str, hello_payload: dict) -> None:
    """在已完成的 v1.0 CLIENT_HELLO 之上跑完旧握手。

    复用服务端的用户表、失败计数、审计与会话持久化，行为对齐 v1.0 原型。
    """
    seq = 0
    session_id = ""
    username = ""
    state: dict = {}
    attempts_left = 3

    def send(msg_type: str, payload: dict) -> None:
        nonlocal seq
        seq += 1
        conn.sendall(protocol.encode_message(Message(msg_type, seq, session_id, payload)))

    try:
        server_nonce = crypto.nonce_b64()
        send(
            SERVER_HELLO,
            {
                "server_suite_version": LEGACY_VERSION,
                "shared_algorithms": ["SHA-256", "AES-256-GCM"],
                "server_nonce": server_nonce,
                "negotiated_version": LEGACY_VERSION,
            },
        )
        srv.log("legacy_v10", source, "", "", "downgraded to v1.0 handshake (no forward secrecy)")

        # 1. 密钥交换（v1.0: 客户端只用 nonce，没有 ECDHE）
        msg = reader.read_message(conn, timeout=protocol.READ_TIMEOUT)
        if msg is None or msg.type != KEY_EXCHANGE:
            raise ProtocolError("unexpected_message", getattr(msg, "type", "closed"))
        try:
            client_nonce = crypto._b64d(msg.payload["client_nonce"])
        except (KeyError, ValueError) as exc:
            raise ProtocolError("bad_hello", "bad client_nonce") from exc
        if not 16 <= len(client_nonce) <= 64:
            raise ProtocolError("bad_hello", "bad client_nonce length")

        salt = secrets.token_bytes(16)
        session_key = derive_session_key(
            client_nonce, crypto._b64d(server_nonce), salt
        )
        session_id = crypto.new_session_id()
        send(
            KEY_EXCHANGE,
            {
                "server_nonce": server_nonce,
                "salt": crypto._b64e(salt),
                "session_id": session_id,
                "negotiated_version": LEGACY_VERSION,
            },
        )
        srv.log("key_exchange", source, "", session_id, "v1.0 session key derived")

        # 2. 认证
        while True:
            msg = reader.read_message(conn, timeout=protocol.READ_TIMEOUT)
            if msg is None:
                return

            if msg.type == AUTH:
                username = str(msg.payload.get("username", ""))
                if srv.is_blocked(source) or srv.is_account_blocked(username):
                    send(AUTH_FAIL, {"attempts_left": 0, "reason": "bad_credential"})
                    return
                try:
                    plaintext = crypto.aes_decrypt(
                        session_key, msg.payload["credential"], associated=b"AUTH"
                    ).decode("utf-8")
                except Exception:
                    plaintext = None

                srv._reload_users_if_changed()
                stored = srv.users.get(username)
                if plaintext is not None and stored is not None:
                    ok = crypto.verify_password(plaintext, stored)
                else:
                    crypto.dummy_verify(plaintext or "")
                    ok = False

                if ok:
                    state = {
                        "mode": None,
                        "username": username,
                        "protocol_version": LEGACY_VERSION,
                        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                    srv.log("auth_ok", source, username, session_id, "v1.0 authentication success")
                    send(AUTH_OK, {"message": "welcome", "session_id": session_id})
                    break

                attempts_left -= 1
                srv._record_failure(source, username)
                srv.log("auth_fail", source, username, session_id, f"attempts_left={max(0, attempts_left)}")
                send(AUTH_FAIL, {"attempts_left": max(0, attempts_left), "reason": "bad_credential"})
                if attempts_left <= 0:
                    return

            elif msg.type == FINGERPRINT:
                send(FINGERPRINT, {"fingerprint": legacy_fingerprint()})

            elif msg.type == DISCONNECT:
                return

            else:
                raise ProtocolError("unexpected_message", msg.type)

        # 3. 会话
        while True:
            msg = reader.read_message(conn, timeout=protocol.IDLE_TIMEOUT)
            if msg is None:
                srv.save_session(session_id, state, "connection closed")
                return

            if msg.type == FINGERPRINT:
                # v1.0 客户端在认证后才来取指纹
                send(FINGERPRINT, {"fingerprint": legacy_fingerprint()})

            elif msg.type == SESSION_START:
                mode = msg.payload.get("mode", "terminal")
                if not protocol.valid_mode(mode):
                    raise ProtocolError("unsupported_mode", str(mode))
                token = crypto.new_reconnect_token()
                state["mode"] = mode
                srv.save_session(
                    session_id,
                    state,
                    "active",
                    username=username,
                    token_hash=crypto.hash_token(token),
                )
                send(
                    SESSION_START,
                    {
                        "session_id": session_id,
                        "mode": mode,
                        "status": "ready",
                        "reconnect_token": token,
                        "negotiated_version": LEGACY_VERSION,
                    },
                )

            elif msg.type == RECONNECT:
                prev_id = str(msg.payload.get("previous_session_id", ""))
                token = str(msg.payload.get("reconnect_token", ""))
                record = srv.load_session(prev_id) if protocol.valid_session_id(prev_id) else None
                found = False
                if record:
                    stored_hash = record.get("reconnect_token_hash", "")
                    owner = record.get("username", "")
                    if (
                        stored_hash
                        and token
                        and owner
                        and owner == username
                        and secrets.compare_digest(stored_hash, crypto.hash_token(token))
                    ):
                        found = True
                        record["reconnect_token_hash"] = ""
                        srv.save_session(prev_id, record.get("state", {}), record.get("closed_reason", ""))
                send(
                    RECONNECT,
                    {
                        "found": found,
                        "previous_reason": (record or {}).get("closed_reason", ""),
                        "previous_state": (record or {}).get("state", {}),
                        "session_id": session_id,
                    },
                )

            elif msg.type == DISCONNECT:
                srv.save_session(session_id, state, str(msg.payload.get("reason", "client closed"))[:200])
                return

            elif msg.type in (CLIENT_FINISHED,):
                raise ProtocolError("unexpected_message", msg.type)

            else:
                raise ProtocolError("unexpected_message", msg.type)

    except ProtocolError as exc:
        srv.log("protocol_error", source, username, session_id, f"legacy:{exc.code}")
        try:
            send(protocol.PROTOCOL_ERROR, {"code": exc.code, "detail": exc.detail[:200]})
        except OSError:
            pass
    except (ConnectionError, OSError):
        srv.save_session(session_id, state, "connection error")
