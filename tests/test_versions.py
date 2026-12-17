"""1.0 / 1.1 双向互通测试。

- 1.1 客户端 <-> 1.1 服务端: 走 ECDHE + 主机签名 (negotiated=1.1);
- 1.0 客户端 -> 1.1 服务端: 服务端回落到 v1.0 握手;
- 1.1 客户端 -> 1.0 服务端: 客户端察觉服务端不支持 1.1 后回落;
- 强制 1.1 (require_v11 / RALP_REQUIRE_V11) 时拒绝降级, 防 strip 攻击;
- 服务端关闭 v1.0 时明确回 no_shared_version。
"""

from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from ralp import crypto, legacy_v10, protocol, server as server_module
from ralp.client import RalpClient
from ralp.protocol import Message
from ralp.server import RalpServer

PASSWORD = "Test-Pass-123"


def _wait_port(srv, timeout: float = 10.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        port = getattr(srv, "bind_port", None) or getattr(srv, "port", None)
        if port:
            return port
        time.sleep(0.02)
    raise RuntimeError("server did not start")


class LegacyOnlyServer:
    """严格 v1.0 行为的最小服务端, 用来验证 1.1 客户端能回落, 而不会误判成功。"""

    def __init__(self, password_hash: str) -> None:
        self.password_hash = password_hash
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        reader = protocol.FrameReader()
        seq = 0
        session_id = ""

        def send(msg_type: str, payload: dict) -> None:
            nonlocal seq
            seq += 1
            conn.sendall(protocol.encode_message(Message(msg_type, seq, session_id, payload)))

        try:
            hello = reader.read_message(conn, timeout=10.0)
            if hello is None:
                return
            # v1.0 服务端只认算法列表, 忽略 versions / client_ecdh_pub
            server_nonce = crypto.nonce_b64()
            send(
                protocol.SERVER_HELLO,
                {
                    "server_suite_version": "1.0.0",
                    "shared_algorithms": ["SHA-256", "AES-256-GCM"],
                    "server_nonce": server_nonce,
                },
            )
            msg = reader.read_message(conn, timeout=10.0)
            if msg is None or msg.type != protocol.KEY_EXCHANGE:
                return
            client_nonce = crypto._b64d(msg.payload["client_nonce"])
            salt = os.urandom(16)
            session_id = crypto.new_session_id()
            key = legacy_v10.derive_session_key(
                client_nonce, crypto._b64d(server_nonce), salt
            )
            send(
                protocol.KEY_EXCHANGE,
                {
                    "server_nonce": server_nonce,
                    "salt": crypto._b64e(salt),
                    "session_id": session_id,
                },
            )

            msg = reader.read_message(conn, timeout=10.0)
            if msg is None or msg.type != protocol.AUTH:
                return
            try:
                plaintext = crypto.aes_decrypt(
                    key, msg.payload["credential"], associated=b"AUTH"
                ).decode("utf-8")
            except Exception:
                plaintext = ""
            if not crypto.verify_password(plaintext, self.password_hash):
                send(protocol.AUTH_FAIL, {"attempts_left": 2, "reason": "bad_credential"})
                return
            send(protocol.AUTH_OK, {"message": "welcome", "session_id": session_id})

            while True:
                msg = reader.read_message(conn, timeout=10.0)
                if msg is None:
                    return
                if msg.type == protocol.FINGERPRINT:
                    send(protocol.FINGERPRINT, {"fingerprint": legacy_v10.legacy_fingerprint()})
                elif msg.type == protocol.SESSION_START:
                    send(
                        protocol.SESSION_START,
                        {
                            "session_id": session_id,
                            "mode": msg.payload.get("mode", "terminal"),
                            "status": "ready",
                        },
                    )
                elif msg.type == protocol.DISCONNECT:
                    return
        except (ConnectionError, OSError, KeyError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


class VersionInteropTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls._tls_patch = mock.patch.object(server_module.tlsutil, "USE_TLS", False)
        cls._tls_patch.start()
        cls.srv = RalpServer(port=0, data_dir=cls.tmp.name)  # 默认兼容 v1.0
        cls.srv.add_user("root", PASSWORD)
        cls.thread = threading.Thread(target=cls.srv.serve, daemon=True)
        cls.thread.start()
        cls.port = _wait_port(cls.srv)
        cls.legacy = LegacyOnlyServer(crypto.hash_password(PASSWORD))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.legacy.close()
        cls._tls_patch.stop()
        cls.tmp.cleanup()

    def _client(self, port: int, **kwargs) -> RalpClient:
        return RalpClient("root", PASSWORD, port=port, timeout=10.0, **kwargs)

    def test_01_v11_client_to_v11_server(self) -> None:
        client = self._client(self.port)
        self.assertTrue(client.connect())
        self.assertEqual(client.negotiated_version, "1.1")
        self.assertFalse(client.legacy_used)
        client.close()

    def test_02_v10_client_to_v11_server(self) -> None:
        client = self._client(self.port, versions=("1.0",), allow_legacy=True)
        self.assertTrue(client.connect())
        self.assertEqual(client.negotiated_version, "1.0")
        self.assertTrue(client.legacy_used)
        # v1.0 的指纹只能是那个公开常量
        self.assertEqual(client.trusted_fingerprint, legacy_v10.legacy_fingerprint())
        client.close()

    def test_03_v11_client_falls_back_to_v10_server(self) -> None:
        client = self._client(self.legacy.port, allow_legacy=True)
        self.assertTrue(client.connect())
        self.assertEqual(client.negotiated_version, "1.0")
        self.assertTrue(client.legacy_used)
        client.close()

    def test_04_v11_client_refuses_silent_downgrade(self) -> None:
        client = self._client(self.legacy.port, require_v11=True)
        self.assertFalse(client.connect())
        self.assertEqual(client.negotiated_version, None)

    def test_05_server_rejects_v10_when_required(self) -> None:
        strict = RalpServer(port=0, data_dir=self.tmp.name, allow_v1_0=False)
        thread = threading.Thread(target=strict.serve, daemon=True)
        thread.start()
        try:
            port = _wait_port(strict)
            client = self._client(port, versions=("1.0",))
            self.assertFalse(client.connect())
        finally:
            strict.stop()

    def test_06_env_switch_disables_legacy(self) -> None:
        with mock.patch.dict(os.environ, {"RALP_REQUIRE_V11": "1"}):
            strict = RalpServer(port=0, data_dir=self.tmp.name)
            self.assertFalse(strict.allow_v1_0)
            self.assertEqual(strict.supported_versions, ["1.1"])


if __name__ == "__main__":
    unittest.main()
