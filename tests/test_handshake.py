"""端到端握手/认证/重连测试 (不启用 TLS, 走本机回环)。

覆盖:
- 正常认证;
- 错误密码;
- 指纹 pin 不匹配 -> 拒绝;
- 一次性重连令牌: 正确可用、错误被拒;
- 超大帧 -> 服务端回 PROTOCOL_ERROR 且不影响后续连接;
- 会话文件路径不可穿越;
- 主机身份密钥跨重启保持稳定。
"""

from __future__ import annotations

import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

from ralp import crypto, protocol, server as server_module
from ralp.client import RalpClient
from ralp.server import RalpServer

PASSWORD = "Test-Pass-123"


def _wait_port(srv: RalpServer, timeout: float = 10.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if srv.bind_port:
            return srv.bind_port
        time.sleep(0.02)
    raise RuntimeError("server did not start")


class HandshakeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls._tls_patch = mock.patch.object(server_module.tlsutil, "USE_TLS", False)
        cls._tls_patch.start()

        cls.srv = RalpServer(port=0, data_dir=cls.tmp.name)
        cls.srv.add_user("root", PASSWORD)
        cls.thread = threading.Thread(target=cls.srv.serve, daemon=True)
        cls.thread.start()
        cls.port = _wait_port(cls.srv)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tls_patch.stop()
        cls.tmp.cleanup()

    def _client(self, password: str = PASSWORD, fingerprint: str | None = None) -> RalpClient:
        return RalpClient(
            "root",
            password,
            trusted_fingerprint=fingerprint,
            port=self.port,
            timeout=10.0,
        )

    # ---------- 正常路径 ----------

    def test_01_auth_success_and_pinned_fingerprint(self) -> None:
        client = self._client()
        self.assertTrue(client.connect())
        self.assertEqual(len(client.session_id), 32)
        self.assertTrue(client.reconnect_token)

        # 第二次连接用首次拿到的指纹 pin, 应通过
        pinned = client.trusted_fingerprint
        client.close("test done")

        second = self._client(fingerprint=pinned)
        self.assertTrue(second.connect())
        second.close("test done")

    def test_02_wrong_password_rejected(self) -> None:
        client = self._client(password="wrong-password")
        self.assertFalse(client.connect())

    def test_03_fingerprint_mismatch_is_rejected(self) -> None:
        client = self._client(fingerprint="0" * 64)
        self.assertFalse(client.connect())

    def test_04_reconnect_requires_valid_one_time_token(self) -> None:
        first = self._client()
        self.assertTrue(first.connect())
        sid, token = first.session_id, first.reconnect_token
        first.close("simulated drop")

        # 错误令牌 -> 拒绝
        bad = self._client()
        self.assertFalse(bad.reconnect(sid, "wrong-token"))

        # 正确令牌 -> 恢复
        good = self._client()
        self.assertTrue(good.reconnect(sid, token))
        good.close("test done")

        # 令牌一次性: 再次使用应失败
        replay = self._client()
        self.assertFalse(replay.reconnect(sid, token))

    # ---------- 攻击面 ----------

    def test_05_oversized_frame_gets_protocol_error(self) -> None:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(struct.pack(">I", protocol.MAX_FRAME + 1))
            reader = protocol.FrameReader()
            msg = reader.read_message(sock, timeout=5)
            self.assertIsNotNone(msg)
            self.assertEqual(msg.type, protocol.PROTOCOL_ERROR)
            self.assertEqual(msg.payload.get("code"), "frame_too_large")

        # 服务端仍然可用
        again = self._client()
        self.assertTrue(again.connect())
        again.close("test done")

    def test_06_path_traversal_session_id_is_refused(self) -> None:
        self.assertIsNone(self.srv.load_session("../../etc/passwd"))
        self.assertIsNone(self.srv.load_session("../users"))
        with self.assertRaises(protocol.ProtocolError):
            self.srv._session_path("../../etc/passwd")

    def test_07_host_identity_is_persistent(self) -> None:
        other = RalpServer(port=0, data_dir=self.tmp.name)
        self.assertEqual(other.host_fingerprint, self.srv.host_fingerprint)
        self.assertEqual(len(other.host_fingerprint), 64)

    def test_08_session_id_is_not_guessable(self) -> None:
        ids = {crypto.new_session_id() for _ in range(200)}
        self.assertEqual(len(ids), 200)
        for sid in ids:
            self.assertTrue(protocol.valid_session_id(sid))

    def test_09_malformed_hello_returns_protocol_error(self) -> None:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            hello = protocol.Message(
                protocol.CLIENT_HELLO,
                1,
                "",
                {
                    "versions": ["1.1"],
                    "client_nonce": crypto._b64e(os.urandom(32)),
                    "client_ecdh_pub": "not-a-public-key",
                    "algorithms": {"bad": True},
                },
            )
            sock.sendall(protocol.encode_message(hello))
            reader = protocol.FrameReader()
            msg = reader.read_message(sock, timeout=5)
            self.assertIsNotNone(msg)
            self.assertEqual(msg.type, protocol.PROTOCOL_ERROR)

        again = self._client()
        self.assertTrue(again.connect())
        again.close("test done")

    def test_10_session_key_is_registered_for_active_session(self) -> None:
        client = self._client()
        self.assertTrue(client.connect())
        self.assertIn(client.session_id, self.srv.session_keys)
        client.close("test done")


if __name__ == "__main__":
    unittest.main()
