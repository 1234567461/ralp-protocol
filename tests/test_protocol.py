"""RALP 协议帧与会话模式单元测试。"""

from __future__ import annotations

import struct
import unittest

from ralp import protocol


class FakeStream:
    """供 FrameReader 使用的内存字节流。"""

    def __init__(self, data: bytes) -> None:
        self.buf = bytearray(data)

    def recv(self, size: int) -> bytes:
        chunk = bytes(self.buf[:size])
        del self.buf[:size]
        return chunk


class ProtocolTest(unittest.TestCase):
    def test_message_roundtrip(self) -> None:
        msg = protocol.Message(
            protocol.AUTH, seq=7, session_id="sid-1", payload={"username": "root"}
        )
        raw = protocol.encode_message(msg)

        decoded = protocol.FrameReader().read_message(FakeStream(raw))
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded.type, protocol.AUTH)
        self.assertEqual(decoded.seq, 7)
        self.assertEqual(decoded.session_id, "sid-1")
        self.assertEqual(decoded.payload, {"username": "root"})

    def test_frame_has_big_endian_length_prefix(self) -> None:
        msg = protocol.Message(protocol.CLIENT_HELLO, seq=1, payload={"client_os": "macOS"})
        raw = protocol.encode_message(msg)
        (length,) = struct.unpack(">I", raw[:4])
        self.assertEqual(length, len(raw) - 4)

    def test_session_modes(self) -> None:
        self.assertTrue(protocol.valid_mode("terminal"))
        self.assertTrue(protocol.valid_mode("desktop"))
        self.assertFalse(protocol.valid_mode("graphical-shell"))


if __name__ == "__main__":
    unittest.main()
