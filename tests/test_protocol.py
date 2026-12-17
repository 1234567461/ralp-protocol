"""RALP 协议帧、长度上限、异常帧与会话模式单元测试。"""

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
            protocol.AUTH, seq=7, session_id="a" * 32, payload={"username": "root"}
        )
        raw = protocol.encode_message(msg)

        decoded = protocol.FrameReader().read_message(FakeStream(raw))
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded.type, protocol.AUTH)
        self.assertEqual(decoded.seq, 7)
        self.assertEqual(decoded.session_id, "a" * 32)
        self.assertEqual(decoded.payload, {"username": "root"})

    def test_multiple_frames_in_one_buffer(self) -> None:
        reader = protocol.FrameReader()
        stream = FakeStream(
            protocol.encode_message(protocol.Message(protocol.CLIENT_HELLO, 1))
            + protocol.encode_message(protocol.Message(protocol.AUTH, 2))
        )
        first = reader.read_message(stream)
        second = reader.read_message(stream)
        self.assertEqual(first.type, protocol.CLIENT_HELLO, )
        self.assertEqual(second.type, protocol.AUTH)
        self.assertIsNone(reader.read_message(stream))  # 干净 EOF

    def test_frame_has_big_endian_length_prefix(self) -> None:
        msg = protocol.Message(protocol.CLIENT_HELLO, seq=1, payload={"client_os": "macOS"})
        raw = protocol.encode_message(msg)
        (length,) = struct.unpack(">I", raw[:4])
        self.assertEqual(length, len(raw) - 4)

    def test_oversized_frame_is_rejected_without_buffering_it(self) -> None:
        # 头上声明 1 MiB + 1 字节, 但只发头; 必须在分配前就拒绝
        header = struct.pack(">I", protocol.MAX_FRAME + 1)
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.FrameReader().read_message(FakeStream(header))
        self.assertEqual(ctx.exception.code, "frame_too_large")

    def test_zero_length_frame_is_rejected(self) -> None:
        with self.assertRaises(protocol.ProtocolError):
            protocol.FrameReader().read_message(FakeStream(struct.pack(">I", 0)))

    def test_invalid_json_is_rejected(self) -> None:
        body = b"{not json}"
        raw = struct.pack(">I", len(body)) + body
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.FrameReader().read_message(FakeStream(raw))
        self.assertEqual(ctx.exception.code, "bad_json")

    def test_missing_type_is_rejected_as_protocol_error(self) -> None:
        body = b'{"seq":1}'
        raw = struct.pack(">I", len(body)) + body
        with self.assertRaises(protocol.ProtocolError):
            protocol.FrameReader().read_message(FakeStream(raw))

    def test_truncated_frame_raises_connection_closed(self) -> None:
        body = b'{"type":"AUTH","seq":1}'
        raw = struct.pack(">I", len(body)) + body[:-4]
        with self.assertRaises(protocol.ConnectionClosed):
            protocol.FrameReader().read_message(FakeStream(raw))

    def test_truncated_header_raises_connection_closed(self) -> None:
        with self.assertRaises(protocol.ConnectionClosed):
            protocol.FrameReader().read_message(FakeStream(b"\x00\x00"))

    def test_session_id_validation_blocks_path_traversal(self) -> None:
        self.assertTrue(protocol.valid_session_id("0123456789abcdef0123456789abcdef"))
        self.assertFalse(protocol.valid_session_id("../../etc/passwd"))
        self.assertFalse(protocol.valid_session_id("../../users"))
        self.assertFalse(protocol.valid_session_id("A" * 32))  # 大写不接受
        self.assertFalse(protocol.valid_session_id(""))

    def test_session_modes(self) -> None:
        self.assertTrue(protocol.valid_mode("terminal"))
        self.assertTrue(protocol.valid_mode("desktop"))
        self.assertFalse(protocol.valid_mode("graphical-shell"))

    def test_string_list_payload_field_is_strictly_typed(self) -> None:
        self.assertEqual(protocol.require_string_list({"versions": ["1.1"]}, "versions"), ["1.1"])
        self.assertEqual(protocol.require_string_list({}, "versions"), [])
        with self.assertRaises(protocol.ProtocolError):
            protocol.require_string_list({"versions": {"1.1": True}}, "versions")
        with self.assertRaises(protocol.ProtocolError):
            protocol.require_string_list({"versions": [1]}, "versions")

    def test_nonempty_string_payload_field_is_strictly_typed(self) -> None:
        self.assertEqual(protocol.require_nonempty_str({"host": "x"}, "host"), "x")
        with self.assertRaises(protocol.ProtocolError):
            protocol.require_nonempty_str({"host": ""}, "host")
        with self.assertRaises(protocol.ProtocolError):
            protocol.require_nonempty_str({"host": 1}, "host")


if __name__ == "__main__":
    unittest.main()
