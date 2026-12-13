"""RALP 消息帧与状态机定义。

帧格式: [4 字节大端长度 N][N 字节 UTF-8 JSON]
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from typing import Any

# 消息类型
CLIENT_HELLO = "CLIENT_HELLO"
SERVER_HELLO = "SERVER_HELLO"
KEY_EXCHANGE = "KEY_EXCHANGE"
AUTH = "AUTH"
AUTH_OK = "AUTH_OK"
AUTH_FAIL = "AUTH_FAIL"
FINGERPRINT = "FINGERPRINT"
SESSION_START = "SESSION_START"
SESSION_STATE = "SESSION_STATE"
QUEUED = "QUEUED"
RECONNECT = "RECONNECT"
DISCONNECT = "DISCONNECT"

# 状态机阶段
STAGE_INIT = "INIT"
STAGE_NEGOTIATE = "NEGOTIATE"
STAGE_KEY_EXCHANGE = "KEY_EXCHANGE"
STAGE_AUTH = "AUTH"
STAGE_FINGERPRINT = "FINGERPRINT"
STAGE_SESSION = "SESSION"
STAGE_RECONNECT = "RECONNECT"

# 会话形态: 命令行终端 / 图形桌面占位
SESSION_MODES = ("terminal", "desktop")


def valid_mode(mode: str) -> bool:
    """判断会话模式是否受支持。"""
    return mode in SESSION_MODES


@dataclass
class Message:
    type: str
    seq: int
    session_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "seq": self.seq,
            "session_id": self.session_id,
            "payload": self.payload,
        }

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Message":
        return Message(
            type=data["type"],
            seq=int(data.get("seq", 0)),
            session_id=data.get("session_id", ""),
            payload=data.get("payload", {}),
        )


def encode_message(msg: Message) -> bytes:
    """序列化为长度前缀帧。"""
    body = json.dumps(msg.to_dict(), ensure_ascii=False).encode("utf-8")
    return struct.pack(">I", len(body)) + body


class FrameReader:
    """可复用接收缓冲的帧读取器。

    每条连接持有一个实例, 缓冲在帧之间保留, 避免每帧重新分配 bytearray
    和整块拷贝, 降低高并发下的内存分配压力。
    """

    def __init__(self) -> None:
        self._buf = bytearray()

    def read_message(self, stream) -> Message | None:
        # 1. 读 4 字节长度头
        while len(self._buf) < 4:
            chunk = stream.recv(4 - len(self._buf))
            if not chunk:
                return None
            self._buf.extend(chunk)
        (length,) = struct.unpack(">I", bytes(self._buf[:4]))
        body_end = 4 + length

        # 2. 读完整帧体
        while len(self._buf) < body_end:
            chunk = stream.recv(body_end - len(self._buf))
            if not chunk:
                return None
            self._buf.extend(chunk)

        body = bytes(self._buf[4:body_end])
        del self._buf[:body_end]
        data = json.loads(body.decode("utf-8"))
        return Message.from_dict(data)


def read_message(stream) -> Message | None:
    """兼容旧接口: 单次调用读取一帧。"""
    return FrameReader().read_message(stream)
