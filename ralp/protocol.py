"""RALP 消息帧与状态机定义。

帧格式: [4 字节大端长度 N][N 字节 UTF-8 JSON]

硬化点 (v1.1):
- 帧长度上限 ``MAX_FRAME``, 防止单帧耗尽内存;
- 读取偏移指针 + 周期性整理, 避免逐帧整块搬移;
- 区分"干净 EOF"与"半帧中断", 拒绝畸形 JSON 与非法字段;
- 会话标识格式校验, 阻断路径穿越与伪造 ID。
"""

from __future__ import annotations

import json
import re
import socket
import struct
from dataclasses import dataclass, field
from typing import Any

# 帧与超时硬上限
MAX_FRAME = 1 << 20        # 1 MiB, 单帧最大长度
READ_TIMEOUT = 20.0        # 握手/读取阶段的单次读取超时 (秒)
IDLE_TIMEOUT = 900.0       # 认证后会话的空闲读超时 (秒)

# 消息类型
CLIENT_HELLO = "CLIENT_HELLO"
SERVER_HELLO = "SERVER_HELLO"
KEY_EXCHANGE = "KEY_EXCHANGE"  # 仅 v1.0 兼容路径使用
HOST_PROOF = "HOST_PROOF"
CLIENT_FINISHED = "CLIENT_FINISHED"
SERVER_FINISHED = "SERVER_FINISHED"
AUTH = "AUTH"
AUTH_OK = "AUTH_OK"
AUTH_FAIL = "AUTH_FAIL"
FINGERPRINT = "FINGERPRINT"  # 仅 v1.0 兼容路径使用
SESSION_START = "SESSION_START"
SESSION_STATE = "SESSION_STATE"
QUEUED = "QUEUED"
RECONNECT = "RECONNECT"
DISCONNECT = "DISCONNECT"
PROTOCOL_ERROR = "PROTOCOL_ERROR"

# 状态机阶段
STAGE_INIT = "INIT"
STAGE_NEGOTIATE = "NEGOTIATE"
STAGE_HOST_VERIFY = "HOST_VERIFY"
STAGE_AUTH = "AUTH"
STAGE_SESSION = "SESSION"
STAGE_RECONNECT = "RECONNECT"

# 会话形态: 命令行终端 / 图形桌面占位
SESSION_MODES = ("terminal", "desktop")

# 会话标识: 32 位小写 hex (128 bit), 同时用于文件名, 必须严格校验
SESSION_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")


class ProtocolError(Exception):
    """协议级错误: 由服务端/客户端转成 PROTOCOL_ERROR 消息并断开。"""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class ConnectionClosed(Exception):
    """连接在中途关闭 (帧只读了一半)。"""


def valid_mode(mode: str) -> bool:
    """判断会话模式是否受支持。"""
    return mode in SESSION_MODES


def valid_session_id(session_id: str) -> bool:
    """会话标识必须是 32 位小写 hex; 防止路径穿越与伪造 ID。"""
    return bool(SESSION_ID_RE.match(session_id or ""))


def require_string_list(payload: dict[str, Any], key: str) -> list[str]:
    """读取字符串数组字段; 缺失返回空列表, 类型错误抛 ProtocolError。"""
    value = payload.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ProtocolError("bad_frame", f"'{key}' must be an array of strings")
    return list(value)


def require_nonempty_str(payload: dict[str, Any], key: str) -> str:
    """读取非空字符串字段; 缺失或类型错误抛 ProtocolError。"""
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise ProtocolError("bad_frame", f"missing or invalid '{key}'")
    return value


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
        """严格解析; 字段缺失或类型错误抛 ProtocolError, 而不是 KeyError。"""
        if not isinstance(data, dict):
            raise ProtocolError("bad_frame", "frame must be a JSON object")

        msg_type = data.get("type")
        if not isinstance(msg_type, str) or not msg_type:
            raise ProtocolError("bad_frame", "missing or invalid 'type'")

        raw_seq = data.get("seq", 0)
        try:
            seq = int(raw_seq)
        except (TypeError, ValueError) as exc:
            raise ProtocolError("bad_frame", "invalid 'seq'") from exc
        if seq < 0:
            raise ProtocolError("bad_frame", "negative 'seq'")

        session_id = data.get("session_id", "")
        if not isinstance(session_id, str):
            raise ProtocolError("bad_frame", "invalid 'session_id'")

        payload = data.get("payload", {})
        if not isinstance(payload, dict):
            raise ProtocolError("bad_frame", "'payload' must be an object")

        return Message(type=msg_type, seq=seq, session_id=session_id, payload=payload)


def encode_message(msg: Message) -> bytes:
    """序列化为长度前缀帧。"""
    body = json.dumps(msg.to_dict(), ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_FRAME:
        raise ProtocolError("frame_too_large", f"{len(body)} > {MAX_FRAME}")
    return struct.pack(">I", len(body)) + body


class FrameReader:
    """可复用接收缓冲的帧读取器。

    每条连接持有一个实例: 用读偏移代替每帧前移删除, 只在偏移超过阈值或
    缓冲读空时整理一次, 避免逐帧整块拷贝。
    """

    def __init__(self, max_frame: int = MAX_FRAME) -> None:
        self._buf = bytearray()
        self._off = 0
        self.max_frame = max_frame
        self.last_frame_size = 0

    def read_message(self, stream, timeout: float | None = None) -> Message | None:
        """读取一帧; 干净 EOF 返回 None, 半帧中断抛 ConnectionClosed。"""
        if timeout is not None and hasattr(stream, "settimeout"):
            stream.settimeout(timeout)

        # 1. 读 4 字节长度头
        while len(self._buf) - self._off < 4:
            if not self._fill(stream, 4):
                if len(self._buf) - self._off:
                    raise ConnectionClosed("truncated length header")
                return None

        (length,) = struct.unpack(">I", bytes(self._buf[self._off:self._off + 4]))
        if length == 0:
            raise ProtocolError("bad_frame_length", "zero length frame")
        if length > self.max_frame:
            raise ProtocolError("frame_too_large", f"{length} > {self.max_frame}")

        # 2. 读完整帧体
        body_end = self._off + 4 + length
        while len(self._buf) < body_end:
            if not self._fill(stream, body_end - len(self._buf)):
                raise ConnectionClosed("truncated frame body")

        body = bytes(self._buf[self._off + 4:body_end])
        self.last_frame_size = 4 + length
        self._off = body_end
        self._compact()

        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("bad_json", str(exc)) from exc
        return Message.from_dict(data)

    def _fill(self, stream, need: int) -> bool:
        """从流里再读一些字节; 返回 False 表示对端关闭。"""
        try:
            chunk = stream.recv(max(1, need))
        except (socket.timeout, TimeoutError) as exc:
            raise ProtocolError("read_timeout", str(exc)) from exc
        if not chunk:
            return False
        self._buf.extend(chunk)
        return True

    def _compact(self) -> None:
        """整理缓冲: 读空直接清空, 否则偏移过大时前移一次。"""
        if self._off == len(self._buf):
            del self._buf[:]
            self._off = 0
        elif self._off > 65536:
            del self._buf[:self._off]
            self._off = 0


def read_message(stream, timeout: float | None = None) -> Message | None:
    """兼容旧接口: 单次调用读取一帧。"""
    return FrameReader().read_message(stream, timeout=timeout)
