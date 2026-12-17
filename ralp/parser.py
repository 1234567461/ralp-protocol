"""Binary RALP frame parser.

This module decodes a concatenated stream of length-prefixed RALP messages from
a file or in-memory bytes without starting a network connection. It is useful
for capturing protocol traffic, inspecting test fixtures, or debugging handshake
dumps offline.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import protocol


class _RecvStream:
    """Adapter exposing :mod:`io`-style bytes through the socket ``recv`` API."""

    def __init__(self, data: bytes) -> None:
        self._buf = bytearray(data)

    def recv(self, size: int) -> bytes:
        chunk = bytes(self._buf[:size])
        del self._buf[:size]
        return chunk


@dataclass(frozen=True)
class ParsedFrame:
    """One decoded RALP frame."""

    index: int
    frame_size: int
    message: protocol.Message


def parse_bytes(data: bytes) -> list[ParsedFrame]:
    """Parse all complete frames from a byte string.

    Raises:
        ProtocolError: the frame length, JSON, or message fields are invalid.
        ConnectionClosed: the stream ends inside a frame header or body.
    """
    reader = protocol.FrameReader()
    stream = _RecvStream(data)
    frames: list[ParsedFrame] = []

    while True:
        message = reader.read_message(stream, timeout=None)
        if message is None:
            break
        frames.append(
            ParsedFrame(
                index=len(frames),
                frame_size=reader.last_frame_size,
                message=message,
            )
        )

    return frames


def parse_file(path: str | Path) -> list[ParsedFrame]:
    """Parse all frames from a binary file."""
    return parse_bytes(Path(path).read_bytes())


def frame_summary(message: protocol.Message) -> dict[str, object]:
    """Return a compact JSON-serializable summary for one decoded message."""
    return {
        "type": message.type,
        "seq": message.seq,
        "session_id": message.session_id,
        "payload_keys": sorted(message.payload.keys()),
        "payload": message.payload,
    }
