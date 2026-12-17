"""Tests for the offline RALP binary frame parser and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ralp import cli, protocol

ROOT = Path(__file__).resolve().parents[1]


class ParserTest(unittest.TestCase):
    def _messages(self) -> list[protocol.Message]:
        return [
            protocol.Message(
                protocol.CLIENT_HELLO,
                seq=1,
                payload={"versions": ["1.1"], "algorithms": ["AES-256-GCM"]},
            ),
            protocol.Message(
                protocol.AUTH,
                seq=2,
                session_id="0123456789abcdef0123456789abcdef",
                payload={"username": "root"},
            ),
        ]

    def _frame_bytes(self) -> bytes:
        return b"".join(protocol.encode_message(msg) for msg in self._messages())

    def _cli_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT)
        return env

    def test_parse_concatenated_frames(self) -> None:
        frames = cli.parser.parse_bytes(self._frame_bytes())
        self.assertEqual([frame.message.type for frame in frames], ["CLIENT_HELLO", "AUTH"])
        self.assertEqual(frames[0].index, 0)
        self.assertEqual(frames[1].index, 1)
        self.assertGreater(frames[0].frame_size, 8)
        self.assertEqual(frames[1].message.session_id, "0123456789abcdef0123456789abcdef")

        summary = cli.parser.frame_summary(frames[1].message)
        self.assertEqual(summary["payload_keys"], ["username"])
        self.assertEqual(summary["payload"]["username"], "root")

    def test_parse_file(self) -> None:
        with mock.patch("pathlib.Path.read_bytes", return_value=self._frame_bytes()):
            frames = cli.parser.parse_file(Path("capture.bin"))
        self.assertEqual(len(frames), 2)

    def test_cli_prints_json_for_binary_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "ralp.bin"
            capture.write_bytes(self._frame_bytes())

            result = subprocess.run(
                [sys.executable, "-m", "ralp.cli", "parse", str(capture), "--json"],
                capture_output=True,
                text=True,
                env=self._cli_env(),
                check=True,
            )

            records = json.loads(result.stdout)
            self.assertEqual([record["type"] for record in records], ["CLIENT_HELLO", "AUTH"])
            self.assertEqual(records[1]["session_id"], "0123456789abcdef0123456789abcdef")

    def test_cli_rejects_truncated_frame(self) -> None:
        body = b'{"type":"AUTH","seq":1,"payload":{}}'
        truncated = struct.pack(">I", len(body)) + body[:-4]
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "truncated.bin"
            capture.write_bytes(truncated)
            result = subprocess.run(
                [sys.executable, "-m", "ralp.cli", "parse", str(capture)],
                capture_output=True,
                text=True,
                env=self._cli_env(),
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("truncated frame body", result.stderr)


if __name__ == "__main__":
    unittest.main()
