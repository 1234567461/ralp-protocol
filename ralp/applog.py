"""测试版日志工具: 同时输出到控制台和日志文件。

- 服务端日志: data/logs/server.log
- 客户端日志: data/logs/client.log

每次进程启动清空旧日志, 方便对照一次连接的完整流程。
"""

from __future__ import annotations

import os
import time
from threading import Lock

LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "logs")
os.makedirs(LOG_DIR, exist_ok=True)


class FileLogger:
    """带时间戳的文件 + 控制台双写日志器。"""

    def __init__(self, filename: str) -> None:
        self.path = os.path.join(LOG_DIR, filename)
        self._lock = Lock()
        # 启动即清空上一轮测试日志
        with open(self.path, "w", encoding="utf-8"):
            pass

    def log(self, message: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}"
        with self._lock:
            print(line)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
