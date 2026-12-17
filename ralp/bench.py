"""并发性能基准: N 个线程同时完成完整握手 + 认证, 统计延迟与吞吐。

用法:
    PYTHONPATH=. python3 -m ralp.bench [并发数]

说明:
- 每个线程跑一次完整 RALP 流程: CLIENT_HELLO -> SERVER_HELLO -> HOST_PROOF
  -> FINISHED -> AUTH -> SESSION_START;
- 基准只衡量协议握手与认证开销; bcrypt 慢哈希是认证阶段的主要 CPU 成本;
- 日志文件在基准模式下被静默, 避免并发写同一日志文件干扰测量。
"""

from __future__ import annotations

import statistics
import sys
import threading
import time

from .client import RalpClient


class _SilentLogger:
    def log(self, message: str) -> None:
        pass


def run(workers: int) -> None:
    latencies: list[float] = []
    successes = 0
    failures = 0
    barrier = threading.Barrier(workers)
    lock = threading.Lock()

    def worker() -> None:
        nonlocal successes, failures
        started = time.perf_counter()
        barrier.wait()  # 所有线程就绪后同时发起, 模拟突发并发
        ok = False
        try:
            client = RalpClient("root", "1ASGE32WW")
            client.logger = _SilentLogger()
            ok = client.connect()
            if ok:
                client.close("bench")
        except Exception:
            ok = False

        with lock:
            if ok:
                successes += 1
            else:
                failures += 1
            latencies.append(time.perf_counter() - started)

    start = time.perf_counter()
    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - start

    latencies.sort()

    def percentile(p: float) -> float:
        idx = min(len(latencies) - 1, int(p / 100 * len(latencies)))
        return latencies[idx]

    print(f"workers={workers} success={successes} fail={failures}")
    print(f"elapsed={elapsed:.3f}s  throughput={successes / elapsed:.1f} auth/s")
    if latencies:
        print(
            "latency avg={:.1f}ms p50={:.1f}ms p95={:.1f}ms max={:.1f}ms".format(
                statistics.mean(latencies) * 1000,
                percentile(50) * 1000,
                percentile(95) * 1000,
                max(latencies) * 1000,
            )
        )


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    run(n)
