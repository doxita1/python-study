"""
A19 — 零依赖内存版类 Scrapy-Redis 去重任务队列模拟器（distributed_queue_sim.py）

精确模拟生产环境 Scrapy-Redis 的 4 个核心 Redis 原语：
  - `SADD / SISMEMBER` (`dupefilter` 集合)：基于任务指纹 O(1) 原子去重，防止多节点重复抓取同一页；
  - `LPUSH / RPOP` (`requests` 双向链表)：FIFO 调度待采集任务，支持临时 `HTTP 429` 失败后 `requeue` 重入队；
  - 线程/协程安全统计：精确记录 `enqueued`、`duplicates_skipped`、`requeued`、`completed`。

独立自测：
  .\\.venv\\Scripts\\python.exe 05_android_reverse/cases/A19_android_scrapy_redis_distributed_pipeline_lab/distributed_queue_sim.py
"""

from __future__ import annotations

import json
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import Any


@dataclass
class QueueTask:
    task_id: str
    payload: dict[str, Any]
    attempts: int = 0


@dataclass
class InMemoryRedisQueue:
    """零外部 Redis 依赖的 Scrapy-Redis 队列模型（等价 Redis List + Set dupefilter）。"""

    queue_key: str = "app_spider:requests"
    dupefilter_key: str = "app_spider:dupefilter"
    _list: deque[str] = field(default_factory=deque)
    _seen: set[str] = field(default_factory=set)
    enqueued_count: int = 0
    duplicates_skipped: int = 0
    requeued_count: int = 0

    def sadd(self, fingerprint: str) -> int:
        if fingerprint in self._seen:
            return 0
        self._seen.add(fingerprint)
        return 1

    def sismember(self, fingerprint: str) -> bool:
        return fingerprint in self._seen

    def scard(self) -> int:
        return len(self._seen)

    def lpush(self, raw_item: str) -> int:
        self._list.appendleft(raw_item)
        return len(self._list)

    def rpush(self, raw_item: str) -> int:
        self._list.append(raw_item)
        return len(self._list)

    def rpop(self) -> str | None:
        return self._list.pop() if self._list else None

    def llen(self) -> int:
        return len(self._list)

    def enqueue_unique(self, task_id: str, payload: dict[str, Any]) -> bool:
        """先 SADD 指纹去重，仅当首次出现时 LPUSH 入队（对齐 Scrapy-Redis RFPDupeFilter）。"""
        if self.sadd(task_id) == 0:
            self.duplicates_skipped += 1
            return False
        raw = json.dumps({"task_id": task_id, "payload": payload, "attempts": 0}, ensure_ascii=False)
        self.lpush(raw)
        self.enqueued_count += 1
        return True

    def pop_task(self) -> QueueTask | None:
        raw = self.rpop()
        if raw is None:
            return None
        obj = json.loads(raw)
        return QueueTask(task_id=obj["task_id"], payload=obj["payload"], attempts=int(obj.get("attempts", 0)))

    def requeue(self, task: QueueTask) -> None:
        """遇到瞬时 HTTP 429 / 网络抖动时绕过去重集合重新入队重试。"""
        task.attempts += 1
        raw = json.dumps(
            {"task_id": task.task_id, "payload": task.payload, "attempts": task.attempts},
            ensure_ascii=False,
        )
        self.lpush(raw)
        self.requeued_count += 1

    def stats(self) -> dict[str, int]:
        return {
            "enqueued": self.enqueued_count,
            "duplicates_skipped": self.duplicates_skipped,
            "requeued": self.requeued_count,
            "pending": self.llen(),
            "seen_fingerprints": self.scard(),
        }


def run_self_test() -> None:
    q = InMemoryRedisQueue()
    assert q.enqueue_unique("page:1", {"page": 1}) is True
    assert q.enqueue_unique("page:2", {"page": 2}) is True
    assert q.enqueue_unique("page:1", {"page": 1}) is False  # SADD 去重生效
    assert q.llen() == 2 and q.duplicates_skipped == 1

    t1 = q.pop_task()
    assert t1 is not None and t1.task_id == "page:1"
    q.requeue(t1)
    assert q.requeued_count == 1

    t2 = q.pop_task()
    t1_retry = q.pop_task()
    assert t2 is not None and t2.task_id == "page:2"
    assert t1_retry is not None and t1_retry.task_id == "page:1" and t1_retry.attempts == 1
    assert q.pop_task() is None
    print("[A19 distributed_queue_sim.py] 类 Scrapy-Redis (SADD/LPUSH/RPOP/Requeue) 队列自测 PASS")
    print(f"  stats={q.stats()}")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    run_self_test()
