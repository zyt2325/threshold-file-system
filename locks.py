"""数据目录的跨进程互斥锁：保护任务、会话 JSON 的读改写操作。

同一数据目录内的临界区串行执行，同一线程可重入。Windows 使用 msvcrt 文件锁，
Linux/macOS 使用 fcntl.flock。这样即使 Gunicorn 开启多个 worker，
两个人同时提交份额也不会互相覆盖日志或会话状态。
"""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

if os.name == 'nt':
    import msvcrt
else:
    import fcntl

_STATE = threading.local()
LOCK_FILENAME = '.data.lock'


def _try_lock(handle) -> bool:
    try:
        if os.name == 'nt':
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(handle) -> None:
    if os.name == 'nt':
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def file_lock(root, timeout: float = 10.0):
    """获取数据目录锁。timeout 秒内拿不到锁时抛出 TimeoutError。"""
    lock_path = Path(root) / LOCK_FILENAME
    key = str(lock_path.resolve())
    held = getattr(_STATE, 'held', None)
    if held is None:
        held = _STATE.held = {}

    if held.get(key, 0) > 0:
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if not lock_path.exists():
        try:
            lock_path.write_bytes(b'0')
        except OSError:
            pass
    handle = open(lock_path, 'r+b')
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(handle):
            if time.monotonic() >= deadline:
                raise TimeoutError('数据目录正被其他请求占用，请稍后重试。')
            time.sleep(0.01)
        held[key] = 1
        try:
            yield
        finally:
            held[key] = 0
            _unlock(handle)
    finally:
        handle.close()


__all__ = ['file_lock', 'LOCK_FILENAME']