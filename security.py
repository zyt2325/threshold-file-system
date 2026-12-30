"""Web 安全辅助：CSRF 令牌校验与按来源的滑动窗口限流。"""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import deque

from flask import session

CSRF_SESSION_KEY = '_csrf_token'
CSRF_FORM_FIELD = 'csrf_token'
CSRF_HEADER = 'X-CSRF-Token'


def get_csrf_token() -> str:
    """获取或生成当前浏览器会话的 CSRF 令牌。"""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def csrf_token_valid(request) -> bool:
    """比较表单字段（或请求头）中的令牌与会话中的令牌。"""
    expected = session.get(CSRF_SESSION_KEY)
    sent = request.form.get(CSRF_FORM_FIELD) or request.headers.get(CSRF_HEADER) or ''
    if not expected or not sent:
        return False
    return hmac.compare_digest(str(expected), str(sent))


class RateLimiter:
    """进程内滑动窗口限流器：每个 key 在 window 秒内最多 limit 次。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[str, deque] = {}

    def allow(self, key: str, limit: int, window: float) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            events = self._events.setdefault(key, deque())
            while events and now - events[0] >= window:
                events.popleft()
            if len(events) >= limit:
                retry = max(1, int(window - (now - events[0])) + 1)
                return False, retry
            events.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


__all__ = [
    'CSRF_SESSION_KEY', 'CSRF_FORM_FIELD', 'CSRF_HEADER', 'get_csrf_token',
    'csrf_token_valid', 'RateLimiter',
]