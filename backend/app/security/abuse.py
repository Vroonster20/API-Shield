import time

from app.core.config import settings
from app.security.ban_manager import ban_ip, is_banned


_violations: dict[str, list[tuple[float, str]]] = {}


def record_violation(ip: str, reason: str, path: str = "") -> bool:
    if is_banned(ip):
        return False

    now = time.time()
    window = settings.abuse_window_seconds
    violations = _violations.setdefault(ip, [])
    violations[:] = [
        (timestamp, violation_reason)
        for timestamp, violation_reason in violations
        if timestamp > now - window
    ]
    violations.append((now, reason))

    if len(violations) >= settings.abuse_threshold:
        ban_ip(ip, source="auto")
        violations.clear()
        return True
    return False


def clear_violations(ip: str | None = None) -> None:
    if ip is None:
        _violations.clear()
    else:
        _violations.pop(ip, None)
