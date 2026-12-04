import argparse
import sys
from typing import Iterable

import httpx


def parser(description: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--gateway-url", default="http://127.0.0.1:8000")
    p.add_argument("--target-url", default="http://127.0.0.1:8001")
    p.add_argument("--timeout", type=float, default=3.0)
    return p


def request(method: str, url: str, timeout: float = 3.0, **kwargs) -> httpx.Response:
    try:
        return httpx.request(method, url, timeout=timeout, **kwargs)
    except (httpx.RequestError, OSError) as exc:
        raise RuntimeError(f"Could not reach {url}: {exc}") from exc


def print_result(name: str, status: str, detail: str = "") -> None:
    text = f"{name}: {status}"
    if detail:
        text += f" - {detail}"
    print(text)


def status_family(status_code: int) -> str:
    if 200 <= status_code < 300:
        return "allowed"
    if status_code in (401, 403, 429):
        return "blocked"
    return "unexpected"


def run_script(name: str, attack, args: Iterable[str] | None = None) -> int:
    try:
        attack(args)
        return 0
    except RuntimeError as exc:
        print_result(name, "ERROR", str(exc))
        return 1
