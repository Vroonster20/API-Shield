import asyncio

import httpx

from app.core.config import settings
from app.db import database
from app.fuzzing.fuzz_runner import FUZZ_CASES, run_fuzz_suite
from app.security import rate_limiter
from main import app


def test_fuzz_suite_reports_real_gateway_statuses(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "shield.db"))
    monkeypatch.setattr(settings, "rate_limit_requests", len(FUZZ_CASES))
    monkeypatch.setattr(settings, "rate_limit_window_seconds", 60)
    monkeypatch.setattr(rate_limiter, "_counts", {})
    database.create_tables()

    results = asyncio.run(
        run_fuzz_suite(
            "http://gateway.test/",
            transport=httpx.ASGITransport(app=app),
        )
    )

    assert len(results) == len(FUZZ_CASES)
    assert all(result["passed"] for result in results)
    assert [result["actual"] for result in results] == [
        case["expected_status"] for case in FUZZ_CASES
    ]


def test_fuzz_suite_reports_gateway_connection_errors():
    def fail_request(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("gateway unavailable", request=request)

    results = asyncio.run(
        run_fuzz_suite(
            "http://gateway.test",
            transport=httpx.MockTransport(fail_request),
        )
    )

    assert len(results) == len(FUZZ_CASES)
    assert all(result["passed"] is False for result in results)
    assert all(
        str(result["actual"]).startswith("request error:")
        for result in results
    )
