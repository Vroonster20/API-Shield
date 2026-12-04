"""
Integration tests for the gateway routes -- these exercise
the full chain (ban check -> rate limit -> validation -> forward -> log).
"""
from unittest.mock import AsyncMock

import httpx
import pytest
import secrets
import hmac
import hashlib
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db import database
from app.routes import gateway
from app.security.signing import createSignature, create_user_token
from target import target_main
from main import app


client = TestClient(app)

target_client = TestClient(target_main.app)


@pytest.fixture(autouse=True)
def gateway_test_environment(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "shield.db"))
    monkeypatch.setenv("SHARED_SECRET_KEY", "ab" * 32)
    database.create_tables()


def test_banned_ip_is_blocked_before_rate_limit_check(monkeypatch,customer_id:int=579):
    rate_limit = AsyncMock()
    monkeypatch.setattr(gateway, "is_banned", lambda ip: True)
    monkeypatch.setattr(gateway, "is_allowed", rate_limit)
    params = {
        "Customer ID":customer_id
    }

    response = client.get("/gateway/orders",params=params)

    assert response.status_code == 403
    rate_limit.assert_not_called()

def test_malformed_request_is_logged_and_not_forwarded(monkeypatch):
    events = []
    malformed_request = AsyncMock()
    monkeypatch.setattr(gateway, "is_banned", lambda ip: False)
    monkeypatch.setattr(gateway, "is_allowed", lambda ip: True)
    monkeypatch.setattr(
            gateway,
            "log_event",
            lambda *event: events.append(event),
        )
    monkeypatch.setattr(gateway.client, "get", malformed_request)
    response = client.get("/gateway/orders")
    assert response.status_code == 422
    malformed_request.assert_not_awaited()
    assert events == [("testclient","/orders","blocked","invalid_input")]



def test_allowed_request_is_logged_and_forwarded(monkeypatch,customer_id:int=579):
    events = []
    monkeypatch.setattr(gateway, "is_banned", lambda ip: False)
    monkeypatch.setattr(gateway, "is_allowed", lambda ip: True)
    monkeypatch.setattr(
        gateway,
        "log_event",
        lambda *event: events.append(event),
    )
    params = {
            "Customer ID":customer_id
        }
    forward = AsyncMock(return_value=httpx.Response(200, content=b"[]"))
    monkeypatch.setattr(gateway.client, "get", forward)

    token = create_user_token("alice", customer_id)
    response = client.get(
        "/gateway/orders",
        params=params,
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    forward.assert_awaited_once()
    assert events == [("testclient", "/orders", "allowed")]


def test_rate_limited_request_is_logged_and_not_forwarded(monkeypatch,customer_id:int=579):
    events = []
    monkeypatch.setattr(gateway, "is_banned", lambda ip: False)
    monkeypatch.setattr(gateway, "is_allowed", lambda ip: False)
    monkeypatch.setattr(
        gateway,
        "log_event",
        lambda *event: events.append(event),
    )
    params = {
            "Customer ID":customer_id
        }
    forward = AsyncMock()
    monkeypatch.setattr(gateway.client, "get", forward)

    response = client.get(f"/gateway/orders",params=params)

    assert response.status_code == 429
    forward.assert_not_awaited()
    assert events == [("testclient", "/orders", "blocked", "rate_limit")]

def test_missing_gateway_signature(monkeypatch,customer_id = 579):
    params = {
                "Customer ID":customer_id
    }
    forward = AsyncMock()
    monkeypatch.setattr(target_main.client, "get", forward)
    response = target_client.get(f"/orders",params=params)
    assert response.status_code == 403
    forward.assert_not_awaited()

def test_invalid_gateway_signature(monkeypatch,customer_id = 579):
    invalid_key = secrets.token_hex(32)
    request_route = b"/orders"
    request_body = b""
    signature = hmac.new(bytes.fromhex(invalid_key),request_body+request_route,hashlib.sha256).hexdigest()
    params = {
            "Customer ID":customer_id
    }
    headers = {
        "Gateway-Signature": signature
    }
    forward = AsyncMock()
    monkeypatch.setattr(target_main.client, "get", forward)
    response = target_client.get(f"/orders",params=params,headers=headers)
    assert response.status_code == 403
    forward.assert_not_awaited()

def test_signature_with_invalid_route(monkeypatch,customer_id = 579):
    body= b""
    route=b"/login"
    signature,_ = createSignature(request_body=body,route=route)
    params = {
        "Customer ID":customer_id
    }
    headers = {
        "Gateway-Signature": signature
    }
    forward = AsyncMock()
    monkeypatch.setattr(target_main.client, "get", forward)
    response = target_client.get(f"/orders",params=params,headers=headers)
    assert response.status_code == 403
    forward.assert_not_awaited()

def test_request_with_missing_nonce(monkeypatch,customer_id=579):
    route = b"/orders"
    body = b""
    signature,_ = createSignature(request_body=body,route=route)
    params = {
        "Customer ID":customer_id        
    }
    headers = {
        "Gateway-Signature": signature
    }
    forward = AsyncMock()
    monkeypatch.setattr(target_main.client, "get", forward)
    response = target_client.get(f"/orders",params=params,headers=headers)
    assert response.status_code == 403
    forward.assert_not_awaited()

def test_replay_request_is_rejected(monkeypatch,customer_id=579):
    route = b"/orders"
    body = b""
    signature,nonce= createSignature(request_body=body,route=route)
    token = create_user_token("alice",579)
    params = {
        "Customer ID":customer_id        
    }
    headers = {
        "Gateway-Signature": signature,
        "Nonce": nonce,
        "Authorization" : f"Bearer {token}"
    }
    forward = AsyncMock()
    replay = AsyncMock()
    monkeypatch.setattr(target_main.client, "get", forward)
    og_response = target_client.get(f"/orders",params=params,headers=headers)
    monkeypatch.setattr(target_main.client, "get", replay)
    replayed_response = target_client.get(f"/orders",params=params,headers=headers)

    assert og_response.status_code == 200
    assert replayed_response.status_code == 403
    replay.assert_not_awaited()


@pytest.mark.parametrize(
    "authorization",
    [None, "Bearer tampered-token"],
)
def test_protected_gateway_route_rejects_missing_or_tampered_token(
    monkeypatch,
    authorization,
):
    events = []
    monkeypatch.setattr(gateway, "is_banned", lambda ip: False)
    monkeypatch.setattr(gateway, "is_allowed", lambda ip: True)
    monkeypatch.setattr(gateway, "log_event", lambda *event: events.append(event))
    forward = AsyncMock()
    monkeypatch.setattr(gateway.client, "get", forward)

    headers = {}
    if authorization is not None:
        headers["Authorization"] = authorization
    response = client.get(
        "/gateway/orders",
        params={"Customer ID": 579},
        headers=headers,
    )

    assert response.status_code == 401
    forward.assert_not_awaited()
    assert events == [("testclient", "/orders", "blocked", "invalid_token")]


def test_expired_gateway_token_is_rejected_and_not_forwarded(monkeypatch):
    events = []
    monkeypatch.setattr(gateway, "is_banned", lambda ip: False)
    monkeypatch.setattr(gateway, "is_allowed", lambda ip: True)
    monkeypatch.setattr(gateway, "log_event", lambda *event: events.append(event))
    forward = AsyncMock()
    monkeypatch.setattr(gateway.client, "get", forward)
    token = create_user_token("alice", 579, expires_in=-1)

    response = client.get(
        "/gateway/orders",
        params={"Customer ID": 579},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    forward.assert_not_awaited()
    assert events == [("testclient", "/orders", "blocked", "invalid_token")]
