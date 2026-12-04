import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import contextmanager

import bcrypt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from target import target_db, target_main
from app.security.signing import create_user_token, verify_user_token,getNonce,createSignature


TEST_KEY = "ab" * 32
TEST_PASSWORD = "S04-test-password!"


@pytest.fixture
def login_client(tmp_path, monkeypatch):
    db_path = tmp_path / "target.db"

    @contextmanager
    def temporary_db():
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    monkeypatch.setattr(target_db, "get_target_db", temporary_db)
    monkeypatch.setenv("SHARED_SECRET_KEY", TEST_KEY)

    password_hash = bcrypt.hashpw(
        TEST_PASSWORD.encode("utf-8"),
        bcrypt.gensalt(rounds=4),
    )

    with temporary_db() as conn:
        conn.execute(
            "CREATE TABLE users (username TEXT PRIMARY KEY, password BLOB)"
        )
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("alice", password_hash),
        )

    with TestClient(target_main.app) as client:
        yield client


def post_login(client, payload):
    body = json.dumps(payload).encode("utf-8")
    nonce = getNonce()
    nonce_bytes = nonce.encode(encoding="utf-8")
    route=b"/login"
    signature = hmac.new(
        bytes.fromhex(TEST_KEY),
        body+route+nonce_bytes,
        hashlib.sha256,
    ).hexdigest()

    return client.post(
        "/login",
        content=body,
        headers={
            "Content-Type": "application/json",
            "Gateway-Signature": signature,
            "Nonce": nonce,
        },
    )


def test_valid_login(login_client, capsys, caplog):
    response = post_login(
        login_client,
        {"username": "alice", "password": TEST_PASSWORD},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["username"] == "alice"
    assert body["access_token"] != "mock access token"
    assert body["access_token"].count(".") == 1

    captured = capsys.readouterr()
    output = captured.out + captured.err + caplog.text
    assert TEST_PASSWORD not in output
    assert "$2b$" not in output


@pytest.mark.parametrize(
    "payload",
    [
        {"username": "unknown", "password": TEST_PASSWORD},
        {"username": "alice", "password": "wrong-password"},
        {"password": TEST_PASSWORD},
        {"username": "alice"},
        {},
        {"username": None, "password": TEST_PASSWORD},
        {"username": "alice", "password": None},
        {"username": "alice", "password": ""},
        {"username": "alice", "password": 123},
        {"username": "alice", "password": "x" * 73},
        [],
    ],
)
def test_invalid_login(login_client, payload, capsys, caplog):
    response = post_login(login_client, payload)

    assert response.status_code == 401
    assert response.json() == {
        "detail": "incorrect username or password"
    }

    captured = capsys.readouterr()
    output = captured.out + captured.err + caplog.text
    assert TEST_PASSWORD not in output
    assert "wrong-password" not in output
    assert "$2b$" not in output


def signed_get(client, path, token=None):
    body = b""
    path_bytes = path.encode("utf-8")
    signature,nonce = createSignature(body,path_bytes)
    headers = {
        "Gateway-Signature": signature,
        "Nonce":nonce,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return client.get(path, headers=headers)


def test_valid_bearer_token_is_accepted(login_client):
    token = post_login(
        login_client,
        {"username": "alice", "password": TEST_PASSWORD},
    ).json()["access_token"]

    response = signed_get(login_client, "/orders/me", token)

    assert response.status_code == 200


@pytest.mark.parametrize("authorization", [None, "Bearer tampered-token", "Bearer "])
def test_invalid_bearer_token_is_rejected(login_client, authorization):
    headers = {}
    if authorization is not None:
        headers["Authorization"] = authorization
    body = b""
    signature,nonce = createSignature(body,route=b"/orders/me")
    headers["Gateway-Signature"] = signature
    headers["Nonce"] = nonce

    response = login_client.get("/orders/me", headers=headers)

    assert response.status_code == 401


def test_expired_bearer_token_is_rejected(login_client):
    token = create_user_token("alice", 0, expires_in=-1)
    response = signed_get(login_client, "/orders/me", token)
    assert response.status_code == 401


def test_user_cannot_read_another_customer_orders(login_client):
    token = create_user_token("alice", 579)
    body = b""
    signature = hmac.new(
        bytes.fromhex(TEST_KEY),
        body,
        hashlib.sha256,
    ).hexdigest()

    response = login_client.get(
        "/orders",
        params={"Customer ID": 580},
        headers={
            "Gateway-Signature": signature,
            "Authorization": f"Bearer {token}",
        },
    )

    assert response.status_code == 403


def test_user_cannot_place_order_for_another_customer(login_client):
    token = create_user_token("alice", 579)
    body = json.dumps({"cust_id": 580}).encode("utf-8")
    signature = hmac.new(
        bytes.fromhex(TEST_KEY),
        body,
        hashlib.sha256,
    ).hexdigest()

    response = login_client.post(
        "/db/orders",
        content=body,
        headers={
            "Content-Type": "application/json",
            "Gateway-Signature": signature,
            "Authorization": f"Bearer {token}",
        },
    )

    assert response.status_code == 403