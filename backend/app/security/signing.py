import hmac
import hashlib
import os
from os import urandom
import base64
import json
import time
import secrets
from dotenv import load_dotenv
from fastapi import HTTPException,status
from app.security.nonce import isReplayed


def get_signing_key() -> bytes:
    env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), ".env")
    load_dotenv(dotenv_path=env_path)
    hex_secret = os.getenv("SHARED_SECRET_KEY")
    if not hex_secret:
        raise EnvironmentError("Critical Error: 'SHARED_SECRET_KEY' environment variable is not set.")
    try:
        key = bytes.fromhex(hex_secret)
    except ValueError as exc:
        raise EnvironmentError("Critical Error: 'SHARED_SECRET_KEY' is not valid hex.") from exc
    if len(key) < 32:
        raise EnvironmentError("Critical Error: 'SHARED_SECRET_KEY' must be at least 32 bytes.")
    return key


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def create_user_token(username: str, customer_id: int, expires_in: int = 3600) -> str:
    payload = {
        "sub": username,
        "customer_id": int(customer_id),
        "exp": int(time.time()) + expires_in,
        "nonce": secrets.token_hex(16),
    }
    encoded_payload = _b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(get_signing_key(), encoded_payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded_payload}.{signature}"


def verify_user_token(token: str) -> dict:
    try:
        encoded_payload, signature = token.rsplit(".", 1)
        if not hmac.compare_digest(
            hmac.new(get_signing_key(), encoded_payload.encode("ascii"), hashlib.sha256).hexdigest(),
            signature,
        ):
            raise ValueError("invalid signature")
        payload = json.loads(_b64decode(encoded_payload))
        if not isinstance(payload, dict):
            raise ValueError("invalid payload")
        if int(payload["exp"]) <= int(time.time()):
            raise ValueError("expired")
        if not isinstance(payload.get("sub"), str) or not payload["sub"]:
            raise ValueError("missing identity")
        if not isinstance(payload.get("customer_id"), int):
            raise ValueError("missing customer")
        return payload
    except (ValueError, KeyError, TypeError, json.JSONDecodeError, base64.binascii.Error):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid or expired token")

def getNonce() -> str:
    return secrets.token_hex(16)

def createSignature(request_body:bytes,route:bytes):
    current_file = os.path.abspath(__file__)
    
    dir_lvl_1 = os.path.dirname(current_file)
    dir_lvl_2 = os.path.dirname(dir_lvl_1)         
    backend_dir = os.path.dirname(dir_lvl_2)
    env_path = os.path.join(backend_dir, '.env')
    load_dotenv(dotenv_path=env_path)
    
    hex_secret = os.getenv("SHARED_SECRET_KEY")
    nonce_str = getNonce()
    nonce_bytes = nonce_str.encode(encoding="utf-8")

    
    if hex_secret is None:
        raise ValueError("Critical Error: 'SHARED_SECRET_KEY' environment variable is not set.")
    elif hex_secret == "":
        raise ValueError("Critical Error: 'SHARED_SECRET_KEY' environment variable is empty")
    signature = hmac.new(bytes.fromhex(hex_secret),request_body + route+ nonce_bytes,hashlib.sha256).hexdigest()
    return signature,nonce_str

def validateSignature(given_sig:str|None,request_body:bytes,route:bytes, nonce:str):
    if given_sig is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail = "no signature in request headers"
        )
    current_file = os.path.abspath(__file__)
        
    dir_lvl_1 = os.path.dirname(current_file)
    dir_lvl_2 = os.path.dirname(dir_lvl_1)                 
    backend_dir = os.path.dirname(dir_lvl_2)
    env_path = os.path.join(backend_dir, '.env')
    load_dotenv(dotenv_path=env_path)
        
    hex_secret = os.getenv("SHARED_SECRET_KEY")
    nonce_bytes = nonce.encode("utf-8")

    if not hex_secret:
        raise EnvironmentError("Critical Error: 'SHARED_SECRET_KEY' environment variable is not set.")
    elif hex_secret == "":
        raise ValueError("Critical Error: 'SHARED_SECRET_KEY' environment variable is empty")
    elif isReplayed(nonce):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request has been replayed"
        )
    computed_hmac = hmac.new(bytes.fromhex(hex_secret),request_body+route+nonce_bytes,hashlib.sha256).hexdigest()
    verify_hmac = hmac.compare_digest(computed_hmac,given_sig)
    if not verify_hmac:
        raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN, 
        detail="Signature not accepted"
    )