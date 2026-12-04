"""
Admin auth.

Single seeded admin user (from settings.admin_username / admin_password).
Issue a session cookie or token on successful login. Provide a FastAPI
dependency (e.g. require_admin) that other admin routes can depend on
to reject unauthenticated requests.

"""
from fastapi import APIRouter, Depends, HTTPException, Response, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.core.config import settings
import secrets
import time
import bcrypt
from app.security.abuse import record_violation
from app.logging.logger import log_event
from pydantic import BaseModel, Field

router = APIRouter()

security_scheme = HTTPBearer(auto_error=False)

ACTIVE_SESSIONS: dict[str, dict] = {}
SESSION_LIFETIME_SECONDS = 3600
ADMIN_LOGIN_ATTEMPTS: dict[str, list[float]] = {}

class LoginRequest(BaseModel):
    username: str = Field(..., description="The user's account username")
    password: str = Field(..., description="The account password")

@router.post("/login")
def login(login_data: LoginRequest, response: Response, request: Request):
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    attempts = ADMIN_LOGIN_ATTEMPTS.setdefault(ip, [])
    attempts[:] = [
        attempted_at
        for attempted_at in attempts
        if attempted_at > now - settings.admin_login_window_seconds
    ]
    if len(attempts) >= settings.admin_login_attempt_limit:
        raise HTTPException(status_code=429, detail="Too many login attempts")

    attempts.append(now)
    username = login_data.username
    password = login_data.password

    is_username_valid = secrets.compare_digest(username.encode("utf-8"), settings.admin_username.encode("utf-8"))
    if settings.admin_password.startswith("$2"):
        try:
            is_password_valid = bcrypt.checkpw(
                password.encode("utf-8"),
                settings.admin_password.encode("utf-8"),
            )
        except (TypeError, ValueError):
            is_password_valid = False
    else:
        is_password_valid = secrets.compare_digest(password.encode("utf-8"), settings.admin_password.encode("utf-8"))

    if not is_username_valid or not is_password_valid:
        banned = record_violation(ip, "failed_login", "/admin/login")
        log_event(ip, "/admin/login", "blocked", "auto_ban" if banned else "failed_login")
        if banned:
            raise HTTPException(status_code=403, detail="IP banned")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    ADMIN_LOGIN_ATTEMPTS.pop(ip, None)
    
    # issue a session token/cookie here
    session_token = secrets.token_hex(32)
    ACTIVE_SESSIONS[session_token] = {
        "username": username,
        "is_admin": True,
        "expires_at": time.time() + SESSION_LIFETIME_SECONDS
    }
    return {
        "status": "successfully logged in",
        "access_token": session_token,
        "token_type": "bearer"
    }


def require_admin(credentials: HTTPAuthorizationCredentials | None = Depends(security_scheme)) -> dict:    
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token."
        )

    token = credentials.credentials
    session_data = ACTIVE_SESSIONS.get(token)
    
    if not session_data:
        raise HTTPException(
            status_code=401,
            detail="Invalid token or session expired.",
        )
        
    if time.time() > session_data.get("expires_at", 0):
        ACTIVE_SESSIONS.pop(token, None)
        raise HTTPException(
            status_code=401,
            detail="Token has expired. Please log in again.",
        )

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid token or session expired.",
        )
        
    return session_data
