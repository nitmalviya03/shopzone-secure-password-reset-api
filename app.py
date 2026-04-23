import asyncio
import hashlib
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, Tuple

import uvicorn
from fastapi import FastAPI, HTTPException, Request, status
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field, field_validator
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

# Structured JSON Logging
logging.basicConfig(
    level=logging.INFO,
    format='{"time": "%(asctime)s", "level": "%(levelname)s", "event": "%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
logger = logging.getLogger("shopzone.auth")

# Password Hashing — bcrypt, work factor 13 (OWASP recommended)
pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=13,
)

# Constants
TOKEN_EXPIRATION_MINUTES  = 15
RATE_LIMIT_FORGOT_MINUTES = 5
RATE_LIMIT_FORGOT_MAX     = 3
RATE_LIMIT_RESET_MINUTES  = 15
RATE_LIMIT_RESET_MAX      = 5

# In-Memory Store
users_db: Dict[str, Dict] = {
    "alice@shopzone.com": {"password_hash": pwd_context.hash("OldPassword123!")},
    "bob@shopzone.com":   {"password_hash": pwd_context.hash("OldPassword456!")},
}

reset_tokens_db:   Dict[str, Dict]          = {}
user_active_token: Dict[str, str]           = {}
rate_limits_db:    Dict[str, Tuple[int, float]] = {}

# Trusted Proxies

TRUSTED_PROXIES: set = set()

# Helpers
def hash_token(token: str) -> str:
    """SHA-256 hash of raw token — raw token is never stored."""
    return hashlib.sha256(token.encode()).hexdigest()

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def get_client_ip(req: Request) -> str:
    """
    Only trust X-Forwarded-For from known trusted proxies.
    Prevents IP spoofing by arbitrary clients.
    """
    xff = req.headers.get("X-Forwarded-For", "")
    if xff and req.client and req.client.host in TRUSTED_PROXIES:
        return xff.split(",")[0].strip()
    return req.client.host if req.client else "unknown"


def check_rate_limit(
    endpoint: str, identifier: str, max_requests: int, window_minutes: int
):
    """Fixed window rate limiter — raises 429 when limit exceeded."""
    now  = time.time()
    key  = f"{endpoint}:{identifier}"
    count, reset_time = rate_limits_db.get(key, (0, 0.0))

    if now > reset_time:
        count      = 1
        reset_time = now + (window_minutes * 60)
    else:
        count += 1

    rate_limits_db[key] = (count, reset_time)

    if count > max_requests:
        logger.warning(f"rate_limit_exceeded endpoint={endpoint} id={identifier}")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please try again later.",
        )

# Background Cleanup Task

async def cleanup_expired():
    """Runs every 60 seconds — prevents unbounded memory growth."""
    while True:
        await asyncio.sleep(60)

        now = datetime.now(timezone.utc)

        expired_tokens = [
            t for t, d in reset_tokens_db.items() if d["expires_at"] < now
        ]
        for t in expired_tokens:
            email = reset_tokens_db[t]["email"]
            del reset_tokens_db[t]
            if user_active_token.get(email) == t:
                del user_active_token[email]

        now_ts = time.time()
        expired_keys = [k for k, (_, rt) in rate_limits_db.items() if now_ts > rt]
        for k in expired_keys:
            del rate_limits_db[k]

        logger.info(
            f"cleanup_run expired_tokens={len(expired_tokens)} "
            f"expired_rate_keys={len(expired_keys)}"
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(cleanup_expired())
    yield
    task.cancel()

# Security Headers

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )
        response.headers["X-Content-Type-Options"]  = "nosniff"
        response.headers["X-Frame-Options"]         = "DENY"
        response.headers["Cache-Control"]           = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        response.headers["Referrer-Policy"]         = "no-referrer"
        return response

app = FastAPI(title="ShopZone Account Recovery API", lifespan=lifespan)
app.add_middleware(SecurityHeadersMiddleware)

# Request Models

class ForgotPasswordRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)


class ResetPasswordRequest(BaseModel):
    token:        str = Field(..., min_length=32, max_length=128)
    new_password: str = Field(
        ..., min_length=12, max_length=128,
        description="Min 12 chars: upper, lower, digit, special character"
    )

    @field_validator("new_password")
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not re.search(r"\d", v):
            raise ValueError("Password must contain at least one digit.")
        if not re.search(r"[\W_]", v):
            raise ValueError("Password must contain at least one special character.")
        return v

# POST /auth/forgot-password
@app.post("/auth/forgot-password", status_code=status.HTTP_200_OK)
async def forgot_password(request: ForgotPasswordRequest, req: Request):
    ip    = get_client_ip(req)
    email = request.email.lower()

    # Rate limit by IP and by email independently
    check_rate_limit("forgot:ip",    ip,    RATE_LIMIT_FORGOT_MAX, RATE_LIMIT_FORGOT_MINUTES)
    check_rate_limit("forgot:email", email, RATE_LIMIT_FORGOT_MAX, RATE_LIMIT_FORGOT_MINUTES)

    email_exists = email in users_db

    if email_exists:
        raw_token    = secrets.token_urlsafe(32)
        hashed_token = hash_token(raw_token)
        expires_at   = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRATION_MINUTES)

        # Invalidate any existing token for the account
        old_hashed = user_active_token.get(email)
        if old_hashed and old_hashed in reset_tokens_db:
            del reset_tokens_db[old_hashed]
            logger.info(f"reset_token_invalidated email={email}")

        # Store only the hash — raw token never persisted
        reset_tokens_db[hashed_token] = {"email": email, "expires_at": expires_at}
        user_active_token[email]      = hashed_token

        logger.info(f"reset_token_issued ip={ip} email={email}")

        # Only log token prefix — full raw token never appears in logs
        logger.debug(
            f"email_simulation to={email} "
            f"token_prefix={raw_token[:8]}... expires_at={expires_at}"
        )

        # Console output for local testing only
        print(f"\n[EMAIL SIMULATION]")
        print(f"  To      : {email}")
        print(f"  Token   : {raw_token}")
        print(f"  Expires : {TOKEN_EXPIRATION_MINUTES} minutes from now\n")

    else:
        # Dummy op to balance response timing — prevents enumeration via timing
        _ = secrets.token_urlsafe(32)

    return {"message": "If an account with that email exists, a reset link has been sent."}

# POST /auth/reset-password
@app.post("/auth/reset-password", status_code=status.HTTP_200_OK)
async def reset_password(request: ResetPasswordRequest, req: Request):
    ip           = get_client_ip(req)
    hashed_token = hash_token(request.token)

    check_rate_limit("reset:ip", ip, RATE_LIMIT_RESET_MAX, RATE_LIMIT_RESET_MINUTES)

    token_data = reset_tokens_db.get(hashed_token)

    if not token_data:
        logger.warning(f"reset_token_invalid ip={ip}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired token.",
        )

    if datetime.now(timezone.utc) > token_data["expires_at"]:
        email = token_data["email"]
        del reset_tokens_db[hashed_token]
        if user_active_token.get(email) == hashed_token:
            del user_active_token[email]
        logger.warning(f"reset_token_expired ip={ip}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired token.",
        )

    email        = token_data["email"]
    current_hash = users_db[email].get("password_hash", "")

    # Reject if new password is same as current
    if current_hash and verify_password(request.new_password, current_hash):
        logger.warning(f"password_reuse_rejected email={email} ip={ip}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from your current password.",
        )

    # Apply new password and invalidate token — one-time use
    users_db[email]["password_hash"] = get_password_hash(request.new_password)
    del reset_tokens_db[hashed_token]
    if user_active_token.get(email) == hashed_token:
        del user_active_token[email]

    logger.info(f"password_reset_success email={email} ip={ip}")

    return {"message": "Password has been successfully reset."}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
