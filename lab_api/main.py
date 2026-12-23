
"""API Sentinel - Authentication and Authorization Practice Lab."""

from datetime import datetime, timedelta, timezone
import os

import jwt
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from starlette.middleware.base import BaseHTTPMiddleware


app = FastAPI(title="API Sentinel Security Lab")


# --------------------------------------------------
# RATE LIMITER CONFIGURATION
# --------------------------------------------------

limiter = Limiter(key_func=get_remote_address)

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

# --------------------------------------------------
# SECURITY RESPONSE HEADERS
# --------------------------------------------------

class SecurityHeadersMiddleware(BaseHTTPMiddleware):

    async def dispatch(self, request, call_next):
        response = await call_next(request)

        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )

        response.headers["X-Content-Type-Options"] = "nosniff"

        response.headers["X-Frame-Options"] = "DENY"

        response.headers["Referrer-Policy"] = (
            "strict-origin-when-cross-origin"
        )

        return response


app.add_middleware(SecurityHeadersMiddleware)


# --------------------------------------------------
# JWT CONFIGURATION
# --------------------------------------------------

# Local practice secret ONLY.
# Never use this default in production.

JWT_SECRET = os.getenv(
    "LAB_JWT_SECRET",
    "LOCAL-ONLY-CHANGE-ME-DO-NOT-USE-IN-PRODUCTION"
)

JWT_ALGORITHM = "HS256"
TOKEN_MINUTES = 30

password_hash = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)


# --------------------------------------------------
# DEMO USERS
# --------------------------------------------------

USERS = {
    "alice": {
        "id": 1,
        "username": "alice",
        "password_hash": password_hash.hash("AliceDemo!234"),
        "role": "user"
    },
    "bob": {
        "id": 2,
        "username": "bob",
        "password_hash": password_hash.hash("BobDemo!234"),
        "role": "user"
    }
}


PROFILES = {
    1: {
        "user_id": 1,
        "name": "Alice",
        "email": "alice@example.test"
    },
    2: {
        "user_id": 2,
        "name": "Bob",
        "email": "bob@example.test"
    }
}


# --------------------------------------------------
# LOGIN REQUEST MODEL
# --------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=128)


# --------------------------------------------------
# JWT TOKEN GENERATION
# --------------------------------------------------

def create_access_token(user):

    now = datetime.now(timezone.utc)

    payload = {
        "sub": user["username"],
        "user_id": user["id"],
        "role": user["role"],
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_MINUTES)
    }

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )


# --------------------------------------------------
# AUTHENTICATION VALIDATION
# --------------------------------------------------

def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer)
):

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"}
        )

    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["exp", "sub", "user_id"]}
        )

        username = payload.get("sub")
        user = USERS.get(username)

        if not user or user["id"] != payload.get("user_id"):
            raise HTTPException(
                status_code=401,
                detail="Invalid authentication token"
            )

        return user

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/health")
def health():
    return {"status": "practice-lab-running"}


# --------------------------------------------------
# LOGIN ENDPOINT
# --------------------------------------------------

@app.post("/auth/login")
def login(data: LoginRequest):

    user = USERS.get(data.username)

    if not user or not password_hash.verify(
        data.password,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    return {
        "access_token": create_access_token(user),
        "token_type": "bearer",
        "expires_in": TOKEN_MINUTES * 60
    }


# --------------------------------------------------
# AUTHENTICATED USER INFORMATION
# --------------------------------------------------

@app.get("/api/me")
def me(user: dict = Depends(current_user)):

    return {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"]
    }


# --------------------------------------------------
# INTENTIONALLY VULNERABLE BOLA ROUTE
# --------------------------------------------------

@app.get("/api/profiles/{user_id}")
def vulnerable_profile(
    user_id: int,
    user: dict = Depends(current_user)
):

    profile = PROFILES.get(user_id)

    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Profile not found"
        )

    return profile


# --------------------------------------------------
# SECURE PROFILE ROUTE
# --------------------------------------------------

@app.get("/api/secure/profiles/{user_id}")
def secure_profile(
    user_id: int,
    user: dict = Depends(current_user)
):

    if user["id"] != user_id and user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="You cannot access this profile"
        )

    profile = PROFILES.get(user_id)

    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Profile not found"
        )

    return profile


# --------------------------------------------------
# INTENTIONALLY VULNERABLE INPUT ENDPOINT
# --------------------------------------------------

@app.get("/api/items")
def items(
    limit: int = Query(default=10, ge=1, le=100)
):
    return {
        "limit": limit,
        "items": []
    }


# --------------------------------------------------
# INTENTIONALLY UNLIMITED SEARCH ENDPOINT
# --------------------------------------------------

# --------------------------------------------------
# RATE-LIMITED SEARCH ENDPOINT
# --------------------------------------------------

@app.get("/api/search")
@limiter.limit("5/minute")
def search(request: Request, q: str = "demo"):
    return {
        "query": q,
        "results": []
    }


# --------------------------------------------------
# INTENTIONALLY VERBOSE ERROR ENDPOINT
# --------------------------------------------------


# --------------------------------------------------
# SECURE ERROR HANDLING
# --------------------------------------------------

@app.get("/api/debug-error")
def debug_error():

    # Simulate an internal server error.
    # Do not expose traceback or internal paths.

    raise HTTPException(
        status_code=500,
        detail="An internal server error occurred"
    )

