"""API Authentication Middleware — API Key + JWT stub.

This module provides:
- API Key authentication (via X-API-Key header)
- JWT authentication stub (interface only, extend for real JWT validation)
- 401/403 error responses
- OpenAPI security scheme annotation

To extend to real authentication:
- API Key: replace the simple string comparison with a hash-based check
  or move to a key derivation function (KDF).
- JWT: implement JWTVerifier.verify(token) to decode and validate
  JWT tokens (e.g., using PyJWT). The interface is already wired;
  replace the stub with real validation logic.
- For LDAP/OAuth2: add a new auth method that calls the identity provider,
  then integrate into the dependency injection chain.
"""

from __future__ import annotations

import os
import time
from typing import Optional

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader, APIKeyCookie
from starlette.requests import Request
from starlette.responses import JSONResponse

# --- Security scheme definitions for OpenAPI ---

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
API_KEY_COOKIE = APIKeyCookie(name="api_key", auto_error=False)


# --- Configuration helpers ---

def _get_api_key() -> str:
    """Return the configured API key from environment."""
    return os.getenv("API_KEY", "")


def _is_api_key_valid(key: str) -> bool:
    """Validate the provided API key against the configured key.

    This is a stub implementation: it performs a direct string comparison.
    For production, replace with a constant-time comparison (hmac.compare_digest)
    or a hashed key lookup to mitigate timing attacks.
    """
    if not key or not _get_api_key():
        return False
    # Use constant-time comparison to prevent timing attacks
    import hmac
    return hmac.compare_digest(key, _get_api_key())


# --- JWT stub ---

_JWT_SECRET = os.getenv("JWT_SECRET", "your_jwt_secret_change_in_production")
_JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
_JWT_EXPIRY_SECONDS = int(os.getenv("JWT_EXPIRY_SECONDS", "3600"))


class JWTVerifier:
    """JWT verification stub.

    This class provides the interface for JWT validation.
    To use real JWT validation:

    1. Install PyJWT: pip install pyjwt
    2. Replace the `verify` method body with actual JWT decoding and signature
       verification.
    3. Optionally call an external JWKS endpoint for public key retrieval.

    Example real implementation:
        import jwt
        try:
            payload = jwt.decode(
                token,
                _JWT_SECRET,
                algorithms=[_JWT_ALGORITHM],
                options={"verify_exp": True},
            )
            return payload
        except jwt.InvalidTokenError as e:
            raise HTTPException(status_code=401, detail=f"Invalid JWT: {e}")

    The `verify` method returns the decoded payload on success
    or raises an HTTPException on failure.
    """

    @staticmethod
    def verify(token: str) -> dict:
        """Verify a JWT token and return the decoded payload.

        Args:
            token: The raw JWT token string.

        Returns:
            The decoded JWT payload dict.

        Raises:
            HTTPException: 401 if the token is invalid or expired.
        """
        # STUB — replace with real JWT validation
        # Expected JWT format (stub only, not validated here):
        #   header.payload.signature  (not verified in stub mode)
        if not token:
            raise HTTPException(status_code=401, detail="Missing JWT token")

        # Simulate decoding without real verification
        # In stub mode, accept any non-empty token and return a dummy payload
        parts = token.split(".")
        if len(parts) != 3:
            raise HTTPException(status_code=401, detail="Malformed JWT token")

        # Return a stub payload — replace with real JWT decode
        stub_payload = {
            "sub": "stub_user",
            "iss": "agent-security-boundary-scanner",
            "exp": int(time.time()) + _JWT_EXPIRY_SECONDS,
            "iat": int(time.time()),
            "scope": "read write",
        }
        return stub_payload

    @staticmethod
    def create_test_token(payload: Optional[dict] = None) -> str:
        """Create a test token for local testing purposes.

        This is NOT for production use — only for generating test tokens
        in development or CI environments.
        """
        import base64
        import json

        def _b64enc(data: dict) -> str:
            return base64.urlsafe_b64encode(
                json.dumps(data).encode()
            ).rstrip(b"=").decode()

        header = {"alg": _JWT_ALGORITHM, "typ": "JWT"}
        payload = payload or {"sub": "test_user", "scope": "read write"}
        return f"{_b64enc(header)}.{_b64enc(payload)}.stub_signature"


# --- Auth dependency: API Key ---

async def verify_api_key(
    request: Request,
    api_key: str = Security(API_KEY_HEADER),
    cookie_key: str = Security(API_KEY_COOKIE),
) -> str:
    """Verify API Key from header or cookie.

    The key is checked against the API_KEY environment variable.
    Returns the key string on success.

    Raises:
        HTTPException: 401 if the key is missing or invalid.
        HTTPException: 403 if the key is present but not permitted.
    """
    # Accept from header or cookie
    key = api_key or cookie_key

    if not key:
        raise HTTPException(
            status_code=401,
            detail="Missing API key. Provide X-API-Key header or api_key cookie.",
        )

    if not _is_api_key_valid(key):
        raise HTTPException(
            status_code=403,
            detail="Invalid or forbidden API key.",
        )

    return key


# --- Auth dependency: JWT (stub) ---

async def verify_jwt(
    request: Request,
    authorization: Optional[str] = None,
) -> dict:
    """Verify JWT from Authorization: Bearer header.

    This is a stub implementation. Replace `JWTVerifier.verify`
    with real JWT validation to activate.

    Args:
        request: The incoming request (used to extract the header).
        authorization: Optional pre-extracted Authorization header value.

    Returns:
        The decoded JWT payload dict.

    Raises:
        HTTPException: 401 if the token is missing or invalid.
    """
    if authorization is None:
        authorization = request.headers.get("Authorization", "")

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Missing Authorization header. Use: Authorization: Bearer <token>",
        )

    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Invalid Authorization header format. Expected: Bearer <token>",
        )

    token = parts[1]

    try:
        payload = JWTVerifier.verify(token)
        return payload
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"JWT verification failed: {e}")


# --- Combined auth: API Key OR JWT (stub) ---

async def verify_any_auth(
    request: Request,
    api_key: str = Security(API_KEY_HEADER),
    cookie_key: str = Security(API_KEY_COOKIE),
    authorization: Optional[str] = None,
) -> dict:
    """Accept either API Key or JWT authentication.

    Tries API Key first; if missing, falls back to JWT.
    Returns a dict with the auth method used and the identity.

    Raises:
        HTTPException: 401 if neither authentication method is valid.
    """
    key = api_key or cookie_key
    if key:
        if _is_api_key_valid(key):
            return {"method": "api_key", "identity": key[:8] + "..."}
        raise HTTPException(status_code=403, detail="Invalid API key.")

    # Fall back to JWT
    try:
        payload = await verify_jwt(request, authorization)
        return {"method": "jwt", "identity": payload.get("sub", "unknown")}
    except HTTPException:
        raise HTTPException(
            status_code=401,
            detail="No valid API key or JWT token provided.",
        )


# --- Public endpoints (no auth required) ---

PUBLIC_PATHS = {"/health", "/ready", "/docs", "/openapi.json", "/redoc"}


def is_public_path(path: str) -> bool:
    """Return True if the path does not require authentication."""
    return path in PUBLIC_PATHS or path.startswith("/docs") or path.startswith("/openapi")


# --- Auth error response ---

def auth_error_response(status_code: int, detail: str) -> JSONResponse:
    """Return a JSON error response for auth failures."""
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail},
        headers={"WWW-Authenticate": "ApiKey"},
    )
