from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, WebSocket, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..crypto import jwt_secret
from ..db.models import ApiToken, User, utcnow
from ..db.session import get_session, sessionmaker

COOKIE_NAME = "identifiarr_session"
SESSION_DAYS = 30


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except ValueError:
        return False


def create_session_token(user: User) -> str:
    exp = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)
    return jwt.encode({"sub": str(user.id), "u": user.username, "exp": exp}, jwt_secret(), algorithm="HS256")


def new_api_token() -> tuple[str, str, str]:
    raw = "idf_" + secrets.token_urlsafe(32)
    return raw, hash_api_token(raw), raw[:10]


def hash_api_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


async def user_count(session: AsyncSession) -> int:
    return (await session.execute(select(func.count(User.id)))).scalar_one()


async def _resolve(session: AsyncSession, cookie: str | None, bearer: str | None) -> User | None:
    if cookie:
        try:
            payload = jwt.decode(cookie, jwt_secret(), algorithms=["HS256"])
            user = await session.get(User, int(payload["sub"]))
            if user:
                return user
        except (jwt.PyJWTError, KeyError, ValueError):
            pass
    if bearer:
        tok = (
            await session.execute(select(ApiToken).where(ApiToken.token_hash == hash_api_token(bearer)))
        ).scalar_one_or_none()
        if tok:
            tok.last_used = utcnow()
            await session.commit()
            user = (await session.execute(select(User).order_by(User.id).limit(1))).scalar_one_or_none()
            return user
    return None


def _bearer(header: str | None) -> str | None:
    if header and header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


async def require_user(request: Request, session: AsyncSession = Depends(get_session)) -> User:
    user = await _resolve(
        session,
        request.cookies.get(COOKIE_NAME),
        _bearer(request.headers.get("authorization")) or request.headers.get("x-api-key"),
    )
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    return user


async def ws_user(ws: WebSocket) -> User | None:
    async with sessionmaker()() as session:
        return await _resolve(session, ws.cookies.get(COOKIE_NAME), ws.query_params.get("token"))
