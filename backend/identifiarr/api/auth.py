from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.security import (
    COOKIE_NAME,
    SESSION_DAYS,
    create_session_token,
    hash_password,
    new_api_token,
    require_user,
    user_count,
    verify_password,
)
from ..db.models import ApiToken, User
from ..db.session import get_session

router = APIRouter(prefix="/api/auth", tags=["auth"])


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SetupBody(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=256)


def _set_cookie(resp: Response, token: str) -> None:
    resp.set_cookie(
        COOKIE_NAME, token, max_age=SESSION_DAYS * 86400, httponly=True, samesite="lax", path="/"
    )


@router.get("/status")
async def auth_status(session: AsyncSession = Depends(get_session)):
    return {"setup_required": await user_count(session) == 0}


@router.post("/setup")
async def setup(body: SetupBody, response: Response, session: AsyncSession = Depends(get_session)):
    if await user_count(session) > 0:
        raise HTTPException(403, "Setup already completed")
    user = User(username=body.username, password_hash=hash_password(body.password))
    session.add(user)
    await session.commit()
    _set_cookie(response, create_session_token(user))
    return {"username": user.username}


@router.post("/login")
async def login(body: Credentials, response: Response, session: AsyncSession = Depends(get_session)):
    user = (await session.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Invalid username or password")
    _set_cookie(response, create_session_token(user))
    return {"username": user.username}


@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
async def me(user: User = Depends(require_user)):
    return {"username": user.username}


class PasswordChange(BaseModel):
    current: str
    new: str = Field(min_length=8, max_length=256)


@router.post("/password")
async def change_password(
    body: PasswordChange, user: User = Depends(require_user), session: AsyncSession = Depends(get_session)
):
    db_user = await session.get(User, user.id)
    if not db_user or not verify_password(body.current, db_user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    db_user.password_hash = hash_password(body.new)
    await session.commit()
    return {"ok": True}


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)


@router.get("/tokens")
async def list_tokens(_: User = Depends(require_user), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(select(ApiToken).order_by(ApiToken.id))).scalars()
    return [
        {"id": t.id, "name": t.name, "prefix": t.prefix, "created_at": t.created_at, "last_used": t.last_used}
        for t in rows
    ]


@router.post("/tokens")
async def create_token(
    body: TokenCreate, _: User = Depends(require_user), session: AsyncSession = Depends(get_session)
):
    raw, hashed, prefix = new_api_token()
    tok = ApiToken(name=body.name, token_hash=hashed, prefix=prefix)
    session.add(tok)
    await session.commit()
    return {"id": tok.id, "name": tok.name, "token": raw}


@router.delete("/tokens/{token_id}")
async def delete_token(token_id: int, _: User = Depends(require_user), session: AsyncSession = Depends(get_session)):
    tok = await session.get(ApiToken, token_id)
    if tok:
        await session.delete(tok)
        await session.commit()
    return {"ok": True}
