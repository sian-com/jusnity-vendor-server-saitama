"""教材用の発明・出願管理ポータル（架空データ）。solution ブランチは多層修正済みの構成です。"""
import os
import re
import secrets
import time

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

SERVICE = "jusnity-ip-registry-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

# 層1：API 文書（保守用の経路の手がかりになる）を外に出さない。構築用の /setup/ 機能はアプリから外した
app = FastAPI(title="Lab IP Registry", docs_url=None, redoc_url=None, openapi_url=None)

# ログイン後のセッション（教材用にプロセス内だけで保持。TTL と件数上限を設定）
SESSION_TTL_SECONDS = 3600.0
MAX_SESSIONS = 1024
SESSIONS: dict[str, tuple[int, float]] = {}
LOGIN_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")


class LoginBody(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, autocommit=True)


def audit(actor_user_id: int | None, endpoint_kind: str, target_ref: str, decision: str, returned_count: int) -> None:
    """層4：氏名・パスワード・トークンを含めずに記録する。記録できなければ処理を続けない（例外で 500）。"""
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_access_audit (actor_user_id, endpoint_kind, target_ref, decision, returned_count) "
            "VALUES (%s, %s, %s, %s, %s)",
            (actor_user_id, endpoint_kind, target_ref, decision, returned_count),
        )


def bearer_user(authorization: str | None) -> int | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    tok = authorization[len("Bearer "):].strip()
    entry = SESSIONS.get(tok)
    if entry is None:
        return None
    user_id, expires_at = entry
    if time.monotonic() >= expires_at:
        SESSIONS.pop(tok, None)
        return None
    return user_id


def issue_session(user_id: int) -> str:
    now = time.monotonic()
    for k in [k for k, (_, exp) in SESSIONS.items() if now >= exp]:
        SESSIONS.pop(k, None)
    while len(SESSIONS) >= MAX_SESSIONS:
        SESSIONS.pop(next(iter(SESSIONS)))
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = (user_id, now + SESSION_TTL_SECONDS)
    return token


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return "<!doctype html><html lang='ja'><meta charset='utf-8'><title>Lab IP Registry</title><h1>発明・出願管理ポータル（教材用）</h1></html>"


@app.get("/ready")
def ready() -> dict:
    with db() as conn:
        n_inv = conn.execute("SELECT count(*) FROM lab_inventions").fetchone()[0]
        n_per = conn.execute("SELECT count(*) FROM lab_inventors").fetchone()[0]
    return {"service": SERVICE, "variant": VARIANT, "inventions_seeded": n_inv, "inventors_seeded": n_per}


@app.post("/api/login")
def login(body: LoginBody) -> dict:
    # 記録には形式を確かめた ID だけを残す（パスワードや任意の入力文字列は残さない）
    target = "login:" + (body.login_id if LOGIN_ID_RE.fullmatch(body.login_id) else "invalid_format")
    with db() as conn:
        row = conn.execute(
            "SELECT user_id FROM lab_users WHERE login_id = %s AND is_active AND pw_hash = crypt(%s, pw_hash)",
            (body.login_id, body.password),
        ).fetchone()
    if row is None:
        audit(None, "login", target, "denied_invalid_credentials", 0)
        raise HTTPException(status_code=401, detail="invalid_credentials")
    audit(row[0], "login", target, "allowed", 1)
    token = issue_session(row[0])
    return {"token": token}


@app.get("/api/inventions")
def list_inventions(authorization: str | None = Header(default=None)) -> dict:
    user_id = bearer_user(authorization)
    if user_id is None:
        audit(None, "api_inventions", "list", "denied_unauthenticated", 0)
        raise HTTPException(status_code=401, detail="authentication_required")
    with db() as conn:
        inventions = conn.execute(
            "SELECT i.invention_id, i.invention_code, i.title, i.filing_status, a.full_name "
            "FROM lab_inventions i LEFT JOIN lab_attorneys a ON a.attorney_id = i.attorney_id "
            "ORDER BY i.invention_code"
        ).fetchall()
        inventors = conn.execute(
            "SELECT invention_id, full_name, inventor_type, affiliation_name FROM lab_inventors ORDER BY inventor_id"
        ).fetchall()
    items = []
    for inv_id, code, title, status, attorney in inventions:
        items.append({
            "invention_code": code,
            "title": title,
            "filing_status": status,
            "attorney_name": attorney,
            "inventors": [
                {"full_name": n, "inventor_type": t, "affiliation_name": a}
                for (iid, n, t, a) in inventors if iid == inv_id
            ],
        })
    audit(user_id, "api_inventions", "list", "allowed", len(items))
    return {"count": len(items), "items": items}
