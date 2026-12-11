"""教材用の発明・出願管理ポータル（架空データ）。main ブランチは意図的に脆弱な構成です。"""
import os
import secrets

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

SERVICE = "jusnity-ip-registry-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab IP Registry")

# ログイン後のセッション（教材用にプロセス内だけで保持）
SESSIONS: dict[str, int] = {}


class LoginBody(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, autocommit=True)


def current_user(authorization: str | None) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    user_id = SESSIONS.get(authorization[len("Bearer "):].strip())
    if user_id is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user_id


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
    with db() as conn:
        row = conn.execute(
            "SELECT user_id FROM lab_users WHERE login_id = %s AND is_active AND pw_hash = crypt(%s, pw_hash)",
            (body.login_id, body.password),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="invalid_credentials")
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = row[0]
    return {"token": token}


@app.get("/api/inventions")
def list_inventions(authorization: str | None = Header(default=None)) -> dict:
    current_user(authorization)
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
    return {"count": len(items), "items": items}


# ---- 構築時に使った保守用の機能。構築が終わっても無効化されず、認証なしで残っている ----

@app.get("/setup/status")
def setup_status() -> dict:
    return {"setup_mode": True, "initial_admin_login_id": "admin", "note": "initial setup endpoints are still enabled"}


@app.get("/setup/export")
def setup_export() -> dict:
    """データ移行用の全件書き出し（認証なし）。"""
    with db() as conn:
        dump = {}
        for table in ("lab_inventions", "lab_inventors", "lab_attorneys"):
            dump[table] = conn.execute(
                f"SELECT coalesce(json_agg(t), '[]'::json) FROM {table} t"
            ).fetchone()[0]
    return {"exported": dump}
