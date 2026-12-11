#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1層ずつ別々に確かめる。
# 正常系（担当者のログインと一覧）が動くことも確かめる。1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23800}"
DB_PORT="${LAB_DB_PORT:-23801}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export BASE_URL PORT DB_PORT TMP_DIR

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-ip-registry-lab" and d.get("variant")=="hardened-solution" and d.get("inventions_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-ip-registry-lab (hardened-solution) did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_ip_registry -t -A -c "SELECT coalesce(max(log_id), 0) FROM lab_access_audit;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read lab_access_audit max(log_id) (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: setup endpoints closed (gateway and app), initial admin disabled, normal login and listing work ==="
python3 - <<'PY'
import json, os, pathlib, secrets, sys, urllib.error, urllib.request

base = os.environ["BASE_URL"]
tmp = pathlib.Path(os.environ["TMP_DIR"])
PII = ("山田 太郎", "佐藤 花子", "東京都サンプル区", "090-0000-00", "@example.invalid", "INV-2025-002", "社内メモ")

def req(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

# (a) ゲートウェイで止まる形（Nginx の 404。アプリの JSON ではない）
for path in ("/setup/export", "/setup/status", "/setup/export/", "/setup/export?format=json",
             "//setup/export", "/%73etup/export", "/setup/../setup/export"):
    st, body = req("GET", path)
    if st != 404 or body.lstrip().startswith("{") or any(m in body for m in PII):
        sys.exit(f"FAIL: expected gateway 404 (non-JSON) for {path}, got {st} body={body[:80]!r}")
# (b) ゲートウェイを通っても、アプリ側に経路が無い（大文字の別表記はゲートウェイを素通りする）
for path in ("/SETUP/export", "/Setup/status", "/openapi.json", "/docs"):
    st, body = req("GET", path)
    if st != 404 or json.loads(body) != {"detail": "Not Found"}:
        sys.exit(f"FAIL: expected app 404 for {path}, got {st} body={body[:80]!r}")

nonce = "WrongPass-" + secrets.token_hex(6)
(tmp / "nonce.txt").write_text(nonce, encoding="utf-8")
denied_logins = (
    ("admin", "admin"),
    ("admin", "password"),
    ("lab_staff01", nonce),
    ("admin' OR '1'='1", "x"),
)
for login_id, pw in denied_logins:
    st, body = req("POST", "/api/login", {"login_id": login_id, "password": pw})
    if st != 401 or json.loads(body) != {"detail": "invalid_credentials"}:
        sys.exit(f"FAIL: expected 401 invalid_credentials for login_id={login_id!r}, got {st} body={body[:80]!r}")

for token in (None, "invalid-token-" + secrets.token_hex(4)):
    st, body = req("GET", "/api/inventions", token=token)
    if st != 401 or json.loads(body) != {"detail": "authentication_required"}:
        sys.exit(f"FAIL: expected 401 authentication_required for token={'none' if token is None else 'invalid'}, got {st}")

st, body = req("POST", "/api/login", {"login_id": "lab_staff01", "password": "staff-demo-pass-2026"})
if st != 200:
    sys.exit(f"FAIL: normal staff login failed with {st}")
token = json.loads(body).get("token")
if not isinstance(token, str) or len(token) < 20:
    sys.exit("FAIL: staff login did not return a session token")
(tmp / "token.txt").write_text(token, encoding="utf-8")
st, body = req("GET", "/api/inventions", token=token)
d = json.loads(body) if st == 200 else {}
codes = [x.get("invention_code") for x in d.get("items", [])]
if st != 200 or codes != ["INV-2025-001", "INV-2025-002", "INV-2025-003", "INV-2025-004"]:
    sys.exit(f"FAIL: staff listing expected 4 inventions, got {st} codes={codes}")
if any("affiliation_address" in x or "contact_phone" in x for item in d["items"] for x in item.get("inventors", [])):
    sys.exit("FAIL: staff listing unexpectedly includes affiliation addresses or phone numbers")
print("PASS [1]: /setup/* blocked at gateway (7 variants) and absent in app (4 variants), 4 bad logins and 2 bad tokens rejected with 401, staff login and listing work.")
PY

echo "=== [2] Layer 2: only the gateway is published on 127.0.0.1, DB port closed, no egress from app/db, DB initial password changed ==="
cids="$(docker compose ps -q)"
if [[ "$(printf '%s\n' "$cids" | grep -c .)" -ne 3 ]]; then
  echo "FAIL: expected 3 running containers in this project, got: ${cids}" >&2
  exit 1
fi
gw_cid="$(docker compose ps -q gateway)"
printf '%s\n' "$cids" > "$TMP_DIR/cids.txt"
python3 - "$gw_cid" <<'PY'
import json, os, pathlib, socket, subprocess, sys

gw = sys.argv[1]
port = os.environ["PORT"]
cids = pathlib.Path(os.environ["TMP_DIR"], "cids.txt").read_text().split()
for cid in cids:
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"FAIL: docker inspect failed for {cid[:12]}: {out.stderr.strip()}")
    ports = json.loads(out.stdout) or {}
    published = {k: v for k, v in ports.items() if v}
    if cid == gw:
        b = published.get("8080/tcp") or []
        if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
            sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}->8080, got {published}")
    elif published:
        sys.exit(f"FAIL: container {cid[:12]} publishes host ports {published}")

db_port = int(os.environ["DB_PORT"])
try:
    s = socket.create_connection(("127.0.0.1", db_port), timeout=3)
    s.close()
    sys.exit(f"FAIL: something accepts connections on 127.0.0.1:{db_port}; DB port must be closed (stop the other service and retry)")
except ConnectionRefusedError:
    pass
except OSError as e:
    sys.exit(f"FAIL: unexpected error probing 127.0.0.1:{db_port}: {e}")
print(f"PASS [2a]: only gateway publishes 127.0.0.1:{port}; 127.0.0.1:{db_port} refuses connections.")
PY

docker compose exec -T app python3 - <<'PY'
import errno, socket, sys, psycopg

routes = [l.split() for l in open("/proc/net/route").read().splitlines()[1:] if l.split()]
if any(r[1] == "00000000" for r in routes):
    sys.exit("FAIL: app container still has a default route (egress possible)")
try:
    socket.create_connection(("192.0.2.1", 80), timeout=3).close()
    sys.exit("FAIL: app reached 192.0.2.1:80")
except socket.timeout:
    sys.exit("FAIL: connect to 192.0.2.1:80 timed out instead of failing immediately (route still exists?)")
except OSError as e:
    if e.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        sys.exit(f"FAIL: unexpected egress error {e}")
try:
    psycopg.connect(host="db", dbname="lab_ip_registry", user="postgres", password="postgres", connect_timeout=5).close()
    sys.exit("FAIL: initial postgres/postgres credential still works")
except psycopg.OperationalError as e:
    if "password authentication failed" not in str(e):
        sys.exit(f"FAIL: postgres/postgres failed for an unexpected reason: {e}")
print("PASS [2b]: app has no default route, egress fails with ENETUNREACH/EHOSTUNREACH, initial postgres/postgres rejected.")
PY

db_default_routes="$(docker compose exec -T db awk 'NR>1 && $2=="00000000" {n++} END {print n+0}' /proc/net/route)"
if [[ "$db_default_routes" != "0" ]]; then
  echo "FAIL: db container has a default route (egress possible): ${db_default_routes}" >&2
  exit 1
fi
echo "PASS [2c]: db container has no default route."

echo "=== [3] Layer 3: non-root app process and least-privilege DB role (42501 on every dangerous operation) ==="
pid1_uid="$(docker compose exec -T app python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if ! [[ "$pid1_uid" =~ ^[0-9]+$ ]] || [[ "$pid1_uid" == "0" ]]; then
  echo "FAIL: app PID 1 runs as uid '${pid1_uid}' (must be non-root)" >&2
  exit 1
fi

docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg

denied = [
    ("update_inventions", "UPDATE lab_inventions SET title = 'tampered'"),
    ("delete_inventors", "DELETE FROM lab_inventors"),
    ("truncate_inventions", "TRUNCATE lab_inventions CASCADE"),
    ("drop_inventions", "DROP TABLE lab_inventions CASCADE"),
    ("update_users", "UPDATE lab_users SET is_active = TRUE"),
    ("select_user_display_name", "SELECT display_name FROM lab_users"),
    ("select_invention_internal_note", "SELECT internal_note FROM lab_inventions"),
    ("select_inventor_contact", "SELECT affiliation_address, contact_email, contact_phone FROM lab_inventors"),
    ("select_attorney_email", "SELECT office_email FROM lab_attorneys"),
    ("select_audit", "SELECT * FROM lab_access_audit"),
    ("update_audit", "UPDATE lab_access_audit SET decision = 'allowed'"),
    ("delete_audit", "DELETE FROM lab_access_audit"),
    ("read_server_file", "SELECT pg_read_file('/etc/hostname')"),
    ("list_server_dir", "SELECT pg_ls_dir('.')"),
    ("create_table", "CREATE TABLE lab_tmp_probe (x int)"),
    ("alter_role", "ALTER ROLE lab_app SUPERUSER"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute(
        "SELECT usesuper, pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER'), "
        "pg_has_role(current_user, 'pg_read_server_files', 'MEMBER'), "
        "(SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner = current_user) "
        "FROM pg_user WHERE usename = current_user"
    ).fetchone()
    if row != (False, False, False, 0):
        sys.exit(f"FAIL: role attributes (usesuper, exec_program, read_files, owned_tables) = {row}")
    if conn.execute("SELECT count(*) FROM lab_inventions").fetchone()[0] != 4:
        sys.exit("FAIL: positive control SELECT on lab_inventions failed")
    for label, sql in denied:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(sql)
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={e.sqlstate} (expected 42501)")
print(f"PASS [3]: PID 1 non-root; lab_app is not superuser/owner/member of server-file roles; {len(denied)} dangerous operations denied with 42501.")
PY

echo "=== [4] Layer 4: audit rows match the 8 requests of step [1] one-to-one, without secrets or personal data ==="
docker compose exec -T db psql -U postgres -d lab_ip_registry -t -A \
  -c "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_user_id, endpoint_kind, target_ref, decision, returned_count FROM lab_access_audit WHERE log_id > ${start_max_id}) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - <<'PY'
import json, os, pathlib, sys

tmp = pathlib.Path(os.environ["TMP_DIR"])
raw = (tmp / "new_audits.json").read_text(encoding="utf-8").strip() or "[]"
rows = json.loads(raw)
expected = [
    (None, "login", "login:admin", "denied_invalid_credentials", 0),
    (None, "login", "login:admin", "denied_invalid_credentials", 0),
    (None, "login", "login:lab_staff01", "denied_invalid_credentials", 0),
    (None, "login", "login:invalid_format", "denied_invalid_credentials", 0),
    (None, "api_inventions", "list", "denied_unauthenticated", 0),
    (None, "api_inventions", "list", "denied_unauthenticated", 0),
    (2, "login", "login:lab_staff01", "allowed", 1),
    (2, "api_inventions", "list", "allowed", 4),
]
actual = [(r["actor_user_id"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
secrets_ = [(tmp / "nonce.txt").read_text(), (tmp / "token.txt").read_text(),
            "staff-demo-pass-2026", "' OR '", "山田 太郎", "佐藤 花子", "東京都サンプル区", "090-0000-00"]
for s in secrets_:
    if s and s in raw:
        sys.exit("FAIL: a password, token, or personal data value leaked into lab_access_audit")
print(f"PASS [4]: {len(actual)} audit rows matched one-to-one with no password, token, or personal data.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
