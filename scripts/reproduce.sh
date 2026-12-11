#!/usr/bin/env bash
# main ブランチ（脆弱性のある構成）で、4つの層の問題が再現することを確かめる。
# 1件でも期待どおりでなければ終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23800}"
DB_PORT="${LAB_DB_PORT:-23801}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL DB_PORT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-ip-registry-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-ip-registry-lab did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

pre_logs="$(docker compose exec -T db psql -U postgres -d lab_ip_registry -t -A -c "SELECT count(*) FROM lab_access_audit;")"
if ! [[ "$pre_logs" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read lab_access_audit count (got '${pre_logs}')" >&2
  exit 1
fi

echo "=== [1] Setup leftovers: unauthenticated export endpoint and initial admin credential ==="
python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

base = os.environ["BASE_URL"]

def req(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

st, body = req("GET", "/setup/export")
if st != 200:
    sys.exit(f"FAIL: expected unauthenticated /setup/export to return 200 on vulnerable main, got {st}")
dump = json.loads(body).get("exported", {})
inventors = dump.get("lab_inventors") or []
inventions = dump.get("lab_inventions") or []
attorneys = dump.get("lab_attorneys") or []
if len(inventors) != 6 or len(inventions) != 4 or len(attorneys) != 3:
    sys.exit(f"FAIL: unexpected export sizes inventors={len(inventors)} inventions={len(inventions)} attorneys={len(attorneys)}")
names = {x.get("full_name") for x in inventors}
if "山田 太郎" not in names or not all(x.get("affiliation_address") for x in inventors):
    sys.exit("FAIL: export did not contain inventor names and affiliation addresses")
unfiled = [x.get("invention_code") for x in inventions if x.get("is_published") is False]
if "INV-2025-002" not in unfiled:
    sys.exit("FAIL: export did not contain unpublished invention INV-2025-002")
print(f"REPRODUCED [1a]: unauthenticated /setup/export returned {len(inventors)} inventors (with affiliation addresses), "
      f"{len(attorneys)} attorneys and {len(unfiled)} unpublished inventions.")

st, body = req("POST", "/api/login", {"login_id": "admin", "password": "admin"})
if st != 200:
    sys.exit(f"FAIL: expected initial admin/admin login to succeed on vulnerable main, got {st}")
token = json.loads(body).get("token")
st, body = req("GET", "/api/inventions", token=token)
if st != 200 or json.loads(body).get("count") != 4:
    sys.exit(f"FAIL: expected admin session to list 4 inventions, got {st}")
print("REPRODUCED [1b]: initial admin/admin credential is still active and can list all inventions.")
PY

echo "=== [2] Exposure: DB port reachable from the host, initial DB password, unrestricted egress ==="
python3 - <<'PY'
import os, socket, struct, sys

port = int(os.environ["DB_PORT"])
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
except OSError as e:
    sys.exit(f"FAIL: expected DB port {port} to be reachable on vulnerable main: {e}")
s.sendall(struct.pack("!ii", 8, 80877103))  # PostgreSQL SSLRequest
reply = s.recv(1)
s.close()
if reply not in (b"N", b"S"):
    sys.exit(f"FAIL: port {port} did not answer like PostgreSQL (reply={reply!r})")
print(f"REPRODUCED [2a]: host port 127.0.0.1:{port} answers the PostgreSQL protocol.")
PY

docker compose exec -T app python3 - <<'PY'
import sys, psycopg

try:
    with psycopg.connect(host="db", dbname="lab_ip_registry", user="postgres", password="postgres", connect_timeout=5) as conn:
        n = conn.execute("SELECT count(*) FROM lab_inventors").fetchone()[0]
except psycopg.Error as e:
    sys.exit(f"FAIL: expected initial postgres/postgres credential to work on vulnerable main: {e}")
routes = open("/proc/net/route").read().splitlines()[1:]
if not any(line.split()[1] == "00000000" for line in routes if line.split()):
    sys.exit("FAIL: expected app container to have a default route (egress) on vulnerable main")
print(f"REPRODUCED [2b]: initial postgres/postgres credential read {n} inventor rows, and the app container has a default route (egress open).")
PY

echo "=== [3] DB privilege: application role is SUPERUSER and can tamper or read server files ==="
docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    is_super = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    if is_super is not True:
        sys.exit(f"FAIL: expected lab_app to be SUPERUSER on vulnerable main, got {is_super}")
    with conn.transaction(force_rollback=True):
        n = conn.execute("UPDATE lab_inventions SET title = 'tampered' WHERE invention_code = 'INV-2025-001'").rowcount
        conn.execute("DROP TABLE lab_access_audit")
    if n != 1:
        sys.exit(f"FAIL: expected tamper UPDATE to touch 1 row, got {n}")
    host = conn.execute("SELECT pg_read_file('/etc/hostname')").fetchone()[0]
    if not host.strip():
        sys.exit("FAIL: expected pg_read_file to return server file content")
print("REPRODUCED [3]: lab_app is SUPERUSER; UPDATE/DROP succeeded (rolled back) and pg_read_file read a server file.")
PY

echo "=== [4] Audit trail: none of the requests above were recorded ==="
post_logs="$(docker compose exec -T db psql -U postgres -d lab_ip_registry -t -A -c "SELECT count(*) FROM lab_access_audit;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected no new audit rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
echo "REPRODUCED [4]: lab_access_audit stayed at ${post_logs} rows after export, admin login and listing."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
