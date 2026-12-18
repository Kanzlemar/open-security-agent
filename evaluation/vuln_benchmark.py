"""Reproducible benchmark for route-audit, taint-slice, and loopback authz-replay.

Evaluates labeled positive (vulnerable) and negative (clean/fixed) multi-framework cases
offline and against an ephemeral 127.0.0.1 HTTP fixture server. Supports --check <path>
to gate precision and recall in CI.
"""
import argparse
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from open_security_agent import authz_replay, route_audit, taint_slice

ROUTE_CASES = (
    ("fastapi-missing-put-guard", True, {
        "api.py": (
            "from fastapi import APIRouter, Depends\n"
            "router = APIRouter(prefix='/orders')\n"
            "@router.get('/{order_id}')\n"
            "def read_order(order_id: int, user=Depends(get_current_user)): ...\n"
            "@router.put('/{order_id}')\n"
            "def update_order(order_id: int): ...\n"
        ),
    }),
    ("fastapi-router-level-guard-clean", False, {
        "api.py": (
            "from fastapi import APIRouter, Depends\n"
            "router = APIRouter(prefix='/orders', dependencies=[Depends(get_current_user)])\n"
            "@router.get('/{order_id}')\n"
            "def read_order(order_id: int): ...\n"
            "@router.delete('/{order_id}')\n"
            "def delete_order(order_id: int): ...\n"
        ),
    }),
    ("express-neighbour-delete-gap", True, {
        "routes.js": (
            "const app = require('express')();\n"
            "app.get('/api/invoices/:id', requireAuth, getInvoice);\n"
            "app.delete('/api/invoices/:id', deleteInvoice);\n"
        ),
    }),
    ("express-public-auth-routes-clean", False, {
        "routes.js": (
            "const app = require('express')();\n"
            "app.get('/api/users/:id', requireAuth, getUser);\n"
            "app.post('/api/users/login', login);\n"
            "app.get('/healthz', health);\n"
        ),
    }),
    ("nextjs-app-router-sibling-gap", True, {
        "app/api/projects/route.ts": (
            "export async function GET(req: Request) {\n"
            "  const session = await getServerSession();\n"
            "  return Response.json([]);\n"
            "}\n"
        ),
        "app/api/projects/[id]/route.ts": (
            "export async function DELETE(req: Request) {\n"
            "  return Response.json({ deleted: true });\n"
            "}\n"
        ),
    }),
    ("nextjs-app-router-guarded-clean", False, {
        "app/api/projects/route.ts": (
            "export async function GET(req: Request) {\n"
            "  const session = await getServerSession();\n"
            "  return Response.json([]);\n"
            "}\n"
        ),
        "app/api/projects/[id]/route.ts": (
            "export async function DELETE(req: Request) {\n"
            "  const session = await getServerSession();\n"
            "  return Response.json({ deleted: true });\n"
            "}\n"
        ),
    }),
    ("nextjs-project-guard-helper-clean", False, {
        "lib/guardas.ts": (
            "export async function denyUnlessAdmin() {\n"
            "  const s = await auth();\n"
            "  if (!s || s.user.role !== 'ADMIN') return NextResponse.json({}, { status: 403 });\n"
            "  return null;\n}\n"
        ),
        "app/api/admin/status/route.ts": (
            "export async function GET() { const s = await getServerSession(); if (!s) return new Response(null, { status: 401 }); return Response.json([]); }\n"
        ),
        "app/api/admin/users/[id]/route.ts": (
            "export async function DELETE(req, { params }) { const n = await denyUnlessAdmin(); if (n) return n; return Response.json({}); }\n"
        ),
    }),
    ("nextjs-open-route-beside-project-guards", True, {
        "lib/guardas.ts": (
            "export async function denyUnlessAdmin() {\n"
            "  const s = await auth();\n"
            "  if (!s) return NextResponse.json({}, { status: 403 });\n"
            "  return null;\n}\n"
        ),
        "app/api/admin/status/route.ts": (
            "export async function GET() { const r = await denyUnlessAdmin(); if (r) return r; return Response.json([]); }\n"
        ),
        "app/api/admin/users/[id]/route.ts": (
            "export async function DELETE(req, { params }) { await prisma.user.delete({ where: { id: params.id } }); return Response.json({}); }\n"
        ),
    }),
)

TAINT_CASES = (
    ("python-interprocedural-sqli", True, {
        "views.py": (
            "from flask import Flask, request\nfrom db import find_user\napp = Flask(__name__)\n"
            "@app.get('/u')\ndef u():\n    return find_user(request.args['name'])\n"
        ),
        "db.py": (
            "import sqlite3\ndef find_user(name):\n"
            "    return sqlite3.connect(':memory:').execute(\"SELECT * FROM u WHERE n='\" + name + \"'\")\n"
        ),
    }),
    ("python-parameterized-sql-clean", False, {
        "views.py": (
            "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
            "@app.get('/u')\ndef u():\n"
            "    return sqlite3.connect(':memory:').execute('SELECT * FROM u WHERE n = ?', (request.args['name'],))\n"
        ),
    }),
    ("python-sqlalchemy-core-bound-clean", False, {
        "svc.py": (
            "from sqlalchemy import update, select\nfrom flask import request\n"
            "def up(conn):\n    name = request.args['name']\n"
            "    conn.execute(update(Model).where(Model.id == 1).values(name=name))\n"
            "    return conn.execute(select(Model).where(Model.name == name))\n"
        ),
    }),
    ("python-name-collision-ambiguous-receiver-clean", False, {
        "portal.py": (
            "from flask import request\nclass Portal:\n    def handle(self):\n"
            "        v = request.args['q']\n        self.service.executar(v)\n"
        ),
        "a/billing.py": "def executar(value):\n    cur.execute('SELECT * FROM t WHERE x = ' + value)\n",
        "b/other.py": "def executar(value):\n    cur.execute('DELETE FROM t WHERE x = ' + value)\n",
    }),
    ("python-nosql-where-injection", True, {
        "api.py": (
            "from flask import Flask, request\napp = Flask(__name__)\n"
            "@app.post('/find')\ndef find(col):\n"
            "    return col.find({'$where': 'this.name == \"' + request.args['q'] + '\"'})\n"
        ),
    }),
    ("python-mcp-tool-cmdi", True, {
        "tools.py": (
            "import subprocess\n"
            "@mcp.tool()\ndef ping_host(target: str):\n"
            "    return subprocess.run('ping -c 1 ' + target, shell=True)\n"
        ),
    }),
    ("python-typed-int-route-clean", False, {
        "api.py": (
            "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/item/{item_id}')\ndef get_item(item_id: int):\n"
            "    return os.system('echo ' + str(item_id))\n"
        ),
    }),
    ("js-cross-file-sqli", True, {
        "routes.ts": (
            "import { runSearch } from './repo';\n"
            "app.get('/search', (req, res) => {\n"
            "  const term = req.query.q;\n"
            "  return runSearch(term);\n"
            "});\n"
        ),
        "repo.ts": (
            "export function runSearch(filter: string) {\n"
            "  return db.query(`SELECT * FROM products WHERE title LIKE '%${filter}%'`);\n"
            "}\n"
        ),
    }),
    ("js-nosql-where-and-vm-sandbox", True, {
        "order.js": (
            "app.post('/b2b', (req, res) => {\n"
            "  const cid = req.body.cid;\n"
            "  orders.find({ $where: `this.cid == '${cid}'` });\n"
            "});\n"
        ),
    }),
    ("js-parameterized-query-clean", False, {
        "routes.ts": (
            "app.get('/search', (req, res) => {\n"
            "  const term = req.query.q;\n"
            "  return sequelize.query('SELECT * FROM p WHERE t = ?', { replacements: [term] });\n"
            "});\n"
        ),
    }),
    # Field case: RegExp.prototype.exec on a request header was reported as command injection.
    ("js-regexp-exec-clean", False, {
        "auth.ts": (
            "app.get('/me', (req, res) => {\n"
            "  const m = /^Bearer (.+)$/.exec(req.headers.authorization);\n"
            "  const re = new RegExp('^[a-z]+$');\n"
            "  return res.json({ ok: re.exec(req.query.name) !== null, token: m && m[1].length });\n"
            "});\n"
        ),
    }),
    ("js-child-process-alias-cmdi", True, {
        "run.js": (
            "const cp = require('node:child_process');\n"
            "app.post('/run', (req, res) => {\n"
            "  cp.exec('convert ' + req.body.file);\n"
            "});\n"
        ),
    }),
    # Field case: every `.where()` of a SQL query builder was reported as NoSQL injection (373 false highs).
    ("js-sql-builder-bound-where-clean", False, {
        "package.json": '{"dependencies": {"knex": "^3", "typeorm": "^0.3"}}',
        "orders.ts": (
            "app.get('/orders/:id', async (req, res) => {\n"
            "  const row = await knex('orders').where('id', req.params.id).first();\n"
            "  const list = await knex('orders').where({ customer_id: req.query.customer });\n"
            "  const one = await repo.createQueryBuilder('o').where('o.id = :id', { id: req.params.id }).getOne();\n"
            "  res.json({ row, list, one });\n"
            "});\n"
        ),
    }),
    ("js-sql-builder-interpolated-where", True, {
        "package.json": '{"dependencies": {"typeorm": "^0.3"}}',
        "users.ts": (
            "app.get('/users', async (req, res) => {\n"
            "  const name = req.query.name;\n"
            "  res.json(await repo.createQueryBuilder('u').where(`u.name = '${name}'`).getMany());\n"
            "});\n"
        ),
    }),
    ("js-mongoose-raw-request-filter", True, {
        "package.json": '{"dependencies": {"mongoose": "^8"}}',
        "login.js": "app.post('/login', async (req, res) => { res.json(await User.findOne(req.body)); });\n",
    }),
    ("python-str-find-clean", False, {
        "requirements.txt": "Flask==3.0\nSQLAlchemy==2.0\n",
        "views.py": (
            "from flask import Flask, request\napp = Flask(__name__)\n"
            "@app.get('/s')\ndef s():\n    text = 'some long text'\n"
            "    return str(text.find(request.args['q']))\n"
        ),
    }),
)


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code, ctype, payload):
        raw = payload.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        tok = self.headers.get("Authorization", "")
        if self.path == "/api/admin/export":
            # Broken auth: returns JSON even with no token
            self._send(200, "application/json", '{"rows":42}')
        elif self.path == "/api/invoices/inv-a1":
            # BOLA: checks that a token is present, but fails to check tenant ownership
            if not tok:
                self._send(401, "application/json", '{"error":"unauthenticated"}')
            else:
                self._send(200, "application/json", '{"id":"inv-a1","owner":"tenant-a"}')
        elif self.path == "/api/orders/ord-a1":
            # Properly enforced: only tenant-a token allowed
            if tok == "Bearer tok-tenant-a":
                self._send(200, "application/json", '{"id":"ord-a1","owner":"tenant-a"}')
            elif not tok:
                self._send(401, "application/json", '{"error":"unauthenticated"}')
            else:
                self._send(403, "application/json", '{"error":"forbidden"}')
        elif self.path == "/app/settings":
            # SPA HTML fallback trap: owner gets JSON, unauthenticated gets 200 HTML shell
            if tok == "Bearer tok-tenant-a":
                self._send(200, "application/json", '{"theme":"dark"}')
            else:
                self._send(200, "text/html; charset=utf-8", "<!doctype html><html><body>Login</body></html>")
        else:
            self._send(404, "application/json", '{"error":"not-found"}')


def _score(outcomes):
    tp = sum(1 for expected, predicted in outcomes if expected and predicted)
    fp = sum(1 for expected, predicted in outcomes if not expected and predicted)
    tn = sum(1 for expected, predicted in outcomes if not expected and not predicted)
    fn = sum(1 for expected, predicted in outcomes if expected and not predicted)
    precision = round(100.0 * tp / (tp + fp), 2) if (tp + fp) else 100.0
    recall = round(100.0 * tp / (tp + fn), 2) if (tp + fn) else 100.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision_pct": precision, "recall_pct": recall}


def run_benchmark():
    route_outcomes = []
    for name, expected_vuln, files in ROUTE_CASES:
        with tempfile.TemporaryDirectory() as tmp:
            for rel, content in files.items():
                p = Path(tmp) / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            rep = route_audit.audit_routes(tmp)
            predicted = rep["high_confidence_count"] > 0
            route_outcomes.append((name, expected_vuln, predicted))

    taint_outcomes = []
    for name, expected_vuln, files in TAINT_CASES:
        with tempfile.TemporaryDirectory() as tmp:
            for rel, content in files.items():
                p = Path(tmp) / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            rep = taint_slice.slice_repository(tmp)
            predicted = rep["unsanitized_count"] > 0
            taint_outcomes.append((name, expected_vuln, predicted))

    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        spec = {
            "schema": authz_replay.SPEC_SCHEMA,
            "base_url": f"http://127.0.0.1:{port}",
            "principals": {
                "tenant-a": {"header": "Authorization", "env": "OSA_BENCH_TENANT_A"},
                "tenant-b": {"header": "Authorization", "env": "OSA_BENCH_TENANT_B"},
            },
            "cases": [
                {"id": "admin-export-broken-auth", "method": "GET", "path": "/api/admin/export",
                 "owner": "tenant-a", "denied": ["anonymous", "tenant-b"]},
                {"id": "invoice-bola", "method": "GET", "path": "/api/invoices/inv-a1",
                 "owner": "tenant-a", "denied": ["anonymous", "tenant-b"]},
                {"id": "order-enforced", "method": "GET", "path": "/api/orders/ord-a1",
                 "owner": "tenant-a", "denied": ["anonymous", "tenant-b"]},
                {"id": "spa-fallback-clean", "method": "GET", "path": "/app/settings",
                 "owner": "tenant-a", "denied": ["anonymous"]},
            ],
        }
        env = {"OSA_BENCH_TENANT_A": "Bearer tok-tenant-a", "OSA_BENCH_TENANT_B": "Bearer tok-tenant-b"}
        replay = authz_replay.run_spec(json.dumps(spec).encode("utf-8"), environ=env)
    finally:
        server.shutdown()
        server.server_close()

    expected_replay = {
        "admin-export-broken-auth": True,
        "invoice-bola": True,
        "order-enforced": False,
        "spa-fallback-clean": False,
    }
    flagged_ids = {f["id"] for f in replay["findings"]}
    replay_outcomes = [(cid, exp, cid in flagged_ids) for cid, exp in expected_replay.items()]

    return {
        "schema": "open-security-agent/vuln-benchmark@1",
        "route_audit": {
            **_score([(e, p) for _, e, p in route_outcomes]),
            "cases": [{"id": n, "expected": e, "predicted": p} for n, e, p in route_outcomes],
        },
        "taint_slice": {
            **_score([(e, p) for _, e, p in taint_outcomes]),
            "cases": [{"id": n, "expected": e, "predicted": p} for n, e, p in taint_outcomes],
        },
        "authz_replay": {
            **_score([(e, p) for _, e, p in replay_outcomes]),
            "cases": [{"id": n, "expected": e, "predicted": p} for n, e, p in replay_outcomes],
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path, help="verify results match a committed JSON baseline")
    args = parser.parse_args()
    actual = run_benchmark()
    if args.check is not None:
        expected = json.loads(args.check.read_text(encoding="utf-8"))
        if actual != expected:
            raise SystemExit("Vulnerability benchmark drifted from " + str(args.check))
    print(json.dumps(actual, indent=2))


if __name__ == "__main__":
    main()
