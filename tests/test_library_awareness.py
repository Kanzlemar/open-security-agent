"""Regression tests for an outside reviewer's run on a large private system.

The reviewer got 439 alerts, 377 of them high, and 373 of those were one pattern: every `.where()`
call read as a document-database query in a codebase that uses a SQL query builder. The analyzers
also stopped at 3,000 files on a system with more than 5,000 in each half, and a database password
in a developer-only Compose file was rated like a deployed one. Each test pins one of those causes.
Fixtures are synthetic; no target source is included.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import (assess, compose, crypto_inventory, discover, html_reports, libraries, limits,
                                 pdf_reports, project_config, remediation, route_audit, taint_slice)

ROOT = Path(__file__).resolve().parents[1]


def tree(files):
    temp = tempfile.mkdtemp()
    for rel, body in files.items():
        path = Path(temp) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return temp


def sliced(files, **kwargs):
    root = tree(files)
    try:
        return taint_slice.slice_repository(root, **kwargs)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def found(report):
    return sorted((f["category"], f["severity"], f["sink"]["path"], f["sink"]["line"]) for f in report["findings"])


SQL_PACKAGE = '{"dependencies": {"express": "^4", "knex": "^3", "typeorm": "^0.3", "pg": "^8"}}'
MONGO_PACKAGE = '{"dependencies": {"express": "^4", "mongoose": "^8"}}'
BUILDER = (
    "import { getRepository, Brackets } from 'typeorm';\n"                                                  # 1
    "import knex from './db';\n"                                                                            # 2
    "export async function list(req, res) {\n"                                                              # 3
    "  const name = req.query.name;\n"                                                                      # 4
    "  const a = await knex('orders').where('id', req.params.id).first();\n"                                # 5
    "  const b = await knex('orders').where({ customer_id: req.query.customer }).limit(10);\n"              # 6
    "  const c = await knex('orders').where('title', 'like', `%${name}%`);\n"                               # 7
    "  const d = await getRepository('User').createQueryBuilder('u').where('u.name = :name', { name }).getMany();\n"   # 8
    "  const alias = 'u';\n"                                                                                # 9
    "  const e = await getRepository('User').createQueryBuilder('u').where(`${alias}.id = :id`, { id: req.params.id }).getOne();\n"  # 10
    "  const f = await knex('orders').whereRaw('id = ?', [req.params.id]);\n"                               # 11
    "  const g = await knex('orders').where((qb) => qb.where('a', name));\n"                                # 12
    "  res.json({ a, b, c, d, e, f, g });\n"                                                                # 13
    "}\n"
)


class LibraryEvidenceTest(unittest.TestCase):
    """The data libraries are read from manifests, imports and the owner's declaration."""

    def detect(self, files, **kwargs):
        root = tree(files)
        try:
            return libraries.detect(root, **kwargs)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_manifests_of_each_ecosystem_are_read(self):
        report = self.detect({
            "web/package.json": '{"dependencies": {"mongoose": "8"}, "devDependencies": {"knex": "3"}}',
            "api/requirements.txt": "Flask==3.0\nSQLAlchemy>=2.0  # orm\npymongo[srv]==4.6\n-r base.txt\n",
            "jobs/pyproject.toml": '[project]\ndependencies = ["asyncpg>=0.29"]\n[tool.poetry.dependencies]\nmotor = "^3"\n',
            "svc/go.mod": "module x\n\nrequire (\n\tgorm.io/gorm v1.25.0\n\tgo.mongodb.org/mongo-driver/v2 v2.0.0\n)\n",
            "php/composer.json": '{"require": {"laravel/framework": "^11"}}',
            "java/pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>",
            "ruby/Gemfile": "source 'https://rubygems.org'\ngem 'rails'\ngem \"mongoid\"\n",
        })
        self.assertTrue(report["complete"])
        self.assertEqual(report["manifests_read"], 7)
        names = {(row["ecosystem"], row["name"], row["family"]) for row in report["libraries"]}
        for expected in (("npm", "mongoose", "document-db"), ("npm", "knex", "sql"), ("pypi", "sqlalchemy", "sql"),
                         ("pypi", "pymongo", "document-db"), ("pypi", "asyncpg", "sql"), ("pypi", "motor", "document-db"),
                         ("go", "gorm.io/gorm", "sql"), ("go", "go.mongodb.org/mongo-driver", "document-db"),
                         ("composer", "laravel/framework", "sql"), ("jvm", "spring-boot-starter-data-jpa", "sql"),
                         ("rubygems", "rails", "sql"), ("rubygems", "mongoid", "document-db")):
            self.assertIn(expected, names)

    def test_imports_count_when_there_is_no_manifest(self):
        report = self.detect({
            "a.ts": "import { Model } from 'mongoose';\nconst k = require('@nestjs/typeorm/dist/common');\n",
            "b.py": "import pymongo\nfrom sqlalchemy.orm import Session\nfrom . import local\n",
        })
        self.assertEqual(report["families"], {"document-db": ["mongoose", "pymongo"], "sql": ["@nestjs/typeorm", "sqlalchemy"]})
        self.assertEqual({tuple(row["source"]) for row in report["libraries"]}, {("import",)})

    def test_relative_and_builtin_imports_are_not_packages(self):
        self.assertEqual(libraries.js_imports("import a from './knex';\nimport fs from 'node:fs';\nimport x from '@scope/pkg/sub';\n"),
                         {"@scope/pkg"})

    def test_owner_declares_a_library_the_catalog_cannot_know(self):
        report = self.detect({"a.ts": "import { repo } from '@acme/data';\n",
                              ".osa.toml": '[stack]\nlibraries = ["acme-odm=document-db"]\n'}, libraries=["knex, mystery"])
        self.assertEqual(report["families"], {"document-db": ["acme-odm"], "sql": ["knex"]})
        self.assertEqual(report["declared_unknown"], ["mystery"])

    def test_a_file_is_judged_by_its_own_package(self):
        evidence = libraries.Evidence()
        evidence.manifest("package.json", '{"private": true}')
        evidence.manifest("services/catalog/package.json", '{"dependencies": {"mongodb": "6"}}')
        evidence.manifest("services/billing/package.json", '{"dependencies": {"knex": "3"}}')
        evidence.js("services/billing/src/db.ts", "import knex from 'knex';\n")
        self.assertEqual(evidence.applies("services/catalog/src/items.ts", "document-db"), "package")
        self.assertEqual(evidence.applies("services/billing/src/invoices.ts", "document-db"), "absent")
        self.assertEqual(evidence.applies("services/billing/src/db.ts", "sql"), "file")
        self.assertEqual(evidence.applies("tools/script.ts", "sql"), "unidentified")

    def test_broken_manifest_and_config_declare_nothing(self):
        report = self.detect({"package.json": "{not json", "pyproject.toml": "[project\n", ".osa.toml": "stack = [\n"})
        self.assertFalse(report["identified"])
        self.assertEqual(project_config.load(ROOT / "does-not-exist"), {})

    def test_cli_command(self):
        root = tree({"package.json": SQL_PACKAGE})
        try:
            run = subprocess.run([sys.executable, "-m", "open_security_agent", "libraries", "--scope", root],
                                 cwd=ROOT, capture_output=True, text=True, check=True)
        finally:
            shutil.rmtree(root, ignore_errors=True)
        self.assertEqual(json.loads(run.stdout)["families"], {"sql": ["knex", "pg", "typeorm"]})


class QueryBuilderWhereTest(unittest.TestCase):
    """`.where()` is judged by the library it belongs to: the cause of 373 false high findings."""

    def test_bound_query_builder_conditions_are_not_findings(self):
        report = sliced({"package.json": SQL_PACKAGE, "src/orders.ts": BUILDER})
        self.assertEqual(found(report), [])
        self.assertEqual(report["libraries"]["families"], {"sql": ["knex", "pg", "typeorm"]})
        self.assertEqual(report["not_applicable"], {})

    def test_sql_text_built_from_request_data_is_sql_injection(self):
        report = sliced({"package.json": SQL_PACKAGE, "src/users.ts": (
            "import { getRepository, Brackets } from 'typeorm';\n"
            "export async function list(req, res, knex) {\n"
            "  const name = req.query.name;\n"
            "  const a = getRepository('U').createQueryBuilder('u').where(`u.name = '${name}'`);\n"          # 4
            "  const b = getRepository('U').createQueryBuilder('u').andWhere(\"u.email = '\" + req.body.email + \"'\");\n"  # 5
            "  const c = knex('t').orderByRaw(req.query.sort);\n"                                            # 6
            "  const d = getRepository('U').createQueryBuilder('u').where(new Brackets((qb) => { qb.where('u.a = :a', { a: name }).orWhere(`u.b = '${name}'`); }));\n"  # 7
            "  const e = getRepository('U').createQueryBuilder('u').where('u.id = ' + parseInt(req.params.id));\n"  # 8
            "}\n")})
        self.assertEqual(found(report), [
            ("sql-injection", "high", "src/users.ts", 4), ("sql-injection", "high", "src/users.ts", 5),
            ("sql-injection", "high", "src/users.ts", 6), ("sql-injection", "high", "src/users.ts", 7),
            ("sql-injection", "review", "src/users.ts", 8)])
        by_line = {f["sink"]["line"]: f for f in report["findings"]}
        self.assertEqual(by_line[4]["data_layer"], {"family": "sql", "basis": "file", "libraries": ["knex", "pg", "typeorm"]})
        self.assertEqual(by_line[6]["data_layer"]["basis"], "raw-sql-method")
        self.assertEqual(by_line[4]["cwe"], "CWE-89")

    def test_document_database_queries_need_a_document_database(self):
        handlers = (
            "const User = require('./models/user');\n"
            "exports.login = async (req, res) => { res.json(await User.findOne(req.body)); };\n"            # 2
            "exports.search = async (req, res) => {\n"
            "  const q = req.query.q;\n"
            "  const a = await User.find({ $where: \"this.name == '\" + q + \"'\" });\n"                    # 5
            "  const b = await User.where('name', req.query.name);\n"                                       # 6
            "  const c = await User.find().where('age').gte(Number(req.query.age));\n"                      # 7
            "  res.json({ a, b, c });\n};\n")
        mongo = sliced({"package.json": MONGO_PACKAGE, "src/users.js": handlers})
        self.assertEqual(found(mongo), [("nosql-injection", "high", "src/users.js", 2),
                                        ("nosql-injection", "high", "src/users.js", 5)])
        self.assertEqual({f["sink"]["line"]: f["data_layer"]["basis"] for f in mongo["findings"]},
                         {2: "package", 5: "mongodb-syntax"})
        # The same file in a SQL project: the raw request object is not a document query there, and the tool says so.
        sql = sliced({"package.json": SQL_PACKAGE, "src/users.js": handlers})
        self.assertEqual(found(sql), [("nosql-injection", "high", "src/users.js", 5)])  # `$where` is MongoDB syntax anywhere
        ruled_out = sql["not_applicable"]["nosql-injection"]
        self.assertEqual(ruled_out["candidates"], 1)
        self.assertEqual(ruled_out["examples"], ["src/users.js:2"])
        self.assertIn("knex", next(iter(ruled_out["reasons"])))

    def test_monorepo_services_are_judged_separately(self):
        report = sliced({
            "package.json": '{"private": true, "workspaces": ["services/*"]}',
            "services/catalog/package.json": '{"dependencies": {"mongodb": "6"}}',
            "services/billing/package.json": '{"dependencies": {"knex": "3"}}',
            "services/catalog/src/items.ts": "export async function list(req, res) { res.json(await items.find(req.query).toArray()); }\n",
            "services/billing/src/invoices.ts":
                "export async function list(req, res) {\n"
                "  const a = await db('invoices').where(req.query);\n"
                "  const b = await db('invoices').whereRaw(`customer = '${req.query.customer}'`);\n"
                "  res.json({ a, b });\n}\n",
        })
        self.assertEqual(found(report), [("nosql-injection", "high", "services/catalog/src/items.ts", 1),
                                         ("sql-injection", "high", "services/billing/src/invoices.ts", 3)])
        self.assertEqual(report["not_applicable"]["nosql-injection"]["examples"], ["services/billing/src/invoices.ts:2"])

    def test_unidentified_data_layer_is_kept_for_validation_not_guessed(self):
        block = {"handler.ts":
                 "import { repo } from '../../shared/repo';\n"
                 "export async function h(req, res) {\n"
                 "  const a = await repo.findOne(req.body);\n"
                 "  const b = await repo.createQueryBuilder('x').where(`x.id = ${req.params.id}`).getOne();\n"
                 "  const c = await repo.createQueryBuilder('x').where('x.id = :id', { id: req.params.id }).getOne();\n"
                 "  res.json({ a, b, c });\n}\n"}
        report = sliced(block)
        self.assertEqual(found(report), [("nosql-injection", "medium", "handler.ts", 3), ("sql-injection", "medium", "handler.ts", 4)])
        for item in report["findings"]:
            self.assertEqual(item["confidence"], "needs-validation")
            self.assertEqual(item["data_layer"]["basis"], "unidentified")
        self.assertFalse(report["libraries"]["identified"])
        # The owner says which library it is; the tool then judges by it.
        declared = sliced(block, libraries_declared=["typeorm"])
        self.assertEqual(found(declared), [("sql-injection", "high", "handler.ts", 4)])
        self.assertEqual(declared["not_applicable"]["nosql-injection"]["candidates"], 1)
        configured = sliced(dict(block, **{".osa.toml": '[stack]\nlibraries = ["mongoose"]\n'}))
        self.assertEqual(found(configured), [("nosql-injection", "high", "handler.ts", 3)])

    def test_python_find_on_text_is_a_string_search(self):
        views = (
            "from flask import Flask, request\n"
            "from .db import users\n"
            "app = Flask(__name__)\n"
            "@app.route('/u')\n"
            "def u():\n"
            "    flt = request.get_json()\n"
            "    doc = users.find_one(flt)\n"                                                                # 7
            "    title: str = 'hello world'\n"
            "    pos = title.find(request.args.get('q'))\n"                                                  # 9
            "    other = request.args['a'].find(request.args['b'])\n"                                        # 10
            "    rows = users.find({'$where': \"this.name == '\" + request.args['n'] + \"'\"})\n"            # 11
            "    return str(doc) + str(pos) + str(other) + str(list(rows))\n")
        mongo = sliced({"requirements.txt": "pymongo==4.6\n", "app/views.py": views})
        self.assertEqual(found(mongo), [("nosql-injection", "high", "app/views.py", 7), ("nosql-injection", "high", "app/views.py", 11)])
        self.assertEqual(mongo["not_applicable"]["nosql-injection"]["candidates"], 2)
        # Without a document database in the project, a filter passed to find_one is not a document query either.
        sql = sliced({"requirements.txt": "SQLAlchemy==2.0\n", "app/views.py": views})
        self.assertEqual(found(sql), [("nosql-injection", "high", "app/views.py", 11)])
        bare = sliced({"app/views.py": views})
        self.assertEqual(found(bare), [("nosql-injection", "high", "app/views.py", 11), ("nosql-injection", "medium", "app/views.py", 7)])

    def test_text_rule_does_not_hide_a_real_collection_query(self):
        report = sliced({"requirements.txt": "pymongo\n", "v.py": (
            "from flask import request\nfrom db import db\n"
            "def a():\n    users = 'users'\n    return users\n"
            "def b():\n    users = db.users\n    return users.find(request.get_json())\n"          # 8: also bound to text elsewhere
            "def c():\n    return db[request.args['c']].find(request.get_json())\n"               # 10: collection chosen by request
            "def d():\n    q = request.args['q']\n    return q.find(request.args['x'])\n"         # 13: text search
            "def e(label: str):\n    return label.find(request.args['x'])\n")})                   # 15: text search
        self.assertEqual(found(report), [("nosql-injection", "high", "v.py", 8), ("nosql-injection", "high", "v.py", 10)])
        self.assertEqual(report["not_applicable"]["nosql-injection"]["examples"], ["v.py:13", "v.py:15"])

    def test_finding_cap_is_declared_not_silent(self):
        original = taint_slice.MAX_FINDINGS
        taint_slice.MAX_FINDINGS = 1
        try:
            report = sliced({"package.json": SQL_PACKAGE, "a.ts":
                             "export function h(req, res, knex) {\n"
                             "  knex('t').whereRaw(`a = ${req.query.a}`);\n  knex('t').whereRaw(`b = ${req.query.b}`);\n}\n"})
        finally:
            taint_slice.MAX_FINDINGS = original
        self.assertEqual(report["finding_count"], 1)
        self.assertFalse(report["complete"])
        self.assertEqual(report["limits_reached"], ["findings>1"])


class LargeProjectLimitsTest(unittest.TestCase):
    """A system with more than 5,000 files per half is read in one run, and a limit that stops a run says so."""

    def test_default_covers_more_than_the_old_3000_file_ceiling(self):
        self.assertGreaterEqual(limits.SOURCE_FILES, 50_000)
        self.assertEqual(limits.source_files(None), limits.SOURCE_FILES)
        self.assertEqual(limits.source_files(120_000), 120_000)
        for bad in (0, -1, limits.SOURCE_FILES_CEILING + 1, True, "10"):
            with self.assertRaises(ValueError):
                limits.source_files(bad)
        files = {f"src/m{i // 100}/h{i}.ts": f"export const v{i} = {i};\n" for i in range(3100)}
        files["src/routes.ts"] = ("const router = require('express').Router();\n"
                                  "router.get('/a', requireAuth, (req, res) => res.json({}));\n")
        root = tree(files)
        try:
            for report in (discover.discover_repository(root), route_audit.audit_routes(root),
                           taint_slice.slice_repository(root), crypto_inventory.inventory_directory(root)):
                self.assertTrue(report["complete"], report["schema"])
                self.assertGreater(report["files_scanned"], 3000)
                self.assertEqual(report["limits_reached"], [])
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_a_reached_file_limit_names_itself_and_the_way_out(self):
        root = tree({f"src/h{i}.ts": "export const v = 1;\n" for i in range(5)})
        try:
            for report in (discover.discover_repository(root, max_files=2), route_audit.audit_routes(root, max_files=2),
                           taint_slice.slice_repository(root, max_files=2),
                           crypto_inventory.inventory_directory(root, max_files=2)):
                self.assertFalse(report["complete"], report["schema"])
                self.assertEqual(report["limits_reached"], ["files>2"])
                self.assertEqual(report["files_skipped"]["limit-reached"], 3)
                hint = limits.hint(report)
                self.assertIn("left 3 unread", hint)
                self.assertIn("--max-files 5", hint)
            whole = assess.assess(root)
            self.assertTrue(whole["complete"])
            capped = assess.assess(root, limits={"max_source_files": 2})
            self.assertFalse(capped["complete"])
            self.assertEqual(sorted(capped["limits_reached"]), ["crypto-inventory: files>2", "discover: files>2",
                                                                "route-audit: files>2", "taint-slice: files>2"])
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_every_route_is_analyzed_when_the_listing_is_cut(self):
        root = tree({"src/routes.js":
                     "const router = require('express').Router();\n"
                     "router.get('/a', requireAuth, (req, res) => res.json({}));\n"
                     "router.put('/a/:id', requireAuth, (req, res) => res.json({}));\n"
                     "router.delete('/a/:id', (req, res) => res.json({}));\n"})
        original = route_audit.MAX_ROUTES
        route_audit.MAX_ROUTES = 1
        try:
            report = route_audit.audit_routes(root)
        finally:
            route_audit.MAX_ROUTES = original
            shutil.rmtree(root, ignore_errors=True)
        self.assertEqual(report["route_count"], 3)
        self.assertEqual(len(report["routes"]), 1)
        self.assertEqual(report["listing_truncated"], ["listed-routes>1"])
        self.assertTrue(report["complete"])
        self.assertEqual([(f["method"], f["path"]) for f in report["findings"]], [("DELETE", "/a/:id")])

    def test_many_crypto_candidates_do_not_abort_the_inventory(self):
        root = tree({"a.py": "import hashlib\nh = hashlib.md5(b'x')\n", "b.py": "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"})
        original = crypto_inventory.MAX_TOTAL_CANDIDATES
        crypto_inventory.MAX_TOTAL_CANDIDATES = 1
        try:
            report = crypto_inventory.inventory_directory(root)
        finally:
            crypto_inventory.MAX_TOTAL_CANDIDATES = original
            shutil.rmtree(root, ignore_errors=True)
        self.assertFalse(report["complete"])
        self.assertEqual(report["limits_reached"], ["candidate-rows>1"])
        self.assertEqual(report["files_scanned"], 2)
        self.assertGreaterEqual(sum(report["by_class"].values()), 2)  # counts stay exact


DEV_DB = ("services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_USER: postgres\n"
          "      POSTGRES_PASSWORD: postgres\n    ports:\n      - \"5432:5432\"\n")
APP_STACK = ("services:\n  api:\n    build: .\n    privileged: true\n    environment:\n      JWT_SECRET: abcdef123456\n"
             "  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: postgres\n")


class ComposeContextTest(unittest.TestCase):
    """A password on a developer-only database is still reported, at the weight its context gives it."""

    def audit(self, files, **kwargs):
        root = tree(files)
        try:
            return compose.audit_directory(root, **kwargs)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def rows(self, report, path):
        return {f["rule"]: f for f in report["findings"] if f["path"] == path}

    def test_named_local_file_keeps_the_finding_at_low(self):
        report = self.audit({"docker-compose.dev.yml": DEV_DB, ".devcontainer/docker-compose.yml": DEV_DB,
                             "compose.override.yaml": DEV_DB, "docker/local/compose.yml": DEV_DB})
        for path in ("docker-compose.dev.yml", ".devcontainer/docker-compose.yml", "compose.override.yaml",
                     "docker/local/compose.yml"):
            rows = self.rows(report, path)
            for rule in ("literal-secret-env", "database-port-published"):
                self.assertEqual(rows[rule]["severity"], "low", path)
                self.assertEqual(rows[rule]["severity_without_context"], "medium")
                self.assertEqual(rows[rule]["context"], "local-development")
                self.assertRegex(rows[rule]["context_basis"], r"^(file name|folder): ")
            self.assertNotIn("context", rows["capabilities-not-dropped"])
        self.assertEqual(report["contexts"]["docker-compose.dev.yml"]["context"], "local-development")

    def test_production_names_are_never_inferred_local(self):
        # A production word anywhere in the path wins, and a folder that merely starts with a development word
        # (an application called dev-portal) says nothing about where its Compose file runs.
        report = self.audit({"deploy/docker-compose.prod.yml": DEV_DB, "docker-compose.staging.yml": DEV_DB,
                             "deploy-prod/docker-compose.dev.yml": APP_STACK, "apps/dev-portal/docker-compose.yml": APP_STACK})
        for item in report["findings"]:
            self.assertNotIn("context", item)
        self.assertEqual({f["severity"] for f in report["findings"] if f["rule"] == "literal-secret-env"}, {"medium"})
        self.assertEqual(len([f for f in report["findings"] if f["rule"] == "literal-secret-env"]), 6)
        self.assertEqual(report["contexts"], {})

    def test_backing_services_only_is_flagged_for_confirmation_at_full_severity(self):
        rows = self.rows(self.audit({"docker-compose.yml": DEV_DB}), "docker-compose.yml")
        env_row = rows["literal-secret-env"]
        self.assertEqual((env_row["severity"], env_row["context"], env_row["confidence"]),
                         ("medium", "possibly-local-development", "needs-validation"))
        # A file that builds or deploys the application is not a backing-services stack.
        app = self.rows(self.audit({"docker-compose.yml": APP_STACK}), "docker-compose.yml")
        self.assertNotIn("context", app["literal-secret-env"])

    def test_owner_declaration_lowers_only_the_context_rules(self):
        files = {"docker-compose.yml": APP_STACK, ".osa.toml": '[context]\nlocal_development = ["docker-compose.yml"]\n'}
        rows = self.rows(self.audit(files), "docker-compose.yml")
        self.assertEqual(rows["literal-secret-env"]["severity"], "low")
        self.assertEqual(rows["literal-secret-env"]["context_basis"], "declared by the owner: docker-compose.yml")
        self.assertEqual(rows["privileged-container"]["severity"], "high")
        self.assertNotIn("context", rows["privileged-container"])
        # The same declaration from the command line, for a part of a repository read on its own.
        part = self.audit({"docker-compose.yml": APP_STACK}, local_development=["infra/local/**"], prefix="infra/local")
        self.assertEqual(self.rows(part, "docker-compose.yml")["literal-secret-env"]["severity"], "low")
        self.assertEqual(part["declared_local_development"], ["infra/local/**"])

    def test_globs_stay_inside_the_repository(self):
        self.assertEqual(project_config.path_globs(["../etc/*", "/abs/x.yml", "docker/dev/**, compose.yml", "a\\b"]),
                         ["abs/x.yml", "docker/dev/**", "compose.yml"])
        self.assertEqual(project_config.matches("docker/dev/db/compose.yml", ["docker/dev/**"]), "docker/dev/**")
        self.assertEqual(project_config.matches("x/compose.yml", ["compose.yml"]), "compose.yml")
        self.assertIsNone(project_config.matches("docker/prod/compose.yml", ["docker/dev/**"]))


class ReportsShowTheContextTest(unittest.TestCase):
    """The assessment and its reports state the data layer, what it ruled out and each file's context."""

    @classmethod
    def setUpClass(cls):
        cls.root = tree({"package.json": SQL_PACKAGE, "src/orders.ts": BUILDER, "docker-compose.dev.yml": DEV_DB,
                         "src/users.js": "exports.login = async (req, res) => { res.json(await User.findOne(req.body)); };\n"})
        cls.report = assess.assess(cls.root, name="shop")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_assessment_records_stack_and_ruled_out_sinks(self):
        self.assertEqual(self.report["stack"]["families"], {"sql": ["knex", "pg", "typeorm"]})
        self.assertEqual(self.report["not_applicable"]["nosql-injection"]["candidates"], 1)
        self.assertEqual(self.report["summary"]["by_severity"]["high"], 0)
        env_row = next(f for f in self.report["findings"] if f["category"] == "compose-literal-secret-env")
        self.assertEqual((env_row["severity"], env_row["detail"]["context"]), ("low", "local-development"))

    def test_plan_and_reports_say_it_in_both_languages(self):
        english = remediation.plan_markdown(self.report, "en")
        self.assertIn("Data libraries: SQL: knex, pg, typeorm.", english)
        self.assertIn("Calls matched and not reported: 1", english)
        self.assertIn("context: local development, kept at low (file name: dev)", english)
        portuguese = remediation.plan_markdown(self.report, "pt")
        self.assertIn("Bibliotecas de dados: SQL: knex, pg, typeorm.", portuguese)
        self.assertIn("contexto: desenvolvimento local, mantido em baixo (nome do arquivo: dev)", portuguese)
        self.assertNotIn("no document-db library", portuguese)
        for lang, phrase in (("en", "Data layer"), ("pt", "Camada de dados")):
            self.assertIn(phrase, html_reports.findings_report(self.report, lang))
            self.assertTrue(pdf_reports.findings_pdf(self.report, lang).startswith(b"%PDF-"))

    def test_split_run_shares_the_evidence_of_the_whole_repository(self):
        root = tree({"package.json": '{"private": true, "dependencies": {"mongoose": "8"}}',
                     "apps/api/src/users.js": "exports.login = async (req, res) => { res.json(await User.findOne(req.body)); };\n",
                     "apps/web/src/page.js": "export const x = 1;\n"})
        try:
            report = assess.assess_split(root, ["apps/*"])
        finally:
            shutil.rmtree(root, ignore_errors=True)
        self.assertEqual(report["stack"]["families"], {"document-db": ["mongoose"]})
        finding = next(f for f in report["findings"] if f["category"] == "nosql-injection")
        self.assertEqual((finding["severity"], finding["path"]), ("high", "apps/api/src/users.js"))


if __name__ == "__main__":
    unittest.main()
