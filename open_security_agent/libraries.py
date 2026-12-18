"""Identify the data libraries a project uses, so a sink is judged by the library it belongs to.

The same call means different things in different libraries. `query.where('id', value)` binds a
parameter in Knex, TypeORM, Sequelize and Kysely; `Model.$where(js)` runs JavaScript in MongoDB;
`text.find(x)` in Python is a string search. Reading every `.where()` as a document-database query
produced 373 high findings on one reviewer's SQL codebase, all of them wrong. This module answers
"which data layer is this file talking to" from three kinds of evidence:

  - manifests in scope (package.json, requirements*.txt, pyproject.toml, Pipfile, setup.py/cfg,
    composer.json, go.mod, pom.xml, build.gradle, Gemfile);
  - imports in the JavaScript/TypeScript and Python files the analyzers read;
  - the owner's declaration: `--libraries name,name` or `[stack] libraries` in `.osa.toml`
    (`name=family` for an in-house library the catalog cannot know).

Families:
  - document-db: filters are objects, so operator injection and `$where` apply;
  - sql: drivers, query builders and ORMs that bind parameters; interpolated SQL text is the risk;
  - other-datastore: key-value, search and parameterized document stores, listed for context.

A file belongs to the nearest directory above it that holds a manifest (its package). `applies()`
answers for one file and one family: the file imports such a library, its package uses one, the
package uses other data libraries but none of this family, or nothing was identified at all. The
last answer is reported as such, never as "safe": the finding is kept at medium for a person to
confirm, with the data layer marked unidentified.
"""
import ast
import json
import re
from pathlib import Path

from . import limits, project_config, scope_walk
from .finding import relative_location
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/libraries@1"
FAMILIES = ("document-db", "sql", "other-datastore")
MAX_BYTES = 512 * 1024
MAX_MANIFESTS = 2000
MAX_EVIDENCE = 5
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target",
    ".next", ".nuxt", "vendor", ".tox", ".mypy_cache", ".pytest_cache", ".open-security-agent-runs",
})

NPM = {
    "mongodb": "document-db", "mongoose": "document-db", "monk": "document-db", "mongojs": "document-db",
    "mongoist": "document-db", "papr": "document-db", "@typegoose/typegoose": "document-db",
    "@nestjs/mongoose": "document-db", "@mikro-orm/mongodb": "document-db", "nedb": "document-db",
    "@seald-io/nedb": "document-db", "nedb-promises": "document-db", "tingodb": "document-db",
    "camo": "document-db", "marsdb": "document-db", "mongodb-memory-server": "document-db",
    "knex": "sql", "objection": "sql", "bookshelf": "sql", "typeorm": "sql", "@nestjs/typeorm": "sql", "@n8n/typeorm": "sql",
    "sequelize": "sql", "sequelize-typescript": "sql", "@nestjs/sequelize": "sql", "kysely": "sql",
    "drizzle-orm": "sql", "@mikro-orm/postgresql": "sql", "@mikro-orm/mysql": "sql", "@mikro-orm/sqlite": "sql",
    "@mikro-orm/mariadb": "sql", "@prisma/client": "sql", "prisma": "sql", "pg": "sql", "pg-promise": "sql",
    "postgres": "sql", "mysql": "sql", "mysql2": "sql", "mariadb": "sql", "sqlite3": "sql", "better-sqlite3": "sql",
    "mssql": "sql", "tedious": "sql", "oracledb": "sql", "slonik": "sql", "massive": "sql", "waterline": "sql",
    "@databases/pg": "sql", "@databases/mysql": "sql", "@vercel/postgres": "sql", "@neondatabase/serverless": "sql",
    "firebase-admin": "other-datastore", "firebase": "other-datastore", "@google-cloud/firestore": "other-datastore",
    "redis": "other-datastore", "ioredis": "other-datastore", "@aws-sdk/client-dynamodb": "other-datastore",
    "@aws-sdk/lib-dynamodb": "other-datastore", "dynamoose": "other-datastore",
    "@elastic/elasticsearch": "other-datastore", "@supabase/supabase-js": "other-datastore",
    "cassandra-driver": "other-datastore", "neo4j-driver": "other-datastore",
}
PYPI = {
    "pymongo": "document-db", "motor": "document-db", "mongoengine": "document-db", "flask-pymongo": "document-db",
    "flask-mongoengine": "document-db", "beanie": "document-db", "odmantic": "document-db", "umongo": "document-db",
    "mongomock": "document-db", "djongo": "document-db", "montydb": "document-db",
    "sqlalchemy": "sql", "flask-sqlalchemy": "sql", "sqlmodel": "sql", "django": "sql", "peewee": "sql",
    "psycopg2": "sql", "psycopg2-binary": "sql", "psycopg": "sql", "asyncpg": "sql", "pymysql": "sql",
    "mysqlclient": "sql", "mysql-connector-python": "sql", "aiomysql": "sql", "aiosqlite": "sql",
    "tortoise-orm": "sql", "pony": "sql", "databases": "sql", "records": "sql", "pyodbc": "sql",
    "cx-oracle": "sql", "oracledb": "sql", "duckdb": "sql", "piccolo": "sql", "alembic": "sql",
    "redis": "other-datastore", "boto3": "other-datastore", "elasticsearch": "other-datastore",
    "firebase-admin": "other-datastore", "google-cloud-firestore": "other-datastore",
    "cassandra-driver": "other-datastore", "neo4j": "other-datastore",
}
# Top-level Python import name -> distribution in PYPI. boto3 is left out: importing it says nothing about DynamoDB.
PY_IMPORTS = {
    "pymongo": "pymongo", "bson": "pymongo", "gridfs": "pymongo", "motor": "motor", "mongoengine": "mongoengine",
    "flask_pymongo": "flask-pymongo", "flask_mongoengine": "flask-mongoengine", "beanie": "beanie",
    "odmantic": "odmantic", "umongo": "umongo", "mongomock": "mongomock", "djongo": "djongo", "montydb": "montydb",
    "sqlalchemy": "sqlalchemy", "flask_sqlalchemy": "flask-sqlalchemy", "sqlmodel": "sqlmodel", "django": "django",
    "peewee": "peewee", "psycopg2": "psycopg2", "psycopg": "psycopg", "asyncpg": "asyncpg", "pymysql": "pymysql",
    "MySQLdb": "mysqlclient", "aiomysql": "aiomysql", "aiosqlite": "aiosqlite", "sqlite3": "sqlite3",
    "tortoise": "tortoise-orm", "pony": "pony", "databases": "databases", "records": "records", "pyodbc": "pyodbc",
    "cx_Oracle": "cx-oracle", "oracledb": "oracledb", "duckdb": "duckdb", "piccolo": "piccolo",
    "redis": "redis", "elasticsearch": "elasticsearch", "cassandra": "cassandra-driver", "neo4j": "neo4j",
}
PYPI_STDLIB = {"sqlite3": "sql"}
COMPOSER = {
    "laravel/framework": "sql", "illuminate/database": "sql", "doctrine/orm": "sql", "doctrine/dbal": "sql",
    "cakephp/orm": "sql", "propel/propel": "sql",
    "mongodb/mongodb": "document-db", "mongodb/laravel-mongodb": "document-db", "jenssegers/mongodb": "document-db",
    "doctrine/mongodb-odm": "document-db", "predis/predis": "other-datastore",
}
GO = {
    "gorm.io/gorm": "sql", "github.com/jmoiron/sqlx": "sql", "github.com/jackc/pgx": "sql", "github.com/lib/pq": "sql",
    "github.com/go-sql-driver/mysql": "sql", "entgo.io/ent": "sql", "github.com/uptrace/bun": "sql",
    "github.com/mattn/go-sqlite3": "sql", "github.com/Masterminds/squirrel": "sql",
    "go.mongodb.org/mongo-driver": "document-db", "github.com/redis/go-redis": "other-datastore",
    "github.com/go-redis/redis": "other-datastore",
}
JVM = {
    "spring-boot-starter-data-jpa": "sql", "spring-boot-starter-jdbc": "sql", "spring-data-jpa": "sql",
    "hibernate-core": "sql", "mybatis": "sql", "mybatis-spring-boot-starter": "sql", "jooq": "sql",
    "postgresql": "sql", "mysql-connector-j": "sql", "mysql-connector-java": "sql", "exposed-core": "sql",
    "spring-boot-starter-data-mongodb": "document-db", "spring-boot-starter-data-mongodb-reactive": "document-db",
    "spring-data-mongodb": "document-db", "mongodb-driver-sync": "document-db", "mongo-java-driver": "document-db",
    "morphia-core": "document-db", "spring-boot-starter-data-redis": "other-datastore",
}
GEMS = {
    "rails": "sql", "activerecord": "sql", "sequel": "sql", "pg": "sql", "mysql2": "sql", "sqlite3": "sql",
    "mongoid": "document-db", "mongo": "document-db", "redis": "other-datastore",
}
CATALOGS = {"npm": NPM, "pypi": PYPI, "composer": COMPOSER, "go": GO, "jvm": JVM, "rubygems": GEMS}

REQUIREMENTS_NAME = re.compile(r"(?i)^(?:requirements|constraints)[\w.-]*\.(?:txt|in)$")
PY_SPEC = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
JS_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)['"]([^'"\n]{1,120})['"]""")
GEM_LINE = re.compile(r"""(?m)^\s*gem\s+['"]([\w-]+)['"]""")
ARTIFACT = re.compile(r"<artifactId>\s*([\w.-]+)\s*</artifactId>|['\"][\w.-]+:([\w.-]+)(?::[^'\"]*)?['\"]")
DECLARED = re.compile(r"(@?[A-Za-z0-9][\w./@-]*?)(?:=([a-z-]+))?")


def _pypi_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def npm_package(spec):
    """`@scope/name/sub` -> `@scope/name`, `name/sub` -> `name`; None for a relative or built-in import."""
    if not spec or spec[0] in "./#~" or spec.startswith(("node:", "bun:", "http:", "https:")):
        return None
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]


def js_imports(text):
    return {pkg for pkg in (npm_package(m.group(1)) for m in JS_IMPORT.finditer(text)) if pkg}


def python_imports(tree):
    """Top-level module names a parsed Python file imports."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            names.add(node.module.split(".")[0])
    return names


def _manifest_names(filename, text):
    """(ecosystem, names) a manifest declares. Parsing is tolerant: a broken file declares nothing."""
    lower = filename.lower()
    try:
        if lower in ("package.json", "composer.json"):
            data = json.loads(text)
            keys = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies") \
                if lower == "package.json" else ("require", "require-dev")
            names = set()
            for key in keys:
                if isinstance(data.get(key), dict):
                    names.update(str(k) for k in data[key])
            return ("npm" if lower == "package.json" else "composer"), names
        if REQUIREMENTS_NAME.match(filename):
            names = set()
            for line in text.splitlines():
                match = PY_SPEC.match(line.split("#", 1)[0])
                if match and not line.lstrip().startswith("-"):
                    names.add(_pypi_name(match.group(1)))
            return "pypi", names
        if lower in ("pyproject.toml", "pipfile"):
            import tomllib
            data = tomllib.loads(text)
            specs, tables = [], []
            project = data.get("project") if isinstance(data.get("project"), dict) else {}
            specs.extend(project.get("dependencies") or [])
            for group in (project.get("optional-dependencies") or {}).values():
                specs.extend(group or [])
            for group in (data.get("dependency-groups") or {}).values():
                specs.extend(item for item in group or [] if isinstance(item, str))
            poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
            tables.append(poetry.get("dependencies"))
            tables.append(poetry.get("dev-dependencies"))
            tables.extend((g or {}).get("dependencies") for g in (poetry.get("group") or {}).values())
            tables.extend((data.get("packages"), data.get("dev-packages")))
            names = {_pypi_name(m.group(1)) for m in (PY_SPEC.match(str(s)) for s in specs) if m}
            for table in tables:
                if isinstance(table, dict):
                    names.update(_pypi_name(str(k)) for k in table)
            return "pypi", names
        if lower in ("setup.py", "setup.cfg"):
            quoted = re.findall(r"""['"]([A-Za-z0-9][A-Za-z0-9._-]*)|(?m:^\s+([A-Za-z0-9][A-Za-z0-9._-]*))""", text)
            return "pypi", {_pypi_name(a or b) for a, b in quoted} & set(PYPI)
        if lower == "go.mod":
            modules = set(re.findall(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w.-]+/[\w./-]+)\s+v\d", text))
            return "go", {known for known in GO if any(m == known or m.startswith(known + "/") for m in modules)}
        if lower in ("pom.xml", "build.gradle", "build.gradle.kts"):
            return "jvm", {a or b for a, b in ARTIFACT.findall(text)}
        if lower == "gemfile":
            return "rubygems", set(GEM_LINE.findall(text))
    except (ValueError, TypeError, AttributeError):
        pass
    return None, set()


MANIFEST_NAMES = frozenset({"package.json", "composer.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg",
                            "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile"})


def is_manifest(filename):
    return filename.lower() in MANIFEST_NAMES or bool(REQUIREMENTS_NAME.match(filename))


def parse_declared(items):
    """`mongoose`, `acme-odm=document-db` -> [(name, family or None)]; malformed entries are dropped."""
    declared = []
    for item in project_config.split_names(items):
        match = DECLARED.fullmatch(item)
        if match and (match.group(2) is None or match.group(2) in FAMILIES):
            declared.append((match.group(1), match.group(2)))
    return declared


class Evidence:
    """What was seen of the project's data libraries, per package and per file."""

    def __init__(self, declared=()):
        self.found = {}             # (ecosystem, name) -> {"family", "sources": set, "paths": []}
        self.package_families = {}  # directory holding a manifest ("" = scope root) -> families seen under it
        self.file_families = {}     # file -> families of the libraries it imports
        self.manifest_dirs = set()
        self.manifests_read = 0
        self.declared_families = set()
        self.unknown_declared = []
        for name, family in parse_declared(declared):
            known = [(eco, catalog[name]) for eco, catalog in CATALOGS.items() if name in catalog]
            if family:
                self._add("declared", name, family, "declared", None)
            elif known:
                for eco, fam in known:
                    self._add(eco, name, fam, "declared", None)
            else:
                self.unknown_declared.append(name)
                continue
            self.declared_families.update([family] if family else [fam for _, fam in known])

    def _add(self, ecosystem, name, family, source, path):
        entry = self.found.setdefault((ecosystem, name), {"family": family, "sources": set(), "paths": []})
        entry["sources"].add(source)
        if path and path not in entry["paths"] and len(entry["paths"]) < MAX_EVIDENCE:
            entry["paths"].append(path)

    def manifest(self, rel, text):
        ecosystem, names = _manifest_names(rel.rsplit("/", 1)[-1], text)
        if ecosystem is None:
            return
        self.manifests_read += 1
        directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
        self.manifest_dirs.add(directory)
        catalog = CATALOGS[ecosystem]
        for name in sorted(names):
            if name in catalog:
                self._add(ecosystem, name, catalog[name], "manifest", rel)
                self.package_families.setdefault(directory, set()).add(catalog[name])

    def _package_of(self, rel):
        directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
        while True:
            if directory in self.manifest_dirs:
                return directory
            if not directory:
                return ""
            directory = directory.rsplit("/", 1)[0] if "/" in directory else ""

    def _imports(self, rel, ecosystem, pairs):
        families = set()
        for name, family in pairs:
            self._add(ecosystem, name, family, "import", rel)
            families.add(family)
        if families:
            self.file_families[rel] = families
            self.package_families.setdefault(self._package_of(rel), set()).update(families)
        return families

    def js(self, rel, text):
        return self._imports(rel, "npm", ((p, NPM[p]) for p in sorted(js_imports(text)) if p in NPM))

    def python(self, rel, tree):
        pairs = []
        for module in sorted(python_imports(tree)):
            dist = PY_IMPORTS.get(module)
            if dist:
                pairs.append((dist, PYPI.get(dist) or PYPI_STDLIB[dist]))
        return self._imports(rel, "pypi", pairs)

    def families_for(self, rel):
        """Families used by the file's package: every manifest above it, plus imports seen in the package."""
        families = set(self.declared_families)
        directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
        while True:
            families |= self.package_families.get(directory, set())
            if not directory:
                break
            directory = directory.rsplit("/", 1)[0] if "/" in directory else ""
        return families

    def applies(self, rel, family):
        """'file', 'package', 'absent' (other data libraries, none of this family) or 'unidentified'."""
        if family in self.file_families.get(rel, ()):
            return "file"
        families = self.families_for(rel)
        if family in families:
            return "package"
        return "absent" if families else "unidentified"

    def names(self, family=None):
        """Library names of one family, or of every family when none is given."""
        return sorted({name for (_, name), entry in self.found.items() if family in (None, entry["family"])})

    def report(self):
        rows = [{"name": name, "ecosystem": ecosystem, "family": entry["family"],
                 "source": sorted(entry["sources"]), "evidence": entry["paths"]}
                for (ecosystem, name), entry in sorted(self.found.items(), key=lambda kv: (kv[1]["family"], kv[0][1]))]
        families = {family: sorted({r["name"] for r in rows if r["family"] == family}) for family in FAMILIES}
        return {
            "identified": bool(rows),
            "families": {k: v for k, v in families.items() if v},
            "libraries": rows,
            "manifests_read": self.manifests_read,
            "declared_unknown": sorted(self.unknown_declared),
        }


def declared_libraries(root, extra=()):
    """Names from --libraries plus `[stack] libraries` in `.osa.toml` at the scope root."""
    return project_config.split_names(list(extra) + project_config.strings(project_config.load(root), "stack", "libraries"))


def read_manifests(root, evidence, *, prefix=""):
    """Feed every manifest under `root` to `evidence`. Returns True when the manifest cap stopped the walk."""
    root = Path(root)
    read = 0
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            if not is_manifest(filename):
                continue
            path = current_path / filename
            rel = relative_location(path.relative_to(root).as_posix())
            if rel is None or is_link(path):
                continue
            if read >= MAX_MANIFESTS:
                return True
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                text = read_scoped(root, rel, limit=MAX_BYTES).decode("utf-8", "replace")
            except (OSError, ValueError):
                continue
            read += 1
            evidence.manifest(f"{prefix}/{rel}" if prefix else rel, text)
    return False


def detect(scope, *, libraries=(), max_files=None):
    """Standalone inventory: manifests plus JavaScript/TypeScript and Python imports under `scope`."""
    max_files = limits.source_files(max_files)
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    evidence = Evidence(declared_libraries(root, libraries))
    manifests_truncated = read_manifests(root, evidence)
    files_scanned = skipped = 0
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            path = current_path / filename
            suffix = path.suffix.lower()
            if suffix not in (".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx") or is_link(path):
                continue
            rel = relative_location(path.relative_to(root).as_posix())
            if rel is None:
                continue
            if files_scanned >= max_files:
                skipped += 1
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                text = read_scoped(root, rel, limit=MAX_BYTES).decode("utf-8", "replace")
            except (OSError, ValueError):
                continue
            files_scanned += 1
            if suffix == ".py":
                try:
                    evidence.python(rel, ast.parse(text))
                except (SyntaxError, ValueError, RecursionError):
                    continue
            else:
                evidence.js(rel, text)
    limits_reached = ([limits.files_label(max_files)] if skipped else []) + (
        [f"manifests>{MAX_MANIFESTS}"] if manifests_truncated else [])
    return {
        "schema": SCHEMA,
        "complete": not limits_reached,
        "limits_reached": limits_reached,
        "files_scanned": files_scanned,
        **evidence.report(),
        "basis": "Data libraries named in manifests, imported by JavaScript/TypeScript and Python files, or declared "
                 "by the owner. A library loaded dynamically, vendored without a manifest or wrapped by an in-house "
                 "package is not seen; declare it with --libraries name=family or `[stack] libraries` in .osa.toml.",
    }
