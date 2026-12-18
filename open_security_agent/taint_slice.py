"""Light static source-to-sink slicing across functions in a scoped repository.

Python is read with the standard-library `ast` module. Untrusted values start at web request
accessors (Flask, Django, aiohttp, Starlette), at the parameters of route handlers, and at the
arguments of MCP or agent tools. They are followed through assignments, string building, and
calls into other functions defined in the repository, up to a bounded call depth, until they
reach a sensitive call: SQL execution, process execution, dynamic evaluation, unsafe
deserialization, outbound HTTP, file paths, or template rendering. A path that passes a known
sanitizer or a typed or schema-validated parameter is reported as sanitized, not dropped.

JavaScript and TypeScript are read structurally, one file at a time: values taken from
`req.body`, `req.query`, `req.params`, `req.headers` and `req.cookies` are followed through local
assignments into the same sink classes. Calls across files are not followed in JavaScript.

A data sink is judged by the library it belongs to (see `libraries`). A query-builder condition such
as `.where('id', value)` binds a parameter, so it is a finding only when SQL text is built from
request data. A document-database query is a finding for MongoDB's `$where`, or for a raw request
object used as the filter where the project uses a document database. Python's `text.find(x)` is a
string search. Calls that matched and were ruled out are counted under `not_applicable`.

Nothing is executed and no source line is echoed. Each finding is a review candidate with a
source locator, a sink locator, and the chain of functions in between.
"""
import ast
import hashlib
import os
import re
from pathlib import Path

from . import scope_walk
from . import crypto_inventory, finding, libraries, limits
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/taint-slice@1"
MAX_FILES = limits.SOURCE_FILES
MAX_BYTES = 512 * 1024
MAX_DEPTH = 4
MAX_WORK = 40000          # function analyses allowed per WORK_FILES Python files read
WORK_FILES = 3000
MAX_FINDINGS = 2000


# ----------------------------------------------------------------------------- data layer

class _DataLayer:
    """Which data library a sink belongs to, for one run. See `libraries` for the evidence model.

    `nosql()` and `sql_builder()` return the fields to add to a finding, or None when the sink does not
    apply in that file. What is ruled out is counted with its reason, so the report shows it.
    """

    def __init__(self, evidence=None, prefix=""):
        self.evidence = evidence or libraries.Evidence()
        self.prefix = prefix
        self.not_applicable = {}
        self._ruled_out = set()
        self.js_truncated = False

    def rule_out(self, category, rel, line, reason):
        if (category, rel, line) in self._ruled_out:
            return
        self._ruled_out.add((category, rel, line))
        entry = self.not_applicable.setdefault(category, {"candidates": 0, "reasons": {}, "examples": []})
        entry["candidates"] += 1
        entry["reasons"][reason] = entry["reasons"].get(reason, 0) + 1
        if len(entry["examples"]) < 5:
            entry["examples"].append(f"{rel}:{line}")

    def key(self, rel):
        """The file's path in the evidence, which is kept from the repository root."""
        return f"{self.prefix}/{rel}" if self.prefix else rel

    def state(self, rel, family):
        return self.evidence.applies(self.key(rel), family)

    def _decide(self, category, family, rel, line, other):
        state = self.state(rel, family)
        imported = self.evidence.file_families.get(self.key(rel), set())
        if state == "package" and other in imported:
            self.rule_out(category, rel, line, f"the file imports a {other} library and no {family} one")
            return None
        if state == "absent":
            used = ", ".join((self.evidence.names(other) or self.evidence.names())[:4])
            self.rule_out(category, rel, line, f"no {family} library in this package (it uses {used})")
            return None
        if state == "unidentified":
            return {"severity": "medium", "confidence": "needs-validation",
                    "data_layer": {"family": family, "basis": "unidentified", "libraries": []}}
        return {"data_layer": {"family": family, "basis": state, "libraries": self.evidence.names(family)[:6]}}

    def nosql(self, rel, line, *, mongo_syntax=False):
        if mongo_syntax:  # `$where` is MongoDB query syntax wherever it appears
            return {"data_layer": {"family": "document-db", "basis": "mongodb-syntax",
                                   "libraries": self.evidence.names("document-db")[:6]}}
        return self._decide("nosql-injection", "document-db", rel, line, "sql")

    def sql_builder(self, rel, line, *, raw=False):
        if raw:  # whereRaw/havingRaw take SQL text in every query builder
            return {"data_layer": {"family": "sql", "basis": "raw-sql-method", "libraries": self.evidence.names("sql")[:6]}}
        return self._decide("sql-injection", "sql", rel, line, "document-db")


# The data layer of the current run; replaced by slice_repository.
_DATA = _DataLayer()

CWE = {
    "sql-injection": "CWE-89", "nosql-injection": "CWE-943", "command-injection": "CWE-78",
    "argument-injection": "CWE-88", "code-injection": "CWE-94", "unsafe-deserialization": "CWE-502",
    "ssrf": "CWE-918", "path-traversal": "CWE-22", "template-injection": "CWE-1336", "open-redirect": "CWE-601",
    "ldap-injection": "CWE-90", "xss": "CWE-79",
}

# ----------------------------------------------------------------------------- Python model

REQUEST_NAMES = frozenset({"request", "req", "self.request"})
REQUEST_ATTRS = frozenset({
    "args", "form", "values", "json", "data", "files", "cookies", "headers", "get_json", "query_params",
    "path_params", "GET", "POST", "body", "FILES", "COOKIES", "META", "query", "match_info", "post", "content",
    "query_string", "view_args", "stream",
})
ROUTE_DECORATORS = frozenset({"get", "post", "put", "delete", "patch", "route", "api_route", "websocket", "api_view"})
TOOL_DECORATORS = frozenset({"tool", "function_tool", "mcp_tool"})
SAFE_ANNOTATIONS = frozenset({"int", "float", "bool", "UUID", "uuid.UUID", "datetime", "date", "Decimal", "conint", "confloat"})
SANITIZERS = frozenset({
    "int", "float", "bool", "uuid.UUID", "UUID", "Decimal", "shlex.quote", "quote", "os.path.basename",
    "secure_filename", "werkzeug.utils.secure_filename", "html.escape", "escape", "markupsafe.escape",
    "bleach.clean", "re.escape", "urllib.parse.quote", "parse_obj", "model_validate", "validate", "clean",
    "sanitize", "normalize_path", "safe_join", "werkzeug.security.safe_join", "abs", "len", "hashlib.sha256",
    "relative_location", "secure_relative_path",
})
# What each sanitizer neutralises. A name not listed here neutralises any category.
SANITIZER_COVERS = {
    "shlex.quote": {"command-injection", "argument-injection"}, "quote": {"command-injection", "argument-injection"},
    "os.path.basename": {"path-traversal"}, "secure_filename": {"path-traversal"},
    "werkzeug.utils.secure_filename": {"path-traversal"}, "safe_join": {"path-traversal"},
    "werkzeug.security.safe_join": {"path-traversal"}, "normalize_path": {"path-traversal"},
    "html.escape": {"template-injection"}, "escape": {"template-injection"}, "markupsafe.escape": {"template-injection"},
    "bleach.clean": {"template-injection"}, "re.escape": set(),
    "urllib.parse.quote": {"ssrf", "open-redirect", "path-traversal"},
    "relative_location": {"path-traversal"}, "secure_relative_path": {"path-traversal"},
}


def _covers(label, category):
    """True when the sanitizer recorded as `label` neutralises the sink category."""
    if label.startswith(("typed:", "schema:")):
        return True
    covers = SANITIZER_COVERS.get(label, SANITIZER_COVERS.get(label.rsplit(".", 1)[-1]))
    return True if covers is None else category in covers


PARAMETERIZED_SQL = frozenset({"execute", "executemany", "exec_driver_sql"})
SA_BUILDERS = frozenset({"select", "update", "insert", "delete", "values", "where",
                        "filter", "filter_by", "returning", "on_conflict_do_nothing",
                        "on_conflict_do_update"})


def _is_query_builder(node):
    """True when the expression is a SQLAlchemy Core/ORM statement object, e.g.
    ``update(Model).where(...).values(...)`` or ``select(...).where(...)``. Its parameters are
    bound by the driver, so the request value that reached it is not raw SQL text. A plain string,
    f-string, name or ``"..." + x`` concatenation is not a builder and stays a raw-SQL candidate."""
    cursor, seen = node, 0
    while isinstance(cursor, ast.Call) and seen < 16:
        seen += 1
        func = cursor.func
        tail = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
        if tail in SA_BUILDERS:
            return True
        cursor = func.value if isinstance(func, ast.Attribute) else None
    return False
LDAP_RECEIVER = re.compile(r"ldap|conn|connection|directory|\bdc\b|ad_?conn")


def _dotted_module(rel):
    """The dotted import path a repository file defines, e.g. open_security_agent/coverage.py -> open_security_agent.coverage."""
    parts = rel[:-3].split("/") if rel.endswith(".py") else rel.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _import_aliases(rel, tree):
    """alias -> dotted module path for the module-level imports of one file, resolving relative imports.

    `from open_security_agent import coverage as rc` gives rc -> open_security_agent.coverage, so a later
    `rc.assess(...)` resolves to that file even when another package also has a coverage.py.
    """
    package = _dotted_module(rel).rsplit(".", 1)[0] if "/" in rel or "." in _dotted_module(rel) else ""
    if rel.split("/")[-1] == "__init__.py":
        package = _dotted_module(rel)
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                aliases[name.asname or name.name.split(".")[0]] = name.name
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package.split(".") if package else []
                base = base[:len(base) - (node.level - 1)] if node.level > 1 else base
                prefix = ".".join(base + ([node.module] if node.module else []))
            else:
                prefix = node.module or ""
            for name in node.names:
                if name.name != "*":
                    aliases[name.asname or name.name] = f"{prefix}.{name.name}" if prefix else name.name
    return aliases


def _qual(node):
    """Dotted name of a call target, or the last attribute when the receiver is not a simple chain."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_qual(node.func) + "()")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


def _sink(call):
    """(category, argument nodes that matter) when the call is a sensitive operation, else None."""
    name = _qual(call.func)
    last = name.rsplit(".", 1)[-1]
    args = list(call.args)
    kw = {k.arg: k.value for k in call.keywords if k.arg}
    first = args[:1] or [kw[k] for k in ("sql", "statement", "query", "url", "args", "cmd", "path", "file", "source") if k in kw][:1]
    if last in PARAMETERIZED_SQL or name.endswith((".raw", ".extra")) or last in ("text", "RawSQL") and "sql" in name.lower():
        bound = len(args) > 1 or "parameters" in kw or "params" in kw
        if last in PARAMETERIZED_SQL and (bound or (first and _is_query_builder(first[0]))):
            return ("sql-injection", first, "parameterized")
        return ("sql-injection", first, None)
    if name in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"):
        return ("command-injection", first, None)
    if name.startswith("subprocess.") or name in ("Popen", "check_output", "check_call") or name.startswith("asyncio.create_subprocess"):
        shell = kw.get("shell")
        if (isinstance(shell, ast.Constant) and shell.value is True) or name.endswith("create_subprocess_shell"):
            return ("command-injection", first, None)
        if first and isinstance(first[0], (ast.List, ast.Tuple)):
            return ("argument-injection", list(first[0].elts[1:]) or first, None)
        return ("command-injection", first, None)
    if name in ("eval", "exec", "compile", "builtins.eval", "builtins.exec"):
        return ("code-injection", first, None)
    if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads", "shelve.open", "jsonpickle.decode"):
        return ("unsafe-deserialization", first, None)
    if name in ("yaml.load", "yaml.load_all", "yaml.unsafe_load") and not any(
            "Safe" in _qual(v) for v in list(call.args[1:]) + list(kw.values())):
        return ("unsafe-deserialization", first, None)
    if (name.startswith(("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.")) and last in (
            "get", "post", "put", "delete", "patch", "head", "request", "urlopen", "Request", "stream")) or name in (
            "urlopen", "session.get", "session.post", "client.get", "client.post"):
        return ("ssrf", first, None)
    if name in ("open", "io.open", "send_file", "send_from_directory", "FileResponse", "os.remove", "os.unlink",
                "shutil.rmtree", "shutil.copy", "shutil.move", "os.rename", "Path", "pathlib.Path",
                "tarfile.open", "zipfile.ZipFile") or last in ("extractall", "write_text", "write_bytes", "read_text"):
        if last in ("write_text", "write_bytes", "read_text") and isinstance(call.func, ast.Attribute):
            return ("path-traversal", [call.func.value], None)
        return ("path-traversal", first, None)
    if name in ("render_template_string", "Template", "jinja2.Template", "Environment.from_string") or last == "from_string":
        return ("template-injection", first, None)
    if name in ("redirect", "HttpResponseRedirect", "RedirectResponse", "flask.redirect"):
        return ("open-redirect", first, None)
    if last in ("search_s", "search_ext_s", "search_st", "async_search", "search"):
        # python-ldap search_s(base, scope, filterstr); ldap3 Connection.search(search_base, search_filter)
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        target = kw.get("filterstr") or kw.get("search_filter")
        if target is None and len(args) >= 3 and last in ("search_s", "search_ext_s", "search_st", "async_search"):
            target = args[2]
        elif target is None and len(args) >= 2 and last == "search":
            # Bare `search(base, filter)` is only LDAP when the receiver names a connection, so a generic
            # `re.search`, `collection.search` or `index.search` is not misread as an LDAP filter.
            receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
            receiver_name = receiver.id.lower() if isinstance(receiver, ast.Name) else ""
            if LDAP_RECEIVER.search(receiver_name):
                target = args[1]
        if target is not None and not isinstance(target, ast.Constant):
            return ("ldap-injection", [target], None)
    if last in ("find", "find_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
                "update_one", "update_many", "delete_one", "delete_many", "count_documents") and args:
        filt = args[0]
        if isinstance(filt, ast.Dict):
            for k, v in zip(filt.keys, filt.values):
                if isinstance(k, ast.Constant) and k.value == "$where" and v is not None:
                    return ("nosql-injection", [v], "mongo-syntax")
        elif not isinstance(filt, ast.Constant):
            return ("nosql-injection", [filt], None)
    return None


STRING_METHODS = frozenset({"lower", "upper", "strip", "lstrip", "rstrip", "format", "join", "replace", "decode",
                            "encode", "title", "casefold", "read", "read_text", "getvalue", "get_text", "text"})


def _string_names(tree):
    """Names a file binds only to text: string literals, f-strings, `str(...)`, string methods, `: str` parameters.

    The reading is per file and ignores order, so a name that is also bound to anything else in the file (a
    collection, an unannotated parameter, a loop variable) is left out: it may not be text where it is used.
    """
    names, other = set(), set()

    def targets(node):
        return [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]

    def is_text(value):
        if isinstance(value, ast.JoinedStr) or (isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes))):
            return True
        if isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Mod)):
            return is_text(value.left) or is_text(value.right)
        if isinstance(value, ast.Call):
            func = value.func
            return (isinstance(func, ast.Name) and func.id in ("str", "repr", "bytes")) or (
                isinstance(func, ast.Attribute) and func.attr in STRING_METHODS)
        return False

    def annotated_text(annotation):
        return isinstance(annotation, ast.Name) and annotation.id in ("str", "bytes")

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            bound = [t.id for t in node.targets if isinstance(t, ast.Name)]
            (names if is_text(node.value) else other).update(bound)
            other.update(name for t in node.targets if not isinstance(t, ast.Name) for name in targets(t))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            text = annotated_text(node.annotation) or (node.value is not None and is_text(node.value))
            (names if text else other).add(node.target.id)
        elif isinstance(node, ast.arg):
            (names if annotated_text(node.annotation) else other).add(node.arg)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            other.update(targets(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            other.update(name for item in node.items if item.optional_vars is not None for name in targets(item.optional_vars))
        elif isinstance(node, ast.NamedExpr):
            other.add(node.target.id)
    return names - other


def _is_text_receiver(call, string_names):
    """True when `x.find(...)` is a search inside text, not a collection query."""
    receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
    if isinstance(receiver, ast.JoinedStr) or (isinstance(receiver, ast.Constant) and isinstance(receiver.value, (str, bytes))):
        return True
    if isinstance(receiver, ast.Name):
        return receiver.id in string_names
    if isinstance(receiver, ast.Call):
        func = receiver.func
        return (isinstance(func, ast.Name) and func.id in ("str", "repr")) or (
            isinstance(func, ast.Attribute) and func.attr in STRING_METHODS)
    return isinstance(receiver, ast.Attribute) and receiver.attr in ("text", "content", "body", "stdout", "stderr")


class Tag:
    __slots__ = ("origin", "sanitizers")

    def __init__(self, origin, sanitizers=()):
        self.origin = origin
        self.sanitizers = tuple(sanitizers)

    def sanitized(self, how):
        return Tag(self.origin, self.sanitizers + (how,))


def _merge(*tags):
    tags = [t for t in tags if t is not None]
    if not tags:
        return None
    unsanitized = [t for t in tags if not t.sanitizers]
    return unsanitized[0] if unsanitized else tags[0]


class _Index:
    """Functions defined in the repository, by simple name."""

    def __init__(self):
        self.functions = {}
        self.methods = {}
        self.module_file = {}   # dotted module path -> the repository file that defines it
        self.imports = {}       # calling file -> {alias: dotted module path}
        self.strings = {}       # file -> names bound to text

    def add(self, rel, tree):
        self.module_file[_dotted_module(rel)] = rel
        self.imports[rel] = _import_aliases(rel, tree)
        self.strings[rel] = _string_names(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, []).append((rel, node))
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.methods.setdefault((node.name, item.name), []).append((rel, item))

    def candidates(self, func_node, last, rel=None):
        """Functions a call may reach. `Class.method(...)` resolves to that class only.

        When the receiver is an imported module alias that maps to one repository file,
        the search is narrowed to that file so two functions that share a name in
        different modules (for example two `coverage.py`) do not fabricate a cross-module chain.
        """
        if isinstance(func_node, ast.Attribute) and isinstance(func_node.value, ast.Name):
            owner = func_node.value.id
            if (owner, last) in self.methods:
                return self.methods[(owner, last)]
            if any(key[0] == owner for key in self.methods):
                return []  # a known class without that method: a base class or a library handles it
            module = self.imports.get(rel, {}).get(owner)
            target_file = self.module_file.get(module) if module else None
            if target_file is not None:
                scoped = [entry for entry in self.functions.get(last, []) if entry[0] == target_file]
                if scoped:
                    return scoped
            matches = self.functions.get(last, [])
            same_file = [entry for entry in matches if rel is not None and entry[0] == rel]
            if same_file:
                return same_file
            if len(matches) > 1:
                # An attribute call whose receiver resolves to no known class or imported module, and
                # whose bare method name is defined in several modules, must not fabricate a chain into
                # all of them: this was the source of phantom SQL flows on generic verbs like
                # `executar`/`encerrar`. A single unambiguous definition is still followed.
                return []
            return matches
        return self.functions.get(last, [])


class _Analyzer:
    def __init__(self, index, budget=MAX_WORK):
        self.index = index
        self.work = 0
        self.budget = budget
        self.findings = {}
        self.truncated = False
        self.findings_truncated = False

    # --- entry points -------------------------------------------------------
    def entry(self, rel, func):
        env = {}
        kind = _entry_kind(func)
        if kind:
            params = [a for a in func.args.posonlyargs + func.args.args + func.args.kwonlyargs if a.arg not in ("self", "cls")]
            defaults = dict(zip([a.arg for a in (func.args.posonlyargs + func.args.args)][-len(func.args.defaults):] if func.args.defaults else [], func.args.defaults))
            defaults.update({a.arg: d for a, d in zip(func.args.kwonlyargs, func.args.kw_defaults) if d is not None})
            for param in params:
                default = defaults.get(param.arg)
                if default is not None and "Depends" in _qual(getattr(default, "func", default)):
                    continue
                annotation = ast.unparse(param.annotation) if param.annotation is not None else ""
                if annotation in ("Request", "HttpRequest", "web.Request", "Session", "AsyncSession", "BackgroundTasks", "Response"):
                    continue
                tag = Tag((rel, func.lineno, f"{kind}-parameter"))
                if annotation.split("[")[0] in SAFE_ANNOTATIONS:
                    tag = tag.sanitized(f"typed:{annotation}")
                elif annotation and annotation[:1].isupper() and annotation not in ("str", "Any", "Optional", "dict", "Dict", "list", "List"):
                    tag = tag.sanitized(f"schema:{annotation.split('[')[0]}")
                env[param.arg] = tag
        self.function(rel, func, env, depth=0, chain=(func.name,))

    # --- function body ------------------------------------------------------
    def function(self, rel, func, env, depth, chain):
        self.work += 1
        if self.work > self.budget:
            self.truncated = True
            return None
        env = dict(env)
        returned = []
        for _ in range(2):  # a second pass lets loop-carried assignments reach earlier sinks
            for stmt in func.body:
                self.statement(rel, stmt, env, depth, chain, returned)
        return _merge(*returned)

    def statement(self, rel, stmt, env, depth, chain, returned):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Assign):
            tag = self.expr(rel, stmt.value, env, depth, chain)
            for target in stmt.targets:
                self.bind(target, tag, env)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self.bind(stmt.target, self.expr(rel, stmt.value, env, depth, chain), env)
        elif isinstance(stmt, ast.AugAssign):
            tag = _merge(self.expr(rel, stmt.value, env, depth, chain), self.expr(rel, stmt.target, env, depth, chain))
            self.bind(stmt.target, tag, env)
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            returned.append(self.expr(rel, stmt.value, env, depth, chain))
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self.bind(stmt.target, self.expr(rel, stmt.iter, env, depth, chain), env)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                tag = self.expr(rel, item.context_expr, env, depth, chain)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, tag, env)
        elif isinstance(stmt, ast.Expr):
            self.expr(rel, stmt.value, env, depth, chain)
        elif isinstance(stmt, (ast.If, ast.While)):
            self.expr(rel, stmt.test, env, depth, chain)
        for field in ("body", "orelse", "finalbody", "handlers"):
            for child in getattr(stmt, field, []) or []:
                if isinstance(child, ast.ExceptHandler):
                    for inner in child.body:
                        self.statement(rel, inner, env, depth, chain, returned)
                else:
                    self.statement(rel, child, env, depth, chain, returned)
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                for inner in case.body:
                    self.statement(rel, inner, env, depth, chain, returned)

    def bind(self, target, tag, env):
        if isinstance(target, ast.Name):
            if tag is None:
                env.pop(target.id, None)
            else:
                env[target.id] = tag
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind(element, tag, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, tag, env)
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and tag is not None:
            key = ast.unparse(target)
            env[key] = tag
            base = target.value
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name) and base.id not in env:
                env[base.id] = tag  # a container that now holds untrusted data

    # --- expressions --------------------------------------------------------
    def expr(self, rel, node, env, depth, chain):
        if node is None or isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            if _is_request_access(node):
                return Tag((rel, node.lineno, "request"))
            key = ast.unparse(node)
            if key in env:
                return env[key]
            inner = self.expr(rel, node.value, env, depth, chain)
            if isinstance(node, ast.Subscript):
                self.expr(rel, node.slice, env, depth, chain)
            return inner
        if isinstance(node, ast.Call):
            return self.call(rel, node, env, depth, chain)
        if isinstance(node, (ast.BinOp,)):
            return _merge(self.expr(rel, node.left, env, depth, chain), self.expr(rel, node.right, env, depth, chain))
        if isinstance(node, ast.BoolOp):
            return _merge(*(self.expr(rel, v, env, depth, chain) for v in node.values))
        if isinstance(node, ast.JoinedStr):
            return _merge(*(self.expr(rel, v, env, depth, chain) for v in node.values))
        if isinstance(node, ast.FormattedValue):
            return self.expr(rel, node.value, env, depth, chain)
        if isinstance(node, ast.IfExp):
            self.expr(rel, node.test, env, depth, chain)
            return _merge(self.expr(rel, node.body, env, depth, chain), self.expr(rel, node.orelse, env, depth, chain))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _merge(*(self.expr(rel, e, env, depth, chain) for e in node.elts))
        if isinstance(node, ast.Dict):
            return _merge(*(self.expr(rel, v, env, depth, chain) for v in node.values if v is not None))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            inner = dict(env)
            for gen in node.generators:
                self.bind(gen.target, self.expr(rel, gen.iter, inner, depth, chain), inner)
            return self.expr(rel, node.elt, inner, depth, chain)
        if isinstance(node, ast.DictComp):
            inner = dict(env)
            for gen in node.generators:
                self.bind(gen.target, self.expr(rel, gen.iter, inner, depth, chain), inner)
            return _merge(self.expr(rel, node.key, inner, depth, chain), self.expr(rel, node.value, inner, depth, chain))
        if isinstance(node, (ast.Await, ast.Starred, ast.UnaryOp)):
            return self.expr(rel, getattr(node, "value", None) or getattr(node, "operand", None), env, depth, chain)
        if isinstance(node, ast.Compare):
            self.expr(rel, node.left, env, depth, chain)
            return None
        if isinstance(node, ast.NamedExpr):
            tag = self.expr(rel, node.value, env, depth, chain)
            self.bind(node.target, tag, env)
            return tag
        return None

    def call(self, rel, node, env, depth, chain):
        name = _qual(node.func)
        if _is_request_access(node.func) or name.endswith(("request.get_json", "request.json", "request.body", "request.form", "request.post", "request.text", "request.read")):
            return Tag((rel, node.lineno, "request"))
        arg_tags = [self.expr(rel, a, env, depth, chain) for a in node.args]
        kw_tags = {k.arg: self.expr(rel, k.value, env, depth, chain) for k in node.keywords}
        receiver = self.expr(rel, node.func.value, env, depth, chain) if isinstance(node.func, ast.Attribute) else None

        sink = _sink(node)
        if sink:
            category, nodes, safety = sink
            for arg in nodes:
                tag = self.expr(rel, arg, env, depth, chain)
                if tag is None or safety == "parameterized":
                    continue
                extra = None
                if category == "nosql-injection":
                    # Request data searched as text (`q.find(x)`, `request.args['a'].find(x)`) is not a query;
                    # a collection picked by request data (`db[name].find(x)`) still is.
                    holder = node.func.value if isinstance(node.func, ast.Attribute) else None
                    text_receiver = receiver is not None and not (
                        isinstance(holder, ast.Subscript) and self.expr(rel, holder.value, env, depth, chain) is None)
                    extra = self._document_query(rel, node, text_receiver, mongo_syntax=safety == "mongo-syntax")
                    if extra is None:
                        continue
                self.record(tag, category, rel, node.lineno, chain, extra)

        last = name.rsplit(".", 1)[-1]
        if name in SANITIZERS or last in SANITIZERS or last.startswith(("validate", "sanitize", "clean_", "escape")):
            merged = _merge(receiver, *arg_tags, *kw_tags.values())
            return merged.sanitized(name) if merged is not None else None

        callee = None if isinstance(node.func, ast.Attribute) and not isinstance(node.func.value, ast.Name) else last
        targets = self.index.candidates(node.func, callee, rel) if callee else []
        if targets and depth < MAX_DEPTH and (any(arg_tags) or any(kw_tags.values())):
            results = []
            for callee_rel, func in targets[:4]:
                params = [a.arg for a in func.args.posonlyargs + func.args.args]
                if params and params[0] in ("self", "cls") and isinstance(node.func, ast.Attribute):
                    params = params[1:]
                inner = {}
                for param, tag in zip(params, arg_tags):
                    if tag is not None:
                        inner[param] = tag
                for key, tag in kw_tags.items():
                    if key and tag is not None:
                        inner[key] = tag
                if inner and func.name not in chain:
                    results.append(self.function(callee_rel, func, inner, depth + 1, chain + (func.name,)))
            return _merge(*results)
        # Library call or method on untrusted data: the result is treated as derived from its inputs.
        return _merge(receiver, *arg_tags, *kw_tags.values())

    def _document_query(self, rel, node, text_receiver, *, mongo_syntax):
        """Fields for a document-database finding, or None when the call is not a collection query here."""
        last = _qual(node.func).rsplit(".", 1)[-1]
        if last == "find" and not mongo_syntax:
            # `find` is also the string search. Text receivers, and request data searched as text, are not queries.
            if text_receiver or _is_text_receiver(node, self.index.strings.get(rel, ())):
                _DATA.rule_out("nosql-injection", rel, node.lineno, "`find` on text is a string search")
                return None
            if _DATA.state(rel, "document-db") == "unidentified":
                _DATA.rule_out("nosql-injection", rel, node.lineno,
                               "`find` with no document database library identified in scope")
                return None
        return _DATA.nosql(rel, node.lineno, mongo_syntax=mongo_syntax)

    def record(self, tag, category, rel, line, chain, extra=None):
        source_rel, source_line, source_kind = tag.origin
        key = (source_rel, source_line, rel, line, category)
        if key in self.findings:
            return
        if len(self.findings) >= MAX_FINDINGS:
            self.findings_truncated = True
            return
        effective = sorted({label for label in tag.sanitizers if _covers(label, category)})
        item = {
            "category": category,
            "cwe": CWE[category],
            "severity": "review" if effective else ("high" if category != "argument-injection" else "medium"),
            "sanitized": bool(effective),
            "sanitizers": effective[:5],
            "source": {"path": source_rel, "line": source_line, "kind": source_kind},
            "sink": {"path": rel, "line": line},
            "chain": list(chain),
            "interprocedural": len(chain) > 1,
        }
        if extra:
            if effective:
                extra = {k: v for k, v in extra.items() if k != "severity"}
            item.update(extra)
        self.findings[key] = item


def _entry_kind(func):
    for deco in func.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        name = _qual(target).rsplit(".", 1)[-1].lower()
        if name in ROUTE_DECORATORS:
            return "route"
        if name in TOOL_DECORATORS:
            return "tool"
    return None


def _is_request_access(node):
    """True for request.args, request.GET["x"], request.json, req.query_params, self.request.POST, ..."""
    while isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Call):
        node = node.func
    if not isinstance(node, ast.Attribute):
        return False
    chain = []
    cursor = node
    while isinstance(cursor, ast.Attribute):
        chain.append(cursor.attr)
        cursor = cursor.value
    base = cursor.id if isinstance(cursor, ast.Name) else None
    if base is None:
        return False
    chain.reverse()
    names = [base] + chain
    for position in range(len(names) - 1):
        owner = ".".join(names[:position + 1])
        if (owner in REQUEST_NAMES or names[position] in ("request", "req")) and names[position + 1] in REQUEST_ATTRS:
            return True
    return False


# ----------------------------------------------------------------------------- JavaScript model

JS_SOURCE = re.compile(r"\b(?:req|request|ctx\.request|ctx)\.(?:body|query|params|headers|cookies|files|file)\b(?:\.[A-Za-z_$][\w$]*|\[[^\]]{1,80}\])*")
JS_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+(?:(?P<name>[A-Za-z_$][\w$]*)|\{(?P<names>[^}]{1,300})\})"
    r"(?:\s*:\s*[^=;\n]{1,80})?\s*=(?!=)\s*(?P<value>[^;\n]{1,400})")
JS_SINKS = (
    ("sql-injection", re.compile(r"\b(?:sequelize|db|knex|connection|pool|client|models\.sequelize)\.(?:query|raw|execute)\s*\(|\.\$queryRawUnsafe\s*\(|\.\$executeRawUnsafe\s*\("
                                 r"|\b(?:manager|entityManager|dataSource|queryRunner)\.query\s*\(|\b[Ss]equelize\.literal\s*\(|\bsql\.raw\s*\(")),
    # A query-builder condition. `.where('id', value)` binds a parameter in every SQL builder; only SQL text built
    # from request data is a finding, and only where the project uses a SQL library (see _DataLayer).
    ("sql-builder", re.compile(r"\.(?:where|andWhere|orWhere|whereNot|having|andHaving|orHaving|whereRaw|andWhereRaw|orWhereRaw|havingRaw|orderByRaw|groupByRaw|joinRaw|fromRaw)\s*\(")),
    # A document-database query. Reported for MongoDB's `$where`, or when the whole request object is the filter
    # and the project uses a document database.
    ("nosql-injection", re.compile(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|replaceOne|countDocuments|where|\$where)\s*\(")),
    ("ldap-injection", re.compile(r"(?:ldap|client|conn|connection)\.(?:search|searchAsync|bind)\s*\(")),
    ("command-injection", re.compile(r"\b(?:child_process\.)?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("
                                     r"|\bexeca(?:Command)?\s*\("
                                     r"|(?<![\w$.])\$\s*\(")),
    ("code-injection", re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\(")),
    ("path-traversal", re.compile(r"\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|readdir)\s*\(|\bres\.(?:sendFile|download)\s*\(")),
    ("ssrf", re.compile(r"\b(?:axios(?:\.(?:get|post|put|request))?|fetch|got|needle|request(?:\.get|\.post)?|http\.get|https\.get)\s*\(")),
    ("open-redirect", re.compile(r"\bres\.redirect\s*\(")),
    ("unsafe-deserialization", re.compile(r"\b(?:serialize\.unserialize|node-serialize|yaml\.load)\s*\(")),
    ("template-injection", re.compile(r"\b(?:ejs\.render|pug\.render|handlebars\.compile|_\.template)\s*\(")),
    ("xss", re.compile(r"\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|\bres\.(?:send|write)\s*\(")),
)
# Element properties and JSX props assign HTML instead of calling a function, so they have no argument list.
JS_XSS_ASSIGN = (
    re.compile(r"\.(?:innerHTML|outerHTML)\s*=(?!=)"),
    re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{"),
)
JS_FUNC_DEF = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+(?P<fname>[A-Za-z_$][\w$]*)\s*\((?P<fparams>[^)]{0,240})\)\s*\{"
    r"|(?:export\s+)?(?:const|let|var)\s+(?P<aname>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\((?P<aparams>[^)]{0,240})\)\s*=>"
    r"|(?:module\.exports|exports)\.(?P<ename>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\((?P<eparams>[^)]{0,240})\)\s*\{"
)
JS_CALL = re.compile(r"(?<![\w$.])(?P<callee>[A-Za-z_$][\w$]*)\s*\(")
JS_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "typeof", "delete", "await", "new"})
JS_SANITIZER = re.compile(r"\b(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|escape|validator\.\w+|sanitize\w*|xss|DOMPurify\.sanitize|path\.basename|uuidValidate|Joi\.|z\.|zod)\b")
JS_PARAMETERIZED = re.compile(r"\b(?:replacements|bind)\s*:")
JS_RAW_REQUEST = re.compile(r"\s*(?:req|request|ctx\.request|ctx)\.(?:body|query)\s*(?:,|$)")
JS_CALLBACK = re.compile(r"\s*(?:async\s+)?(?:function\b|\([^()]{0,120}\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
JS_STRING = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def _js_built_sql(expr):
    """The parts of a JavaScript expression that end up inside SQL text: `${...}` bodies and concatenated operands.

    Returns '' for a plain literal, an identifier or an object: those are bound as parameters by a query builder.
    """
    parts = re.findall(r"\$\{([^{}]{1,300})\}", expr)
    if re.search(r"""['"`]\s*\+|\+\s*['"`]|\.concat\(""", expr):
        parts.append(JS_STRING.sub(" ", re.sub(r"`[^`]*`", " ", expr)))
    return " ; ".join(parts)


def _balanced_args(text, open_pos):
    depth, i, quote = 0, open_pos, None
    while i < len(text) and i < open_pos + 6000:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            elif quote == "`" and ch == "$" and text[i + 1:i + 2] == "{":
                pass
        elif ch in "'\"`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        i += 1
    return None


def _balanced_braces(text, open_pos):
    depth, i, quote = 0, open_pos, None
    while i < len(text) and i < open_pos + 12000:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        i += 1
    return None


def _split_js_args(text):
    parts, depth, start, i, quote = [], 0, 0, 0, None
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    parts.append(text[start:].strip())
    return parts


def _index_js_functions(rel, text, js_index):
    for match in JS_FUNC_DEF.finditer(text):
        name = match["fname"] or match["aname"] or match["ename"]
        raw_params = match["fparams"] if match["fname"] else (match["aparams"] if match["aname"] else match["eparams"])
        params = [p.split(":")[0].split("=")[0].strip().lstrip(".") for p in (raw_params or "").split(",") if p.strip()]
        params = [p for p in params if re.fullmatch(r"[A-Za-z_$][\w$]*", p)]
        if not name or not params:
            continue
        brace = text.find("{", match.end() - 1)
        if brace < 0 or brace > match.end() + 80:
            line_end = text.find("\n", match.end())
            body = text[match.end():line_end if line_end > 0 else len(text)]
            base_line = text.count("\n", 0, match.end()) + 1
        else:
            body = _balanced_braces(text, brace)
            if body is None:
                continue
            base_line = text.count("\n", 0, brace) + 1
        js_index.setdefault(name, []).append((rel, params, body, base_line))


def _js_assignment_value(text, pos, limit=4000):
    """The expression assigned at `pos`: up to an unquoted `;`, a closing brace or the line end."""
    depth, i, quote = 0, pos, None
    while i < len(text) and i < pos + limit:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ";\n":
            break
        i += 1
    return text[pos:i]


def _js_taint_in_expr(expr, tainted, line):
    direct = JS_SOURCE.search(expr)
    if direct:
        return ((None, line, "request"), bool(JS_SANITIZER.search(expr)))
    for name, (origin, sanitized, defined) in tainted.items():
        if defined <= line and re.search(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", expr):
            return (origin, sanitized or bool(JS_SANITIZER.search(expr)))
    return None


CP_MODULE = r"""['"](?:(?:node:)?child_process|shelljs)['"]"""
CP_ALIAS = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*" + CP_MODULE + r"\s*\)"
    r"|\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+" + CP_MODULE)
# rel -> names bound to the child_process (or shelljs) module; filled per run by slice_repository.
_CP_BINDINGS = {}


def _child_process_bindings(text):
    return {match.group(1) or match.group(2) for match in CP_ALIAS.finditer(text)}


def _is_child_process_call(text, match, rel):
    """True when an exec/spawn-family call really targets Node's child_process.

    A member call (`x.exec(...)`) counts only when `x` is bound to `child_process` or `shelljs` in the file:
    `RegExp.prototype.exec` or `db.exec` share the name but run no shell. A bare call (`exec(...)`) still
    counts, since in real code it is almost always a destructured child_process or shelljs import.
    """
    call = match.group(0)
    if call.startswith("child_process."):
        return True
    before = text[max(0, match.start() - 120):match.start()]
    if not re.search(r"\.\s*$", before):
        return True
    receiver = re.search(r"([A-Za-z_$][\w$]*)\s*\.\s*$", before)
    if receiver:
        return receiver.group(1) in _CP_BINDINGS.get(rel, set())
    # A regex literal, call result or index (`/x/.exec`, `f().exec`): only `require('child_process').exec` counts.
    return bool(re.search(r"require\s*\(\s*" + CP_MODULE + r"\s*\)\s*\.\s*$", before))


def _js_scan_block(text, rel, base_line, seed_taint, js_index, depth, chain, seen, results):
    tainted = dict(seed_taint)
    for match in JS_ASSIGN.finditer(text):
        value = match["value"]
        if value.lstrip().startswith("{"):
            brace_pos = match.start("value") + (len(value) - len(value.lstrip()))
            block = _balanced_braces(text, brace_pos)
            if block is not None:
                value = "{" + block + "}"
        line = base_line + text.count("\n", 0, match.start())
        hit = _js_taint_in_expr(value, tainted, line)
        if hit is None:
            continue
        origin, sanitized = hit
        if origin[0] is None:
            origin = (rel, origin[1], origin[2])
        names = [match["name"]] if match["name"] else [
            part.split(":")[-1].split("=")[0].strip() for part in match["names"].split(",")]
        for name in names:
            if name and re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                tainted[name] = (origin, sanitized, line)

    def record(category, origin, sanitized, line, extra=None):
        source_rel, source_line, kind = origin
        key = (source_rel, source_line, rel, line, category)
        if key in seen:
            return
        if len(results) >= MAX_FINDINGS:
            _DATA.js_truncated = True
            return
        seen.add(key)
        extra = dict(extra or {})
        severity = extra.pop("severity", "high")
        results.append({
            "category": category,
            "cwe": CWE[category],
            "severity": "review" if sanitized else severity,
            "sanitized": sanitized,
            "sanitizers": [],
            "source": {"path": source_rel, "line": source_line, "kind": kind},
            "sink": {"path": rel, "line": line},
            "chain": list(chain),
            "interprocedural": len(chain) > 0,
            **extra,
        })

    sink_spans = []
    for sink_category, pattern in JS_SINKS:
        for match in pattern.finditer(text):
            category = sink_category
            args = _balanced_args(text, match.end() - 1)
            if args is None:
                continue
            if (category == "command-injection" and re.match(r"(?:child_process\.)?(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(", match.group(0))
                    and not _is_child_process_call(text, match, rel)):
                continue
            if category == "command-injection" and re.search(
                    r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(", match.group(0)):
                # spawn/execFile are safe with an argument array; only shell: true runs a shell.
                if not re.search(r"\bshell\s*:\s*true\b", args):
                    continue
            sink_spans.append((match.start(), match.end()))
            line = base_line + text.count("\n", 0, match.start())
            method = match.group(0).strip(" .(").rsplit(".", 1)[-1]
            is_vm = category == "code-injection" and "vm." in match.group(0)
            target_expr = args if category in ("sql-injection", "nosql-injection", "ldap-injection", "xss") or is_vm else _split_js_args(args)[0]
            if category == "sql-injection" and JS_PARAMETERIZED.search(args):
                continue
            if category == "sql-builder":
                # A callback (or `new Brackets(qb => ...)`) holds nested conditions, which are matched on their own.
                if JS_CALLBACK.match(target_expr) or re.match(r"\s*new\s+\w+\s*\(.*=>", target_expr, re.S):
                    continue
                if not method.endswith("Raw"):  # a Raw method takes SQL text, so its whole first argument counts
                    target_expr = _js_built_sql(target_expr)
            hit = _js_taint_in_expr(target_expr, tainted, line) if target_expr else None
            if hit is None:
                continue
            origin, sanitized = hit
            if origin[0] is None:
                origin = (rel, origin[1], origin[2])
            if category == "sql-injection" and not re.search(r"`[^`]*\$\{|['\"]\s*\+|\+\s*['\"]|\.concat\(", args):
                continue
            extra = None
            if category == "sql-builder":
                extra = _DATA.sql_builder(rel, line, raw=method.endswith("Raw"))
                if extra is None:
                    continue
                category = "sql-injection"
            if category == "nosql-injection":
                mongo_syntax = method == "$where" or bool(re.search(r"\$where\b", args))
                if not (mongo_syntax or JS_RAW_REQUEST.match(args)):
                    continue  # `.where('field', value)` and `.find({field: value})` are not judged here
                extra = _DATA.nosql(rel, line, mongo_syntax=mongo_syntax)
                if extra is None:
                    continue
            if category == "xss" and match.group(0).startswith("res."):
                # res.send(JSON.stringify(...)) is an API response; only an HTML body is a sink.
                if re.match(r"\s*(?:JSON\.stringify|Buffer\.)", args) or not re.search(r"<[A-Za-z/!]", args):
                    continue
                if not re.search(r"`|\+", args):
                    continue
            record(category, origin, sanitized, line, extra)

    for pattern in JS_XSS_ASSIGN:
        for match in pattern.finditer(text):
            line = base_line + text.count("\n", 0, match.start())
            hit = _js_taint_in_expr(_js_assignment_value(text, match.end()), tainted, line)
            if hit is None:
                continue
            origin, sanitized = hit
            if origin[0] is None:
                origin = (rel, origin[1], origin[2])
            record("xss", origin, sanitized, line)

    if depth >= 3 or not js_index:
        return
    for match in JS_CALL.finditer(text):
        callee = match["callee"]
        if callee in JS_KEYWORDS or callee not in js_index:
            continue
        if any(s <= match.start() < e for s, e in sink_spans):
            continue
        if match.start() >= 9 and text[max(0, match.start() - 16):match.start()].rstrip().endswith("function"):
            continue
        raw_args = _balanced_args(text, match.end() - 1)
        if not raw_args:
            continue
        call_line = base_line + text.count("\n", 0, match.start())
        call_args = _split_js_args(raw_args)
        arg_hits = [_js_taint_in_expr(a, tainted, call_line) for a in call_args]
        if not any(arg_hits):
            continue
        for target_rel, params, body, target_line in js_index.get(callee, [])[:3]:
            if callee in chain:
                continue
            inner = {}
            for param, hit in zip(params, arg_hits):
                if hit is not None:
                    origin, san = hit
                    if origin[0] is None:
                        origin = (rel, origin[1], origin[2])
                    inner[param] = (origin, san, 0)
            if inner:
                _js_scan_block(body, target_rel, target_line, inner, js_index, depth + 1,
                               chain + (callee,), seen, results)


# ----------------------------------------------------------------------------- driver

def slice_repository(scope, *, max_files=None, libraries_declared=(), evidence=None, prefix=""):
    """Report source-to-sink flows in a scoped repository without executing it.

    `libraries_declared` names data libraries the owner states the project uses (`mongoose`, or
    `acme-odm=document-db` for an in-house one), on top of `[stack] libraries` in `.osa.toml` and what the
    manifests and imports show. `evidence` is a `libraries.Evidence` already filled for a wider scope, used
    when one part of a repository is read at a time; `prefix` is then the part's path from that wider root.
    """
    global _DATA
    max_files = limits.source_files(max_files)
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    shared = evidence is not None
    if not shared:
        evidence = libraries.Evidence(libraries.declared_libraries(root, libraries_declared))
        libraries.read_manifests(root, evidence)
    _DATA = _DataLayer(evidence, prefix if shared else "")
    index = _Index()
    js_index = {}
    _CP_BINDINGS.clear()
    python_files, js_files, entries = [], [], []
    files_scanned = 0
    skipped = {"symlink": 0, "too-large": 0, "binary": 0, "test-or-doc": 0, "generated-or-data": 0,
               "syntax-error": 0, "limit-reached": 0}
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            path = current_path / filename
            suffix = path.suffix.lower()
            if suffix not in (".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
                continue
            if is_link(path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if rel is None:
                continue
            surface = crypto_inventory.classify_surface(rel)
            if surface in ("test-or-doc", "generated-or-data"):
                skipped[surface] += 1
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["too-large"] += 1
                continue
            if b"\x00" in raw:
                skipped["binary"] += 1
                continue
            files_scanned += 1
            entries.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            text = raw.decode("utf-8", "replace")
            if suffix == ".py":
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError):
                    skipped["syntax-error"] += 1
                    continue
                index.add(rel, tree)
                evidence.python(_DATA.key(rel), tree)
                python_files.append((rel, tree))
            else:
                evidence.js(_DATA.key(rel), text)
                _index_js_functions(rel, text, js_index)
                _CP_BINDINGS[rel] = _child_process_bindings(text)
                js_files.append((rel, text))
    js_findings, js_seen = [], set()
    for rel, text in js_files:
        _js_scan_block(text, rel, 1, {}, js_index, 0, (), js_seen, js_findings)
    analyzer = _Analyzer(index, budget=MAX_WORK * max(1, -(-len(python_files) // WORK_FILES)))
    for rel, tree in python_files:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                analyzer.entry(rel, node)
                if analyzer.truncated:
                    break
        if analyzer.truncated:
            break
        for stmt in tree.body:  # module-level code, for scripts that read request-like input at import time
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                analyzer.statement(rel, stmt, {}, 0, ("<module>",), [])
    findings = list(analyzer.findings.values()) + js_findings[:MAX_FINDINGS]
    findings_truncated = analyzer.findings_truncated or _DATA.js_truncated
    limits_reached = ([f"analysis-budget>{analyzer.budget}"] if analyzer.truncated else []) + (
        [limits.files_label(max_files)] if skipped["limit-reached"] else []) + (
        [f"findings>{MAX_FINDINGS}"] if findings_truncated else [])
    findings.sort(key=lambda f: (f["sanitized"], f["severity"] != "high", f["sink"]["path"], f["sink"]["line"]))
    by_category = {}
    for item in findings:
        by_category[item["category"]] = by_category.get(item["category"], 0) + 1
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest(),
        "complete": not limits_reached,
        "limits_reached": limits_reached,
        "analysis_budget_exhausted": analyzer.truncated,
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "functions_indexed": sum(len(v) for v in index.functions.values()) + sum(len(v) for v in js_index.values()),
        "finding_count": len(findings),
        "unsanitized_count": sum(1 for f in findings if not f["sanitized"]),
        "interprocedural_count": sum(1 for f in findings if f["interprocedural"]),
        "by_category": dict(sorted(by_category.items())),
        "libraries": evidence.report(),
        # Sinks that matched and were not reported because the project's data library rules them out.
        "not_applicable": {category: {"candidates": entry["candidates"], "reasons": dict(sorted(entry["reasons"].items())),
                                      "examples": entry["examples"]}
                           for category, entry in sorted(_DATA.not_applicable.items())},
        "findings": findings,
        "basis": "Static source-to-sink slicing. Python (ast) and JavaScript/TypeScript (structural) follow "
                 "assignments, string building and calls into repository functions up to bounded depth. Dynamic "
                 "dispatch, reflection and framework magic are not followed, so absence of a finding is not proof "
                 "of safety. Data-layer sinks are judged by the library the project uses: a query-builder "
                 "`.where()` is a finding only when SQL text is built from request data, and a document-database "
                 "query only where such a database is in use; `not_applicable` counts what that ruled out. "
                 "Each finding is a review candidate.",
    }
