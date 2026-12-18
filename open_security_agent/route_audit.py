"""Structural route-table extraction and neighbor-difference access-control auditing.

Builds a route table (framework, method, path, handler, guards) from Python web frameworks
with the standard-library `ast` module and from Express/NestJS/Next.js, Go and Spring/Java controllers
with a brace-balanced structural reader, then reports the access-control class that a flat regex misses: a mutating
or object-scoped route that carries no authorization guard while a sibling route in the same
router, blueprint, or controller does. The codebase's own neighbours set the expectation, so
the signal is precise. Nothing is executed and no source line is echoed; findings carry a
file-and-line locator and name the guarded sibling as evidence.
"""
import ast
import hashlib
import os
import re
from pathlib import Path

from . import scope_walk
from . import crypto_inventory, finding, limits, project_config
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/route-audit@1"
MAX_FILES = limits.SOURCE_FILES
MAX_BYTES = 512 * 1024
MAX_ROUTES = 20_000         # routes listed in the output; all of them are analyzed
MAX_FINDINGS = 2000
MUTATING = frozenset({"POST", "PUT", "DELETE", "PATCH"})
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "ALL", "ANY"})
OBJECT_PARAM = re.compile(r"(?i)(?:^|[_/{:<([-])(id|uuid|guid|pk|slug|key|[a-z]*_?id|[a-z]*(?:id|uid)|user|users|account|accounts|tenant|org|customer|order|invoice|profile|member|document|file|report)(?:$|[}>)\]_/:-])")
GUARD_TOKEN = re.compile(
    r"(?i)\b(?:login_required|permission_required|permission_classes|authentication_classes|has_perm"
    r"|require[_a-z]*|requires?[_a-z]*|authenticated|is_?authenticated|authorize[d]?|is_?authorized"
    r"|ensure[_a-z]*auth|verify[_a-z]*(?:token|auth|jwt)|check[_a-z]*(?:auth|permission|access|role)"
    r"|auth_?guard|authguard|useguards|preauthorize|rolesallowed|roles?|guard|jwt[_a-z]*auth|passport"
    r"|isauth|ensureloggedin|ensureauthenticated|requireauth|requirelogin|withauth|protectroute"
    r"|access_?control|acl|can_?access|current_?user|get_?current_?(?:active_?)?user|security\.)\b"
)
DENY_TOKEN = re.compile(r"(?i)\b(?:deny_?all|denyAll|forbid|block_?all)\b")
PUBLIC_TOKEN = re.compile(r"(?i)\b(?:allow_?any|AllowAny|public|is_?public|no_?auth|skip_?auth|permit_?all)\b")
PUBLIC_PATH = re.compile(
    r"(?i)(?:^|/)(?:login|log-in|signin|sign-in|register|registration|signup|sign-up|logout|sign-out"
    r"|token|refresh|oauth2?|openid|sso|saml|callback|authorize|authenticate|2fa|mfa|otp|totp|verify"
    r"|passkey|webauthn|fido|forgot|reset(?:-|_)?password|password(?:-|_)?reset|recover|confirm"
    r"|health(?:z|check)?|livez|readyz|ping|status|version|metrics|robots|favicon|sitemap|\.well-known"
    r"|csp[-_]?report|webhooks?|public|anonymous)(?:$|[/._-])"
)
APP_LEVEL_AUTH = re.compile(
    r"(?i)\b(?:require_?auth|ensure(?:_?logged_?in|_?authenticated)|is_?authenticated|passport\.authenticate"
    r"|auth(?:entication)?_?middleware|jwt_?(?:middleware|verify)|verify_?token|check_?jwt|express[_-]?jwt"
    r"|protect(?:_?route)?|requirelogin|requireauth)\b"
)


def _resource_key(framework, path, obj, rel):
    """Group routes by their resource (leading static path segments), so siblings are real neighbours."""
    if not path:
        return f"{rel}:{obj}"
    static = []
    for seg in path.strip("/").split("/"):
        if seg and seg[0] not in "{:<[$*?" and "*" not in seg:
            static.append(seg.lower())
        else:
            break
        if len(static) >= 2:
            break
    return f"{framework}:/" + "/".join(static) if static else f"{rel}:{obj}"


def _method_label(name):
    upper = name.upper()
    return upper if upper in HTTP_METHODS else None


def _is_object_scoped(path):
    return bool(path) and bool(OBJECT_PARAM.search(path))


def _neighbourhood_guard_states(routes):
    """For each neighbourhood key, whether any route there is guarded and any carries an app-level guard."""
    guarded = {}
    app_level = {}
    for route in routes:
        key = route["neighbourhood"]
        # A sibling that reads the caller's identity is auth-aware and sets the same expectation as a guard.
        guarded[key] = guarded.get(key, False) or bool(route["guards"]) or bool(route.get("_identity_read"))
        app_level[key] = app_level.get(key, False) or route["_app_level_guard"]
    return guarded, app_level


# --------------------------------------------------------------------------- Python (ast)

def _str_arg(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        return _str_arg(node.elts[0])
    return None


def _decorator_parts(node):
    """(object, attribute, call-node) for a decorator that is a call like app.get(...) or login_required(...)."""
    call = node if isinstance(node, ast.Call) else None
    func = call.func if call else node
    if isinstance(func, ast.Attribute):
        base = func.value.id if isinstance(func.value, ast.Name) else (
            func.value.attr if isinstance(func.value, ast.Attribute) else "?")
        return base, func.attr, call
    if isinstance(func, ast.Name):
        return None, func.id, call
    return None, None, call


def _guard_text(node):
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _join_prefix(prefix, path):
    if not prefix:
        return path
    if not path:
        return prefix
    return "/" + "/".join(p for p in (prefix.strip("/"), path.strip("/")) if p)


def _python_routes(tree, rel, known=None, text=""):
    known = known or ProjectGuards()
    routes = []
    router_prefixes = {}
    router_guards = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            _, callee, call = _decorator_parts(node.value)
            if callee in ("APIRouter", "Blueprint"):
                prefix = None
                guards = []
                if callee == "Blueprint" and len(call.args) >= 3:
                    prefix = _str_arg(call.args[2])
                for kw in call.keywords:
                    if kw.arg in ("prefix", "url_prefix"):
                        prefix = _str_arg(kw.value) or prefix
                    elif kw.arg == "dependencies" and GUARD_TOKEN.search(_guard_text(kw.value)):
                        guards.append("router-dependencies")
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if prefix:
                            router_prefixes[target.id] = prefix
                        if guards:
                            router_guards[target.id] = guards
    # Function/method level route decorators (FastAPI, Flask, Starlette, DRF viewset actions).
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        methods = []
        path = None
        obj = None
        dependencies_guard = False
        for deco in node.decorator_list:
            base, attr, call = _decorator_parts(deco)
            if attr is None:
                continue
            label = _method_label(attr)
            is_route = attr.lower() in ("route", "api_route", "websocket", "websocket_route")
            if (label or is_route) and call is not None:
                obj = base or obj
                if path is None:
                    path = _str_arg(call.args[0]) if call.args else None
                if is_route:
                    for kw in call.keywords:
                        if kw.arg == "methods":
                            methods.extend(m for m in _list_strings(kw.value) if m.upper() in HTTP_METHODS)
                    if not any(m for m in methods):
                        methods.append("GET")
                else:
                    methods.append(label)
                for kw in call.keywords:
                    if kw.arg == "dependencies" and GUARD_TOKEN.search(_guard_text(kw.value)):
                        dependencies_guard = True
        if not methods:
            continue
        guards = []
        for deco in node.decorator_list:
            base, attr, call = _decorator_parts(deco)
            if attr and (_method_label(attr) or attr.lower() in ("route", "api_route", "websocket", "websocket_route")):
                continue
            deco_text = _guard_text(deco)
            if (GUARD_TOKEN.search(deco_text) or _calls(deco_text + "(") & known.guards) and not PUBLIC_TOKEN.search(deco_text):
                guards.append(attr or "guard")
        if dependencies_guard:
            guards.append("dependencies=Depends")
        if obj in router_guards:
            guards.extend(router_guards[obj])
        full_path = _join_prefix(router_prefixes.get(obj), path)
        # FastAPI Depends(...) in the signature, and DRF permission_classes attribute inside the function's class.
        for arg in list(node.args.args) + list(node.args.kwonlyargs):
            if arg.annotation is not None and GUARD_TOKEN.search(_guard_text(arg.annotation)):
                guards.append("Depends")
        for default in node.args.defaults + node.args.kw_defaults:
            if default is not None and GUARD_TOKEN.search(_guard_text(default)) and not PUBLIC_TOKEN.search(_guard_text(default)):
                guards.append("Depends")
        for default in node.args.defaults + node.args.kw_defaults:
            if default is not None and _calls(_guard_text(default)) & known.guards:
                guards.append("Depends")
        body_text = (ast.get_source_segment(text, node) or "") if text else ""
        if not guards and body_text:
            label = known.label(body_text)
            if label:
                guards.append(label)
        public = any(PUBLIC_TOKEN.search(_guard_text(d)) for d in node.decorator_list)
        for method in dict.fromkeys(methods):
            route = _route("python", method, full_path, node.name, rel, node.lineno,
                           sorted(set(guards)), _resource_key("python", full_path, obj or "app", rel), public)
            route["_identity_read"] = known.reads_identity(body_text) if body_text else True
            routes.append(route)
    # Django urlpatterns: path("x/", view) / re_path(r"^x$", view)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else None)
            if name in ("path", "re_path", "url") and node.args:
                path = _str_arg(node.args[0])
                if path is None:
                    continue
                guards = []
                view_text = _guard_text(node.args[1]) if len(node.args) > 1 else ""
                if GUARD_TOKEN.search(view_text) and not PUBLIC_TOKEN.search(view_text):
                    guards.append("wrapped-view")
                routes.append(_route("django", "GET", path, "urlconf", rel, node.lineno,
                                     guards, _resource_key("django", path, "urlpatterns", rel), bool(PUBLIC_TOKEN.search(view_text))))
    return routes


def _list_strings(node):
    if isinstance(node, (ast.List, ast.Tuple)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    return []


# --------------------------------------------------------------------------- JS/TS (structural)

CALL_ROUTE_RE = re.compile(
    r"\b(?P<obj>[A-Za-z_$][\w$]*)\.(?P<method>get|post|put|delete|patch|options|head|all|use)\s*\(", re.I)
NEST_METHOD_RE = re.compile(r"@(?P<method>Get|Post|Put|Delete|Patch|All|Options|Head)\s*\(")
NEST_CONTROLLER_RE = re.compile(r"@Controller\s*\(")
NEST_GUARD_RE = re.compile(r"@(?:UseGuards|Roles|RolesAllowed|PreAuthorize|Auth)\s*\(")
NEXT_HANDLER_RE = re.compile(r"\bexport\s+(?:async\s+)?(?:function\s+|const\s+)(?P<method>GET|POST|PUT|DELETE|PATCH)\b")


def _split_top_level(text):
    """Split a call's argument text on top-level commas, honouring (), [], {}, and strings."""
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
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts]


def _balanced(text, open_pos):
    """Return the substring inside the parenthesis that opens at open_pos, or None if unbalanced within bounds."""
    depth, i, quote = 0, open_pos, None
    while i < len(text) and i < open_pos + 4000:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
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


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _brace_block(text, start_pos):
    open_brace = text.find("{", start_pos)
    if open_brace < 0 or open_brace > start_pos + 400:
        return text[start_pos:start_pos + 600]
    depth, i, quote = 0, open_brace, None
    while i < len(text) and i < open_brace + 6000:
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
                return text[open_brace + 1:i]
        i += 1
    return text[open_brace + 1:open_brace + 1200]


def _nextjs_route_path(rel):
    folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
    parts = [p for p in folder.split("/") if p and not (p.startswith("(") and p.endswith(")"))]
    if parts[:2] == ["src", "app"]:
        parts = parts[2:]
    elif parts[:1] == ["app"]:
        parts = parts[1:]
    return "/" + "/".join(parts) if parts else "/"


def _js_string_first(arg):
    match = re.match(r"""\s*(['"`])(.*?)\1""", arg, re.S)
    return match.group(2) if match else None


def _js_routes(text, rel, known=None):
    known = known or ProjectGuards()
    routes = []
    app_level_guards = set()
    # Express / Fastify style: obj.method(path, ...middlewares, handler)
    for match in CALL_ROUTE_RE.finditer(text):
        obj, method = match.group("obj"), match.group("method").upper()
        inner = _balanced(text, match.end() - 1)
        if inner is None:
            continue
        args = _split_top_level(inner)
        if method == "USE":
            # Only a path-less app.use(blanketAuth) is a global guard; app.use('/x', mw) is scoped, not global.
            if args and not _js_string_first(args[0] or "") and APP_LEVEL_AUTH.search(" ".join(args)):
                app_level_guards.add(obj)
            continue
        path = _js_string_first(args[0]) if args else None
        if path is None or not (path.startswith("/") or path == "*") or len(args) < 2:
            continue  # `map.get("key")`, `headers.get("authorization")`, `prisma.x.delete({...})` are not routes
        middlewares = args[1:] if len(args) > 1 else []
        guard_mw = [m[:40] for m in middlewares[:-1] if GUARD_TOKEN.search(m) or known.label(m)]
        if middlewares and not guard_mw:
            handler_label = known.label(middlewares[-1])
            if handler_label:
                guard_mw.append(handler_label)
        handler_reads = known.reads_identity(" ".join(middlewares)) if middlewares else None
        public = any(PUBLIC_TOKEN.search(m) for m in middlewares)
        deny = any(DENY_TOKEN.search(m) for m in middlewares)
        if deny:
            guard_mw.append("denyAll")
        express_route = _route("express", method, path, obj, rel, _line_of(text, match.start()),
                               sorted(set(guard_mw)), _resource_key("express", path, obj, rel), public, app_obj=obj)
        express_route["_identity_read"] = handler_reads
        routes.append(express_route)
    for route in routes:
        if route.get("_app_obj") in app_level_guards:
            route["_app_level_guard"] = True
    # NestJS: controller class prefix + method decorators, class/method @UseGuards.
    routes.extend(_nest_routes(text, rel))
    # Next.js app router handlers in route.ts/route.js.
    if re.search(r"(?:^|[\\/])route\.[cm]?[jt]s$", rel) or rel.endswith(("/route.ts", "/route.js")):
        route_path = _nextjs_route_path(rel)
        for match in NEXT_HANDLER_RE.finditer(text):
            method = match.group("method").upper()
            body_start = match.end()
            rest = text[body_start:body_start + 40].lstrip()
            if rest.startswith("("):
                paren = text.find("(", body_start)
                params = _balanced(text, paren)
                if params is not None:
                    body_start = paren + len(params) + 2  # past `(req, { params })`, so `{ params }` is not the body
            body = _brace_block(text, body_start)
            # A wrapper such as `export const POST = withAdmin(async (req) => {...})` sits before the body.
            head = text[match.end():match.end() + 200].split("{", 1)[0]
            code = head + "\n" + body
            label = known.label(code) or ("inline-auth" if GUARD_TOKEN.search(body) else None)
            route = _route("nextjs", method, route_path, "route", rel, _line_of(text, match.start()),
                           [label] if label else [], _resource_key("nextjs", route_path, "app", rel), False)
            route["_identity_read"] = known.reads_identity(code)
            routes.append(route)
    return routes


def _nest_routes(text, rel):
    if "@Controller" not in text:
        return []
    class_guarded = bool(re.search(r"@(?:UseGuards|Roles|PreAuthorize)\s*\(", text.split("export class", 1)[0] if "export class" in text else ""))
    class_guarded = class_guarded or _decorator_before(text, text.find("export class"), NEST_GUARD_RE)
    routes = []
    for match in NEST_METHOD_RE.finditer(text):
        method = match.group("method").upper()
        inner = _balanced(text, match.end() - 1)
        path = _js_string_first(inner) if inner else None
        guarded = class_guarded or _decorator_before(text, match.start(), NEST_GUARD_RE)
        public = _decorator_before(text, match.start(), re.compile(r"@(?:Public|AllowAnonymous|SkipAuth)\s*\("))
        routes.append(_route("nestjs", method, path, "handler", rel, _line_of(text, match.start()),
                             (["UseGuards"] if guarded else []), f"{rel}:controller", public))
    return routes


def _decorator_before(text, pos, pattern):
    """True when the decorator pattern appears in the small window just above position pos."""
    if pos < 0:
        return False
    window = text[max(0, pos - 300):pos]
    return bool(pattern.search(window))


# --------------------------------------------------------------------------- Java / Spring (structural)

SPRING_MAPPINGS = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT",
                   "DeleteMapping": "DELETE", "PatchMapping": "PATCH", "RequestMapping": None}
SPRING_CONTROLLERS = frozenset({"RestController", "Controller"})
SPRING_GUARDS = frozenset({"PreAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll"})
JAVA_CLASS = re.compile(r"\b(?:class|interface)\s+(?P<name>\w+)")
JAVA_METHOD_NAME = re.compile(r"(\w+)\s*\(")
JAVA_ANNOTATION = re.compile(r"@([A-Za-z_][\w.]*)")


def _java_strip_comments(text):
    """Blank comments while keeping string literals intact, so annotations inside comments are ignored."""
    def blank(match):
        piece = match.group(0)
        if piece.startswith(("//", "/*")):
            return re.sub(r"[^\n]", " ", piece)
        return piece
    return re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/', blank, text, flags=re.S)


def _java_close(text, open_pos):
    """Index of the parenthesis closing the one at open_pos (string-aware), or the last index if unbalanced."""
    depth = 0
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _java_headers(text):
    """Declaration headers: the text between structural delimiters ({ } ;) outside parentheses and strings."""
    headers = []
    start = 0
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in "{};":
            headers.append((start, text[start:i]))
            start = i + 1
        i += 1
    return headers


def _java_annotations(header):
    """(name, raw-arguments-or-None) for each annotation in a header, skipping strings."""
    found = []
    i = 0
    n = len(header)
    while i < n:
        ch = header[i]
        if ch in "\"'":
            j = i + 1
            while j < n and header[j] != ch:
                j += 2 if header[j] == "\\" else 1
            i = j + 1
            continue
        match = JAVA_ANNOTATION.match(header, i) if ch == "@" else None
        if match is None:
            i += 1
            continue
        name = match.group(1).rsplit(".", 1)[-1]
        end = match.end()
        probe = end
        while probe < n and header[probe].isspace():
            probe += 1
        if probe < n and header[probe] == "(":
            close = _java_close(header, probe)
            found.append((name, header[probe + 1:close]))
            i = close + 1
        else:
            found.append((name, None))
            i = end
    return found


def _java_mapping_path(args):
    if not args:
        return None
    named = re.search(r"\b(?:value|path)\s*=\s*", args)
    chunk = args[named.end():] if named else (args if args.lstrip()[:1] in ('"', "{") else "")
    match = re.search(r'"((?:\\.|[^"\\])*)"', chunk)
    return match.group(1) if match else None


def _java_mapping_methods(name, args):
    if name != "RequestMapping":
        return [SPRING_MAPPINGS[name]]
    match = re.search(r"\bmethod\s*=\s*(\{[^}]*\}|[\w.]+)", args or "")
    if match is None:
        return ["ALL"]  # unspecified method: every HTTP method is mapped
    methods = [w.upper() for w in re.findall(r"[A-Za-z]+", match.group(1)) if w.upper() in HTTP_METHODS]
    return methods or ["ALL"]


def _java_authorization(annotations):
    """(has_own_annotation, guard_labels, public) for Spring Security and JSR-250 annotations."""
    own = False
    guards = []
    public = False
    for name, args in annotations:
        if name not in SPRING_GUARDS:
            continue
        own = True
        if PUBLIC_TOKEN.search(f"{name} {args or ''}"):
            public = True
        else:
            guards.append(name)
    return own, guards, public


def _java_routes(text, rel):
    """Spring MVC routes: class-level @RequestMapping prefix plus method-level mapping annotations.

    Method-level @PreAuthorize/@Secured/@RolesAllowed replace the class-level guard, as Spring method
    security does; otherwise the class-level guard applies. SecurityFilterChain rules are not read.
    """
    text = _java_strip_comments(text)
    routes = []
    controller = None
    for start, header in _java_headers(text):
        annotations = _java_annotations(header)
        bare = header
        while re.search(r"\([^()]*\)", bare):
            bare = re.sub(r"\([^()]*\)", " ", bare)
        cls = JAVA_CLASS.search(bare)
        if cls:
            names = {name for name, _ in annotations}
            prefix = next((_java_mapping_path(args) for name, args in annotations if name == "RequestMapping"), None)
            _, class_guards, class_public = _java_authorization(annotations)
            controller = {"name": cls.group("name"), "active": bool(names & SPRING_CONTROLLERS),
                          "prefix": prefix, "guards": class_guards, "public": class_public}
            continue
        if controller is None or not controller["active"]:
            continue
        mappings = [(name, args) for name, args in annotations if name in SPRING_MAPPINGS]
        if not mappings:
            continue
        method_match = JAVA_METHOD_NAME.search(bare)
        handler = method_match.group(1) if method_match else "handler"
        own, method_guards, method_public = _java_authorization(annotations)
        if own:
            guards, public = method_guards, method_public
        else:
            guards, public = controller["guards"], controller["public"]
        line = _line_of(text, start + len(header) - len(header.lstrip()))
        for name, args in mappings:
            path = _join_prefix(controller["prefix"], _java_mapping_path(args))
            for method in _java_mapping_methods(name, args):
                routes.append(_route("spring", method, path, handler, rel, line,
                                     list(dict.fromkeys(guards)), f"{rel}:{controller['name']}", public))
    return routes


# --------------------------------------------------------------------------- Go (structural)

GO_CALL = re.compile(
    r"\b(?P<obj>[A-Za-z_]\w*)\s*\.\s*(?P<action>HandleFunc|Handle|Route|Group|Use|"
    r"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE|Any|"
    r"Get|Post|Put|Patch|Delete|Head|Options|Connect|Trace)\s*\(")
GO_BLOCK = re.compile(
    r"\b(?P<obj>[A-Za-z_]\w*)\s*\.\s*(?P<kind>Route|Group)\s*\(\s*"
    r"(?:\"(?P<path>[^\"]*)\"\s*,\s*)?func\s*\((?P<param>[A-Za-z_]\w*)?[^)]*\)\s*\{")
GO_GROUP = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*)\s*:=\s*(?P<parent>[A-Za-z_]\w*)\s*\.\s*Group\s*\(\s*(?P<args>[^)]*)\)")
GO_PATTERN = re.compile(r"^(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(?P<path>/\S*)$")
GO_FRAMEWORKS = (
    (r"github\.com/labstack/echo", "go-echo"),
    (r"github\.com/gin-gonic/gin", "go-gin"),
    (r"github\.com/go-chi/chi", "go-chi"),
)
GO_CONSTRUCT = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*)\s*(?::=|=)\s*(?P<pkg>[A-Za-z_]\w*)\s*\.\s*"
    r"(?:New|Default|NewRouter|NewServeMux|NewRouterGroup|NewGroup)\s*\(")
GO_PACKAGES = {"gin": "go-gin", "echo": "go-echo", "chi": "go-chi", "http": "go-net-http"}
GO_HANDLE = frozenset({"HandleFunc", "Handle"})
# Middleware names in Go code are usually verbs, not the Python/JS guard names in GUARD_TOKEN:
# `r.Use(authenticate)`, `Group("/admin", authRequired)`, `UseMiddleware(JWTAuth)`.
GO_GUARD_TOKEN = re.compile(
    r"(?i)\b(?:auth[a-z_]*|jwt[a-z_]*|token[a-z_]*|permission[a-z_]*|authori[sz][a-z_]*|rbac|acl"
    r"|guard[a-z_]*|require[a-z_]*|session[a-z_]*|login[a-z_]*|protect[a-z_]*|secure[a-z_]*)\b")


def _go_block_end(text, open_pos):
    """The position of the brace that closes the block opening at open_pos."""
    depth, i, quote = 0, open_pos, None
    while i < len(text) and i < open_pos + 20000:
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
                return i
        i += 1
    return len(text)


def _go_quote_first(arguments):
    match = re.match(r"""\s*(['"`])(.*?)\1""", arguments, re.S)
    return match.group(2) if match else None


def _go_method(action):
    """The HTTP method a router call registers, or ANY when the router matches every method."""
    upper = action.upper()
    return upper if upper in HTTP_METHODS and upper not in {"ALL"} else "ANY"


def _go_framework(text, action):
    """The framework a router call belongs to when the router variable is not one we saw built."""
    if action in GO_HANDLE:
        return "go-net-http"
    candidates = [name for pattern, name in GO_FRAMEWORKS if re.search(pattern, text)]
    if action.isupper() and action != "ANY":
        return next((name for name in candidates if name != "go-chi"), "go-router")
    return "go-chi" if "go-chi" in candidates else (candidates[0] if len(candidates) == 1 else "go-router")


def _go_routes(text, rel):
    """Extract routes from net/http, chi, gin and echo without running the service.

    Group middleware is read as a guard: `r.Use(auth)` inside a chi `Route`/`Group` block, and the
    handler list of a gin or echo `Group("/admin", auth)`, cover the routes registered through that
    router. Brace scopes keep a nested group's prefix and guards from leaking to its neighbours.
    """
    blocks = []
    for match in GO_BLOCK.finditer(text):
        open_brace = text.find("{", match.end() - 1)
        blocks.append({
            "start": match.start(),
            "end": _go_block_end(text, open_brace) if open_brace >= 0 else match.end(),
            "var": match.group("param") or match.group("obj"),
            "path": match.group("path") or "",
        })
    uses = []
    for match in GO_CALL.finditer(text):
        if match.group("action") != "Use":
            continue
        guards = _go_guard_labels(_balanced(text, match.end() - 1) or "")
        if not guards:
            continue
        end = len(text)
        for block in blocks:
            if block["start"] <= match.start() <= block["end"] and block["var"] == match.group("obj"):
                end = min(end, block["end"])
        uses.append({"start": match.start(), "end": end, "obj": match.group("obj"), "guards": guards})

    variables = {}
    routers = {}
    for match in GO_CONSTRUCT.finditer(text):
        framework = GO_PACKAGES.get(match.group("pkg"))
        if framework:
            routers[match.group("name")] = framework

    def base_at(obj, position):
        prefix, guards, framework = variables.get(obj, ("", [], routers.get(obj)))
        scopes = [block for block in blocks if block["start"] <= position <= block["end"] and block["var"] == obj]
        for block in sorted(scopes, key=lambda item: item["start"]):
            prefix += block["path"]
        for use in uses:
            if use["obj"] == obj and use["start"] <= position <= use["end"]:
                guards = guards + use["guards"]
        return prefix, guards, framework

    events = [(match.start(), "group", match) for match in GO_GROUP.finditer(text)]
    events += [(match.start(), "call", match) for match in GO_CALL.finditer(text)
               if match.group("action") not in {"Route", "Group", "Use"}]
    routes = []
    for position, kind, match in sorted(events, key=lambda item: item[0]):
        if kind == "group":
            args = _split_top_level(match.group("args"))
            path = _go_quote_first(args[0]) if args else None
            if path is None:
                continue
            prefix, guards, framework = base_at(match.group("parent"), position)
            own = _go_guard_labels(",".join(args[1:]))
            variables[match.group("name")] = (_join_prefix(prefix, path), sorted(set(guards + own)), framework)
            continue
        action, obj = match.group("action"), match.group("obj")
        inner = _balanced(text, match.end() - 1)
        args = _split_top_level(inner) if inner is not None else []
        path = _go_quote_first(args[0]) if args else None
        if path is None:
            continue
        method = _go_method(action)
        if action in GO_HANDLE:
            pattern = GO_PATTERN.match(path)
            if pattern:
                method, path = pattern.group("method"), pattern.group("path")
        prefix, guards, framework = base_at(obj, position)
        framework = framework or _go_framework(text, action)
        full_path = _join_prefix(prefix, path)
        own = _go_guard_labels(",".join(args[1:-1])) if len(args) > 2 else []
        public = any(PUBLIC_TOKEN.search(item) for item in args)
        handler = (args[1] if len(args) > 1 else "handler").split("(")[0].strip()[:80] or "handler"
        routes.append(_route(framework, method, full_path, handler, rel, _line_of(text, position),
                             sorted(set(guards + own)), _resource_key(framework, full_path, obj, rel), public))
    return routes


def _go_guard_labels(arguments):
    """Middleware names that look like an authorization guard, as label text for the route row."""
    labels = []
    for part in _split_top_level(arguments):
        if GO_GUARD_TOKEN.search(part):
            labels.append(part.split("(")[0].strip()[:40] or "auth-middleware")
    return sorted(set(labels))


# --------------------------------------------------------------------------- shared

# --------------------------------------------------------------------------- project guards
#
# Projects rarely name their authorization helpers after a framework: `denyUnlessAdmin`, `requireOwner`,
# `getDeviceSession` then `if (!s) return 401`. Matching only GUARD_TOKEN made every such route look
# unguarded (149 of 149 on one pilot). The guard set is learned from the code itself instead:
#   identity function: reads a session or token, or calls an identity function;
#   guard function:    calls a guard function, or reads identity and denies (401/403, redirect to login).
# Both close over calls between functions. A name counts only when every definition of it qualifies, so a
# like-named helper elsewhere cannot silence a real gap.

IDENTITY_CALL = re.compile(
    r"\b(?:getServerSession|unstable_getServerSession|getSession|getIronSession|currentUser|auth|getAuth"
    r"|getToken|getUser|verifyJwt|verifyToken|jwtVerify|validateRequest|requireUser|requireSession"
    r"|get_current_user|get_current_active_user|current_user|login_user|decode_token|verify_jwt)\s*\("
    r"|\bjwt\.(?:verify|decode)\s*\(|\bjose\.\w*[Vv]erify|\bheaders\(\)\s*\.get\(\s*['\"`]authorization"
    r"|\.headers(?:\.get\(\s*|\[\s*)['\"`]authorization|\bcookies\(\)\s*\.get\(|\brequest\.user\b|\bg\.user\b"
    r"|\bcurrent_user\b|\breq\.(?:user|session|auth)\b|\bsession\s*\[",
    re.I,
)
DENY_RESPONSE = re.compile(
    r"status(?:_code)?\s*[:=]\s*40[13]\b|\bHTTP_40[13]|\b(?:abort|res\.status|reply\.code|\.status)\s*\(\s*40[13]\b"
    r"|\b(?:Unauthorized|Forbidden|NotAuthenticated|AuthenticationFailed|PermissionDenied|AccessDenied)\w*"
    r"|\bunauthorized\s*\(|\bforbidden\s*\(|\bredirect\s*\(\s*['\"`][^'\"`]{0,60}(?:login|signin|sign-in|entrar|auth)"
    r"|\bthrow\s+new\s+\w*(?:Auth|Permission|Forbidden|Unauthori[sz]ed)\w*",
    re.I,
)
JS_FUNC_DEF = re.compile(
    r"(?:^|[\s;{}(,])(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?P<a>[A-Za-z_$][\w$]*)\s*\("
    r"|(?:^|[\s;{}])(?:export\s+)?(?:const|let|var)\s+(?P<b>[A-Za-z_$][\w$]*)\s*(?::[^=\n]{0,120})?=\s*"
    r"(?:async\s*)?(?:function\b[^({]*\(|\([^()]{0,300}\)\s*(?::[^=\n]{0,120})?=>|[A-Za-z_$][\w$]*\s*=>)",
    re.M,
)
CALLED_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")
MAX_LEARN_ROUNDS = 6
# Route handlers themselves (`export async function POST`) and generic wrapper names must not become guards:
# any other code calling `inner(` or `POST(` would then look guarded.
NOT_A_GUARD_NAME = frozenset({"inner", "wrapper", "wrapped", "decorator", "decorated", "handler", "handle",
                              "fn", "func", "callback", "cb", "main", "run", "default", "anonymous"})


def _calls(body):
    return set(CALLED_NAME.findall(body))


def _js_definitions(text):
    """(name, body) for each function declaration or function-valued const in a JS/TS module."""
    found = []
    for match in JS_FUNC_DEF.finditer(text):
        name = match.group("a") or match.group("b")
        found.append((name, _brace_block(text, match.end())))
    return found


def _py_definitions(tree, text):
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = ast.get_source_segment(text, node) or ""
            found.append((node.name, body))
    return found


class ProjectGuards:
    """Guard and identity helpers learned from the scanned code, plus names the operator declared."""

    def __init__(self, declared=()):
        self.declared = {name for name in declared if name}
        self.guards = set(self.declared)
        self.identity = set()

    def learn(self, definitions):
        by_name = {}
        for name, body in definitions:
            if name.upper() in HTTP_METHODS or name.lower() in NOT_A_GUARD_NAME:
                continue
            by_name.setdefault(name, []).append((body, _calls(body)))
        for _ in range(MAX_LEARN_ROUNDS):
            changed = False
            for name, bodies in by_name.items():
                if name not in self.identity and all(
                        IDENTITY_CALL.search(body) or calls & self.identity or calls & self.guards
                        for body, calls in bodies):
                    self.identity.add(name)
                    changed = True
                if name not in self.guards and all(
                        calls & self.guards or ((IDENTITY_CALL.search(body) or calls & self.identity)
                                                and DENY_RESPONSE.search(body))
                        for body, calls in bodies):
                    self.guards.add(name)
                    changed = True
            if not changed:
                break
        self.learned = sorted(self.guards - self.declared)
        return self

    def label(self, text):
        """A guard label when the code calls a project guard or reads identity and denies, else None."""
        calls = _calls(text)
        hit = sorted(calls & self.guards)
        if hit:
            return ("declared-guard:" if hit[0] in self.declared else "project-guard:") + hit[0]
        if (IDENTITY_CALL.search(text) or calls & self.identity) and DENY_RESPONSE.search(text):
            return "inline-auth"
        return None

    def reads_identity(self, text):
        calls = _calls(text)
        return bool(IDENTITY_CALL.search(text) or calls & self.identity or calls & self.guards)


def declared_guards(root, extra=()):
    """Guard names from --guards plus `[route-audit] guards = [...]` in `.osa.toml` at the scope root."""
    names = project_config.split_names(extra) + project_config.strings(project_config.load(root), "route-audit", "guards")
    return [n for n in dict.fromkeys(names) if re.fullmatch(r"[A-Za-z_$][\w$.]*", n)]


NEXT_MATCHER = re.compile(r"\bmatcher\s*:\s*(\[[^\]]*\]|['\"`][^'\"`]+['\"`])")


def _next_middleware_scope(text, known):
    """Path prefixes a Next.js middleware.ts protects, when it reads identity and denies or redirects."""
    if not (known.reads_identity(text) and (DENY_RESPONSE.search(text) or "redirect" in text)):
        return []
    match = NEXT_MATCHER.search(text)
    if not match:
        return ["/"]
    prefixes = []
    for raw in re.findall(r"['\"`]([^'\"`]+)['\"`]", match.group(1)):
        prefix = re.split(r"[:(*]", raw, maxsplit=1)[0].rstrip("/") or "/"
        prefixes.append(prefix)
    return prefixes


def _route(framework, method, path, handler, rel, line, guards, neighbourhood, public, app_obj=None):
    return {
        "framework": framework,
        "method": method,
        "path": path,
        "handler": handler,
        "file": rel,
        "line": line,
        "guards": list(guards),
        "mutating": method in MUTATING,
        "object_scoped": _is_object_scoped(path),
        "public_marked": bool(public),
        "neighbourhood": neighbourhood,
        "_app_level_guard": False,
        "_app_obj": app_obj,
        "_identity_read": None,  # None: the handler body was not read, so absence of identity is not shown
    }


def _collect_sources(root, max_files):
    """Read every in-scope route-bearing source file once: (sources, skipped, files_scanned, manifest)."""
    sources = []
    files_scanned = 0
    budgeted_scanned = 0
    java_scanned = 0
    manifest_entries = []
    skipped = {"binary": 0, "too-large": 0, "symlink": 0, "test-or-doc": 0, "generated-or-data": 0,
               "syntax-error": 0, "limit-reached": 0}
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            file_path = current_path / filename
            suffix = file_path.suffix.lower()
            if suffix not in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java"):
                continue
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(file_path.relative_to(root).as_posix())
            if rel is None:
                continue
            surface = crypto_inventory.classify_surface(rel)
            if surface == "test-or-doc":
                skipped["test-or-doc"] += 1
                continue
            if surface == "generated-or-data":
                skipped["generated-or-data"] += 1
                continue
            # Java has its own budget so that a Java-heavy tree cannot push Python/JS files out of the shared scan.
            if suffix == ".java":
                if java_scanned >= max_files:
                    skipped["limit-reached"] += 1
                    continue
            elif budgeted_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if file_path.stat().st_size > MAX_BYTES:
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
            if suffix == ".java":
                java_scanned += 1
            else:
                budgeted_scanned += 1
            manifest_entries.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            sources.append((rel, suffix, raw.decode("utf-8", "replace")))

    return sources, skipped, files_scanned, manifest_entries


def _learn(sources, skipped, declared):
    known = ProjectGuards(declared)
    definitions = []
    trees = {}
    for rel, suffix, text in sources:
        if suffix == ".py":
            try:
                trees[rel] = ast.parse(text)
            except SyntaxError:
                skipped["syntax-error"] += 1
                continue
            definitions.extend(_py_definitions(trees[rel], text))
        elif suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            definitions.extend(_js_definitions(text))
    known.learn(definitions)
    return known, trees


def learn_guard_names(scope, *, max_files=None, guards=()):
    """Guard helper names learned across a whole repository, for monorepo parts assessed one by one."""
    root = Path(scope)
    sources, skipped, _, _ = _collect_sources(root, limits.source_files(max_files))
    known, _ = _learn(sources, skipped, declared_guards(root, guards))
    return sorted(known.guards)


def audit_routes(scope, *, max_files=None, guards=()):
    """Extract a route table from a scoped repository and report neighbour-difference auth gaps."""
    max_files = limits.source_files(max_files)
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")

    routes = []
    sources, skipped, files_scanned, manifest_entries = _collect_sources(root, max_files)
    # Pass 2: learn the project's own guard and identity helpers from every function in scope.
    known, trees = _learn(sources, skipped, declared_guards(root, guards))

    # Pass 3: route tables, now that a call to `denyUnlessAdmin(...)` is recognisable as a guard.
    middleware_prefixes = []
    findings_truncated = False
    for rel, suffix, text in sources:
        if suffix == ".py":
            if rel in trees:
                routes.extend(_python_routes(trees[rel], rel, known, text))
        elif suffix == ".go":
            routes.extend(_go_routes(text, rel))
        elif suffix == ".java":
            routes.extend(_java_routes(text, rel))
        else:
            if re.search(r"(?:^|/)(?:src/)?middleware\.[cm]?[jt]s$", rel):
                middleware_prefixes.extend(_next_middleware_scope(text, known))
            routes.extend(_js_routes(text, rel, known))
    for route in routes:
        if route["framework"] == "nextjs" and route["path"] and any(
                prefix == "/" or route["path"] == prefix or route["path"].startswith(prefix + "/")
                for prefix in middleware_prefixes):
            route["_app_level_guard"] = True

    guarded_neigh, app_level_neigh = _neighbourhood_guard_states(routes)
    findings = []
    public_by_convention = 0
    for route in routes:
        if route["guards"] or route["public_marked"]:
            continue
        if not (route["mutating"] or route["object_scoped"]):
            continue
        if route["path"] and PUBLIC_PATH.search(route["path"]):
            public_by_convention += 1  # login, register, token, webhook, health: unauthenticated by convention
            continue
        neighbourhood_guarded = guarded_neigh.get(route["neighbourhood"], False)
        app_level = app_level_neigh.get(route["neighbourhood"], False)
        identity_read = route.get("_identity_read")
        if route["_app_level_guard"] or (neighbourhood_guarded and app_level):
            signal, severity, confidence = "guard-relies-on-app-middleware", "low", "app-level-guard-present"
        elif neighbourhood_guarded and route["mutating"] and identity_read is False:
            # A write that never even reads who is calling, next to guarded siblings: the strongest static signal.
            signal, severity, confidence = "missing-neighbor-guard", "high", "no-identity-read"
        elif neighbourhood_guarded:
            # The handler reads identity or is a read; the check may live somewhere this reader does not follow.
            signal, severity, confidence = "missing-neighbor-guard", "medium", "needs-validation"
        else:
            continue  # no sibling sets an expectation: not a neighbour-difference finding
        findings.append({
            "signal": signal,
            "severity": severity,
            "confidence": confidence,
            "cwe": "CWE-862" if route["mutating"] else "CWE-639",
            "attack": "T1190",
            "framework": route["framework"],
            "method": route["method"],
            "path": route["path"],
            "file": route["file"],
            "line": route["line"],
            "object_scoped": route["object_scoped"],
            "guarded_sibling": _a_guarded_sibling(routes, route["neighbourhood"]),
            "identity_read": identity_read if identity_read is not None else "not-read",
            "guidance": ("A mutating route never reads the caller's identity while sibling routes are guarded. "
                         "Confirm the server enforces authorization for it." if confidence == "no-identity-read" else
                         "No recognised authorization guard while a sibling route in the same router/controller has one. "
                         "If the project authorizes through its own helper, pass it with --guards (or `.osa.toml`) "
                         "and rerun; otherwise confirm the server enforces authorization for this route."),
        })
        if len(findings) >= MAX_FINDINGS:
            findings_truncated = True
            break

    by_framework = {}
    for route in routes:
        by_framework[route["framework"]] = by_framework.get(route["framework"], 0) + 1
    important = sum(1 for f in findings if f["severity"] == "high")
    limits_reached = ([limits.files_label(max_files)] if skipped["limit-reached"] else []) + (
        [f"findings>{MAX_FINDINGS}"] if findings_truncated else [])
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest(),
        "complete": not limits_reached,
        "limits_reached": limits_reached,
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "route_count": len(routes),
        # Every route is analyzed and counted; only the listing below stops at MAX_ROUTES.
        "listing_truncated": [f"listed-routes>{MAX_ROUTES}"] if len(routes) > MAX_ROUTES else [],
        "by_framework": dict(sorted(by_framework.items())),
        "guarded_route_count": sum(1 for r in routes if r["guards"]),
        "project_guards": {"declared": sorted(known.declared), "learned": known.learned[:200],
                           "identity_helpers": sorted(known.identity)[:200],
                           "nextjs_middleware_prefixes": sorted(set(middleware_prefixes))},
        "finding_count": len(findings),
        "high_confidence_count": important,
        "public_by_convention_skipped": public_by_convention,
        "routes": [{k: v for k, v in r.items() if not k.startswith("_")} for r in routes[:MAX_ROUTES]],
        "findings": findings,
        "basis": "Guards are learned from the code: a function that reads the caller's identity and denies (401/403 or "
                 "a login redirect), or calls such a function, is a guard wherever it is called; --guards adds names. "
                 "High is reserved for a write that never reads identity. Deterministic route-table extraction (Python via ast; Express/NestJS/Next.js, Go and Spring/Java "
                 "structurally) and neighbour-difference auth-gap detection. A finding names a route whose same-router "
                 "siblings are guarded; it is a review candidate, not confirmed exploitability. Cross-file router "
                 "prefixes and global middleware ordering are not resolved, so pair with call-chain or authorized "
                 "replay testing. Spring SecurityFilterChain (HttpSecurity) rules are not evaluated, so an unguarded "
                 "Spring route is a candidate to confirm, not a confirmed gap.",
    }


def _a_guarded_sibling(routes, neighbourhood):
    for route in routes:
        if route["neighbourhood"] == neighbourhood and route["guards"]:
            return {"method": route["method"], "path": route["path"], "line": route["line"], "guards": route["guards"]}
    for route in routes:
        if route["neighbourhood"] == neighbourhood and route.get("_identity_read"):
            return {"method": route["method"], "path": route["path"], "line": route["line"], "guards": ["identity-read"]}
    return None
