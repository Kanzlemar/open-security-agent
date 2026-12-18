"""Inventory cryptographic algorithm identifiers across files, export CycloneDX CBOM, and diff releases.

The text scan matches names. It does not parse code, follow imports or decide whether an
algorithm is actually used, so every row is a candidate for a reviewer to confirm.
Matched text is never echoed back: a row carries a canonical label and a line number.
"""
import hashlib
import os
import re
from pathlib import Path

from . import scope_walk
from . import crypto_misuse, finding, limits
from .inputs import is_link, read_scoped

MAX_BYTES = 512 * 1024
MAX_LINE = 4000
MAX_CANDIDATES = 2000
# A real repository has thousands of files. The first real-use study stopped at 250
# and never reached the source folders, so the default covers a typical repository.
MAX_SCAN_FILES = limits.SOURCE_FILES
MAX_TOTAL_CANDIDATES = 50_000
SCHEMA = "open-security-agent/crypto-inventory@1"
DIR_SCHEMA = "open-security-agent/crypto-inventory-directory@1"
DIFF_SCHEMA = "open-security-agent/crypto-inventory-diff@1"
EDGE = r"(?<![A-Za-z0-9])(?:{})(?![A-Za-z0-9])"

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", "target", ".next", ".nuxt", "vendor", ".tox",
    ".mypy_cache", ".pytest_cache", ".open-security-agent-runs",
})
BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".tgz", ".bz2", ".xz", ".7z", ".woff", ".woff2", ".ttf", ".eot",
    ".sqlite", ".db", ".pyc", ".pyo", ".so", ".dll", ".exe", ".dylib", ".wasm",
    ".mp3", ".mp4", ".mov", ".avi", ".bin", ".class", ".jar",
})

# Order matters: a longer, more specific name is matched first and its span is consumed,
# so "ML-DSA" is not also reported as "DSA", "AES-128-ECB" is reported as "ECB mode",
# and a hybrid group is not also reported as "X25519".
RULES = (
    ("hybrid-key-exchange", "X25519MLKEM768", r"(?i:x25519[-_]?mlkem[-_]?768|mlkem768x25519(?:-sha256)?)"),
    ("hybrid-key-exchange", "SecP256r1MLKEM768", r"(?i:secp256r1[-_]?mlkem[-_]?768|p256[-_]?mlkem[-_]?768)"),
    ("hybrid-key-exchange", "SecP384r1MLKEM1024", r"(?i:secp384r1[-_]?mlkem[-_]?1024|p384[-_]?mlkem[-_]?1024)"),
    ("hybrid-key-exchange", "X448MLKEM1024", r"(?i:x448[-_]?mlkem[-_]?1024|mlkem1024x448)"),
    ("hybrid-key-exchange", "sntrup761x25519", r"(?i:sntrup761x25519(?:-sha512)?)"),
    ("hybrid-signature", "Composite-ML-DSA",
     r"(?i:(?:id-)?ml[-_]?dsa[-_]?(?:44|65|87)[-_](?:rsa(?:2048|3072|4096)|ecdsa[-_]?p(?:256|384|521)|ed(?:25519|448))|composite[-_]?ml[-_]?dsa)"),
    ("pre-standard-post-quantum", "X25519Kyber768Draft00", r"(?i:x25519[-_]?kyber[-_]?768(?:draft00)?)"),
    ("pre-standard-post-quantum", "Kyber", r"(?i:kyber[-_]?(?:512|768|1024)?)"),
    ("pre-standard-post-quantum", "Dilithium", r"(?i:dilithium[-_]?[235]?)"),
    ("pre-standard-post-quantum", "SPHINCS+", r"(?i:sphincs\+?)"),
    ("post-quantum", "ML-KEM", r"(?i:ml[-_]?kem(?:[-_]?(?:512|768|1024))?)"),
    ("post-quantum", "ML-DSA", r"(?i:ml[-_]?dsa(?:[-_]?(?:44|65|87))?)"),
    ("post-quantum", "SLH-DSA", r"(?i:slh[-_]?dsa(?:[-_][a-z0-9-]+)?)"),
    ("post-quantum", "FN-DSA", r"(?i:fn[-_]?dsa|falcon[-_]?(?:512|1024))"),
    ("post-quantum", "HQC", r"HQC(?:[-_]?(?:128|192|256))?"),
    ("post-quantum", "XMSS", r"(?i:xmss(?:\^?mt)?)"),
    ("post-quantum", "LMS/HSS", r"(?:HSS[-_/]LMS|LMS[-_/]HSS|(?-i:LMS-SHA256|HSS_LMS))"),
    ("quantum-vulnerable", "ECDSA", r"(?i:ecdsa(?:-sha2-nistp(?:256|384|521))?)|ES(?:256K?|384|512)"),
    ("quantum-vulnerable", "ECDH", r"(?i:ecdh-sha2-nistp(?:256|384|521)|ecdhe?)"),
    ("quantum-vulnerable", "EdDSA", r"(?i:eddsa|ed25519|ed448)"),
    ("quantum-vulnerable", "X25519", r"(?i:x25519|x448|curve25519(?:-sha256)?)"),
    ("quantum-vulnerable", "RSA", r"(?i:rsa(?:[-_]?(?:1024|2048|3072|4096|pss|oaep|sha[0-9]+))?)|(?:RS|PS)(?:256|384|512)"),
    ("quantum-vulnerable", "DSA", r"(?i:dsa|ssh-dss)"),
    ("quantum-vulnerable", "Diffie-Hellman", r"(?i:diffie[-_ ]?hellman(?:-group[0-9a-z-]+)?|ffdhe(?:2048|3072|4096|6144|8192)|dhe)"),
    ("quantum-vulnerable", "ElGamal", r"(?i:el[-_]?gamal)"),
    ("quantum-vulnerable", "Elliptic curve", r"(?i:secp(?:256|384|521)r1|secp256k1|prime256v1|nistp(?:256|384|521)|brainpoolP[0-9]+[rt]1)|P-(?:256|384|521)"),
    ("classically-weak", "MD5", r"(?i:md[45])"),
    ("classically-weak", "SHA-1", r"(?i:sha[-_]?1)"),
    ("classically-weak", "DES", r"(?i:3des|des3|desede|triple[-_]?des|des[-_](?:cbc|ecb|ede3?))|DES"),
    # Lower-case "rc2" and "rc4" are usually release candidates, so require the cipher spelling.
    ("classically-weak", "RC4", r"RC[24]|(?i:arcfour|rc4[-_](?:sha|md5|40|128|hmac)[-_a-z0-9]*)"),
    ("classically-weak", "Blowfish", r"(?i:blowfish|bf[-_](?:cbc|ecb|cfb|ofb))"),
    ("classically-weak", "ECB mode", r"(?i:(?:aes[-_]?(?:128|192|256)?[-_])ecb|mode[-_.]ecb)|ECB"),
    # RSA PKCS#1 v1.5 *encryption* padding is Bleichenbacher-prone; match only the unambiguous
    # encryption spellings (RSAES-PKCS1, JWE RSA1_5), never RSASSA/RS256 signatures.
    ("classically-weak", "RSA PKCS#1 v1.5 encryption", r"(?i:rsaes[-_]?pkcs1(?:[-_]?v?1_?5)?|rsa1_5)"),
    ("classically-weak", "Legacy TLS/SSL", r"(?i:sslv[23]|tlsv1(?:\.[01])?(?![0-9.])|tls[-_]?1[._][01](?![0-9]))"),
    ("grover-margin", "AES-128", r"(?i:aes[-_]?128(?:[-_]?(?:gcm|cbc|ctr|ccm|ocb|wrap))?)"),
)
COMPILED = tuple((kind, label, re.compile(EDGE.format(pattern))) for kind, label, pattern in RULES)

# A cipher or algorithm list (nginx ssl_ciphers, OpenSSL strings, sshd Ciphers/MACs/KexAlgorithms).
CIPHER_LIST = re.compile(r"(?i)cipher|\bmacs\b|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms"
                         r"|(?:\bHIGH|\bALL|\bDEFAULT|\baNULL|\beNULL)(?::|\b)")
# Inside such a list, `!MD5`, `-3des-cbc` and `!aNULL` remove an algorithm: they are not uses.
CIPHER_EXCLUSION = re.compile(r"(?:(?<=[:,'\"\s])|^)[!-][A-Za-z0-9][A-Za-z0-9_+.@-]*")
# Services whose protocol fixes the algorithm, so the code cannot choose another one.
PROTOCOL_REQUIRED = (
    ("SHA-1", re.compile(r"(?i)pwnedpasswords|haveibeenpwned"), "Have I Been Pwned k-anonymity range API requires SHA-1 prefixes"),
)
# Ignore and deny lists name key files and algorithms in order to exclude them.
IGNORE_FILES = frozenset({".gitignore", ".dockerignore", ".npmignore", ".gcloudignore", ".eslintignore",
                          ".prettierignore", ".helmignore", ".vercelignore", ".slugignore"})
NOTES = {
    "quantum-vulnerable": "Broken by a large quantum computer. Plan a move to ML-KEM, ML-DSA or a hybrid.",
    "classically-weak": "Weak against classical attacks today. Replace regardless of quantum plans.",
    "pre-standard-post-quantum": "Pre-standard name. Round-3 code points do not interoperate with FIPS 203, 204 and 205.",
    "grover-margin": "128-bit symmetric primitive. Acceptable classically; upgrade to AES-256 where CNSA 2.0 or long-term quantum margin is required.",
    "post-quantum": "Standardized or selected post-quantum algorithm. Confirm the parameter set and library.",
    "hybrid-key-exchange": "Classical plus post-quantum key exchange.",
    "hybrid-signature": "Composite classical plus post-quantum signature.",
}

# Metadata used to map canonical labels into CycloneDX 1.7 CBOM algorithmProperties.
CBOM_META = {
    "X25519MLKEM768": ("kem", "768", 128, 3),
    "SecP256r1MLKEM768": ("kem", "768", 128, 3),
    "SecP384r1MLKEM1024": ("kem", "1024", 192, 5),
    "X448MLKEM1024": ("kem", "1024", 224, 5),
    "sntrup761x25519": ("kem", "761", 128, 3),
    "Composite-ML-DSA": ("signature", None, 128, 3),
    "X25519Kyber768Draft00": ("kem", "768", 128, 0),
    "Kyber": ("kem", None, 128, 0),
    "Dilithium": ("signature", None, 128, 0),
    "SPHINCS+": ("signature", None, 128, 0),
    "ML-KEM": ("kem", None, 192, 3),
    "ML-DSA": ("signature", None, 192, 3),
    "SLH-DSA": ("signature", None, 192, 3),
    "FN-DSA": ("signature", None, 128, 1),
    "HQC": ("kem", None, 128, 1),
    "XMSS": ("signature", None, 128, 3),
    "LMS/HSS": ("signature", None, 128, 3),
    "ECDSA": ("signature", None, 128, 0),
    "ECDH": ("key-agree", None, 128, 0),
    "EdDSA": ("signature", None, 128, 0),
    "X25519": ("key-agree", "255", 128, 0),
    "RSA": ("pke", None, 112, 0),
    "DSA": ("signature", None, 80, 0),
    "Diffie-Hellman": ("key-agree", None, 112, 0),
    "ElGamal": ("pke", None, 112, 0),
    "Elliptic curve": ("other", None, 128, 0),
    "MD5": ("hash", "128", 0, 0),
    "SHA-1": ("hash", "160", 0, 0),
    "DES": ("block-cipher", "56", 0, 0),
    "RC4": ("stream-cipher", None, 0, 0),
    "Blowfish": ("block-cipher", "64", 0, 0),
    "ECB mode": ("block-cipher", None, 0, 0),
    "RSA PKCS#1 v1.5 encryption": ("pke", None, 112, 0),
    "Legacy TLS/SSL": ("other", None, 0, 0),
    "AES-128": ("block-cipher", "128", 128, 1),
}

# PQC runtime version floors from NIST/upstream release milestones.
RUNTIME_FLOORS = (
    ("go", (1, 24), "Go 1.24+ ships crypto/mlkem and TLS X25519MLKEM768 support",
     re.compile(r"(?m)^\s*go\s+(\d+)\.(\d+)(?:\.\d+)?\b|golang:(\d+)\.(\d+)")),
    ("openssl", (3, 5), "OpenSSL 3.5+ ships native FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA)",
     re.compile(r"(?i)openssl[-=:\s/v]+(\d+)\.(\d+)(?:\.\d+)?")),
    ("openssh", (10, 0), "OpenSSH 10.0+ defaults to mlkem768x25519-sha256 hybrid key exchange",
     re.compile(r"(?i)openssh(?:[-_](?:server|client))?[-=:\s/v]+(\d+)\.(\d+)")),
    ("jdk", (24, 0), "JDK 24+ ships JEP 496 (ML-KEM) and JEP 497 (ML-DSA)",
     re.compile(r"(?i)(?:(?:eclipse-temurin|openjdk|amazoncorretto)[:\s/-]+|java\.version['\"\s:=<>]+|sourceCompatibility\s*=?\s*['\"]?)(\d+)(?:\.(\d+))?")),
)
LIBOQS_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(?:liboqs|oqs-provider|oqsprovider|py-liboqs)(?![A-Za-z0-9])")
RUNTIME_FILENAMES = frozenset({
    "dockerfile", "go.mod", "pyproject.toml", "package.json", "pom.xml",
    "build.gradle", "build.gradle.kts", ".tool-versions", "cargo.toml",
})
NON_PROD_DIRS = frozenset({
    "test", "tests", "__tests__", "spec", "specs", "fixture", "fixtures",
    "testdata", "test-data", "mock", "mocks", "__mocks__", "example", "examples",
    "sample", "samples", "demo", "demos", "doc", "docs", "documentation",
    "benchmark", "benchmarks", "e2e", "cypress", "playwright", "codefixes",
})
# AI-agent harness configuration holds natural-language instructions, not crypto code. The
# agent-config and skill-audit analyzers read these as data; scanning their prose for crypto
# misuse flagged phrases like "TLS verification disabled" in an auditor agent's own instructions.
AGENT_CONFIG_DIRS = frozenset({
    ".codex", ".claude", ".cursor", ".gemini", ".opencode", ".continue", ".windsurf",
    ".aider", ".roo", ".cline", ".kilocode", ".github-agents",
})
DOC_EXTENSIONS = frozenset({".md", ".markdown", ".rst", ".adoc", ".txt"})
# Translations, lockfiles, vendored and built output mention algorithm names without using them.
# In the first real-use study 141 of 161 "production" candidates were translated prose.
DATA_DIRS = frozenset({
    "i18n", "l10n", "locale", "locales", "lang", "langs", "translations", "vendor", "vendored",
    "third_party", "third-party", "thirdparty", "dist", "build", "out", "target", "coverage", "generated",
})
DATA_FILES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "uv.lock", "cargo.lock", "go.sum", "composer.lock", "gemfile.lock", "packages.lock.json", "flake.lock",
})
DATA_FILE_RE = re.compile(r"(?i)(?:\.min\.(?:js|css)|\.map|\.po|\.pot|\.xlf|\.arb|\.snap)$")
TEST_FILE_RE = re.compile(
    r"(?i)(?:^ test_|_test\.[a-z0-9]+$|\.(?:test|spec|stories|mock|fixture)\.[a-z0-9]+$|conftest\.py$)"
    .replace(" ", "")
)
COMMENT_SPLIT_RE = re.compile(r"(?:^\s*(?:#(?!!|include\b|define\b|pragma\b)|//|--\s|/\*|\*\s|<!--))|(?:\s+#\s|(?<!:)//)")


def classify_surface(rel_path):
    """Classify a relative repository path as 'production', 'test-or-doc' or 'generated-or-data'."""
    if not rel_path:
        return "production"
    p = Path(rel_path)
    parts_lower = {part.lower() for part in p.parts[:-1]}
    if parts_lower & DATA_DIRS or p.name.lower() in DATA_FILES or DATA_FILE_RE.search(p.name):
        return "generated-or-data"
    if parts_lower & NON_PROD_DIRS or parts_lower & AGENT_CONFIG_DIRS:
        return "test-or-doc"
    name_lower = p.name.lower()
    if TEST_FILE_RE.search(name_lower):
        return "test-or-doc"
    if p.suffix.lower() in DOC_EXTENSIONS and not _is_runtime_manifest(rel_path):
        # Plain prose/readme files are doc surfaces; keep .conf/.cfg/.env/.ini/.toml/.yaml as production.
        if name_lower in ("readme.txt", "license.txt", "notice.txt", "changelog.txt") or p.suffix.lower() != ".txt":
            return "test-or-doc"
    return "production"


def _code_portion(line):
    """Return the portion of a line before an obvious line comment marker."""
    m = COMMENT_SPLIT_RE.search(line)
    if m is None:
        return line
    return line[:m.start()]


def _is_runtime_manifest(rel_path):
    name = Path(rel_path).name.lower()
    return (name in RUNTIME_FILENAMES or name.startswith("dockerfile.")
            or (name.startswith("requirements") and name.endswith(".txt")))


def detect_runtime_signals(raw, path):
    """Identify declared runtime/library versions below standardized PQC support floors."""
    if not _is_runtime_manifest(path):
        return []
    signals, seen = [], set()
    for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE]
        if LIBOQS_RE.search(line) and ("liboqs", number) not in seen:
            seen.add(("liboqs", number))
            signals.append({
                "path": path, "line": number, "component": "liboqs",
                "status": "prototyping-only",
                "guidance": "liboqs describes itself as a prototyping library; use standardized FIPS 203/204/205 platform libraries in production.",
            })
        for component, floor, guidance, pattern in RUNTIME_FLOORS:
            match = pattern.search(line)
            if not match:
                continue
            groups = [g for g in match.groups() if g is not None]
            major = int(groups[0])
            minor = int(groups[1]) if len(groups) > 1 else 0
            # Avoid matching JDK 1.8 legacy notation as major 1 vs minor 8 -> normalize 1.8 to (8, 0)
            if component == "jdk" and major == 1 and minor > 0:
                major, minor = minor, 0
            if (major, minor) < floor and (component, major, minor, number) not in seen:
                seen.add((component, major, minor, number))
                signals.append({
                    "path": path, "line": number, "component": component,
                    "declared_version": f"{major}.{minor}" if component != "jdk" else str(major),
                    "minimum_pqc_version": f"{floor[0]}.{floor[1]}" if component != "jdk" else str(floor[0]),
                    "status": "below-pqc-floor",
                    "guidance": guidance,
                })
    return signals


# A security test that proves the server rejects `alg: none` or an unverified certificate names the unsafe
# setting on purpose. One pilot reported its own attack test (which expects 401) as misuse. A signal whose
# surrounding lines assert a rejection is kept aside as `negative_test_signals`, not reported as use.
NEGATIVE_TEST = re.compile(
    r"(?i)\b(?:assert\w*|expect\s*\(|pytest\.raises|assertRaises|to(?:Throw|Reject)\w*|rejects?|raises"
    r"|should\s+(?:fail|reject|deny)|status(?:_code)?\s*(?:==|===|!=|:)\s*40[13]|toBe\(\s*40[13]|==\s*40[13]"
    r"|deve(?:ria)?\s+(?:recusar|rejeitar|falhar|negar)|esperad[oa]\s*:?\s*40[13]|espera\s+40[13]|recusad[oa])"
    r"(?!\w)"  # whole words only: `rejectUnauthorized: false` is the unsafe setting itself, not a test
)
NEGATIVE_CHECKED = frozenset({"jwt-none-algorithm", "jwt-mixed-algorithms", "tls-verification-disabled"})
# Files this tool writes (exceptions, assessments, ledgers) quote algorithm names in reasons and findings.
OSA_ARTIFACT = re.compile(rb'"schema"\s*:\s*"open-security-agent/')


def _split_negative_tests(misuse, lines):
    kept, negative = [], []
    for row in misuse:
        number = row.get("line")
        if row.get("signal") in NEGATIVE_CHECKED and number:
            window = "\n".join(lines[max(0, number - 8):number + 10])
            if NEGATIVE_TEST.search(window):
                negative.append(dict(row, context="negative-test"))
                continue
        kept.append(row)
    return kept, negative


def inventory(raw, name=None, *, ignore_comments=False):
    if len(raw) > MAX_BYTES:
        raise ValueError("Cryptographic inventory accepts one text file of at most 512 KiB")
    if b"\x00" in raw:
        raise ValueError("Cryptographic inventory accepts text files; this input is binary")
    path = None
    if name is not None:
        path = finding.relative_location(name)
        if path is None:
            raise ValueError("Use a supported relative source path")
    surface = classify_surface(path)
    candidates, truncated = [], False
    text = raw.decode("utf-8", "replace")
    misuse = crypto_misuse.key_material(text)
    required = {label: why for label, pattern, why in PROTOCOL_REQUIRED if pattern.search(text)}
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE]
            truncated = True
        code_only = _code_portion(line)
        if CIPHER_LIST.search(line):
            line = CIPHER_EXCLUSION.sub(lambda match: " " * len(match[0]), line)
            code_only = CIPHER_EXCLUSION.sub(lambda match: " " * len(match[0]), code_only)
        if len(misuse) < MAX_CANDIDATES:
            misuse.extend(crypto_misuse.line_signals(number, code_only))
        target_line = code_only if ignore_comments else line
        if not target_line.strip():
            continue
        seen = set()
        for kind, label, pattern in COMPILED:
            if pattern.search(target_line) is None:
                continue
            in_code = pattern.search(code_only) is not None
            # Consume the span so a shorter name inside it is not reported again.
            target_line = pattern.sub(lambda match: " " * len(match[0]), target_line)
            code_only = pattern.sub(lambda match: " " * len(match[0]), code_only)
            if label not in seen:
                seen.add(label)
                row = {"line": number, "algorithm": label, "class": kind, "in_comment": not in_code}
                reason = required.get(label)
                if reason:
                    row["protocol_required"] = reason
                candidates.append(row)
        if len(candidates) > MAX_CANDIDATES:
            raise ValueError("Too many candidates; scan a smaller file")
    misuse, negative_tests = _split_negative_tests(misuse, text.splitlines())
    classes = {kind: sum(row["class"] == kind for row in candidates) for kind in NOTES}
    algorithms = {}
    for row in candidates:
        algorithms[row["algorithm"]] = algorithms.get(row["algorithm"], 0) + 1
    result = {
        "schema": SCHEMA, "path": path, "surface": surface,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "state": "needs-review", "candidates": candidates,
        "by_class": {kind: count for kind, count in classes.items() if count},
        "by_algorithm": dict(sorted(algorithms.items())),
        "class_notes": {kind: NOTES[kind] for kind, count in classes.items() if count},
        "misuse_signals": sorted(misuse, key=lambda row: row["line"]),
        "negative_test_signals": negative_tests,
        "long_lines_truncated": truncated,
        "basis": "Identifier matches in one file. A match is not proof of use, and no match is not "
                 "proof of absence: libraries, configuration defaults and negotiated protocols are not inspected.",
    }
    if path is not None:
        runtime = detect_runtime_signals(raw, path)
        if runtime:
            result["runtime_signals"] = runtime
    return result


def inventory_directory(scope, *, max_files=None, production_only=False, ignore_comments=False):
    """Scan bounded text files inside a declared directory without following symbolic links."""
    max_files = limits.source_files(max_files)
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    if production_only:
        ignore_comments = True

    skipped = {
        "binary": 0, "too-large": 0, "unreadable": 0, "symlink": 0,
        "unsupported-path": 0, "test-or-doc": 0, "generated-or-data": 0, "limit-reached": 0,
    }
    files_scanned = 0
    total_candidates = 0
    candidates_truncated = False
    file_reports = []
    runtime_signals = []
    manifest_entries = []
    by_class = {}
    by_algorithm = {}
    prod_by_class = {}
    misuse_by_signal = {}
    prod_candidates = 0
    prod_files = 0

    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        kept = []
        for dirname in sorted(dirnames):
            candidate_dir = current_path / dirname
            if dirname in SKIP_DIRS:
                continue
            if is_link(candidate_dir):
                skipped["symlink"] += 1
                continue
            if production_only and dirname.lower() in NON_PROD_DIRS:
                skipped["test-or-doc"] += 1
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            file_path = current_path / filename
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            if file_path.suffix.lower() in BINARY_EXTENSIONS:
                skipped["binary"] += 1
                continue
            if filename.lower() in IGNORE_FILES:
                skipped["ignore-list"] = skipped.get("ignore-list", 0) + 1
                continue
            rel = file_path.relative_to(root).as_posix()
            safe_rel = finding.relative_location(rel)
            if safe_rel is None:
                skipped["unsupported-path"] += 1
                continue
            surface = classify_surface(safe_rel)
            if production_only and surface != "production":
                skipped[surface] += 1
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if file_path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, safe_rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["unreadable"] += 1
                continue
            if b"\x00" in raw:
                skipped["binary"] += 1
                continue
            if OSA_ARTIFACT.search(raw[:4096]):
                skipped["osa-artifact"] = skipped.get("osa-artifact", 0) + 1
                continue

            files_scanned += 1
            report = inventory(raw, safe_rel, ignore_comments=ignore_comments)
            manifest_entries.append(f"{safe_rel}:{report['source_sha256']}")
            runtime_signals.extend(report.get("runtime_signals", []))
            signals = report["misuse_signals"] if surface == "production" else []
            for row in signals:
                if "signal" in row:
                    misuse_by_signal[row["signal"]] = misuse_by_signal.get(row["signal"], 0) + 1
            if not report["candidates"] and not signals:
                continue
            total_candidates += len(report["candidates"])
            if total_candidates > MAX_TOTAL_CANDIDATES:
                # Counts stay exact; only the per-candidate rows of later files are left out, and the run says so.
                candidates_truncated = True
            for kind, count in report["by_class"].items():
                by_class[kind] = by_class.get(kind, 0) + count
            for alg, count in report["by_algorithm"].items():
                by_algorithm[alg] = by_algorithm.get(alg, 0) + count
            if surface == "production":
                non_comment = [c for c in report["candidates"] if not c.get("in_comment")]
                if non_comment:
                    prod_files += 1
                    prod_candidates += len(non_comment)
                    for c in non_comment:
                        prod_by_class[c["class"]] = prod_by_class.get(c["class"], 0) + 1
            file_reports.append({
                "path": safe_rel,
                "surface": surface,
                "misuse_signals": signals,
                "source_sha256": report["source_sha256"],
                "by_class": report["by_class"],
                "candidates": [] if total_candidates > MAX_TOTAL_CANDIDATES else report["candidates"],
            })

    manifest_hash = hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest()
    limits_reached = ([limits.files_label(max_files)] if skipped["limit-reached"] else []) + (
        [f"candidate-rows>{MAX_TOTAL_CANDIDATES}"] if candidates_truncated else [])
    return {
        "schema": DIR_SCHEMA,
        "manifest_sha256": manifest_hash,
        "state": "needs-review",
        # False when the file limit stopped the walk: the inventory then covers only part of the scope.
        "complete": not limits_reached,
        "limits_reached": limits_reached,
        "production_only": production_only,
        "ignore_comments": ignore_comments,
        "files_scanned": files_scanned,
        "files_with_candidates": len(file_reports),
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "by_class": {k: by_class[k] for k in NOTES if k in by_class},
        "by_algorithm": dict(sorted(by_algorithm.items())),
        "production_summary": {
            "files_with_candidates": prod_files,
            "candidates": prod_candidates,
            "by_class": {k: prod_by_class[k] for k in NOTES if k in prod_by_class},
        },
        "class_notes": {k: NOTES[k] for k in NOTES if k in by_class},
        "runtime_signals": runtime_signals,
        # Counted on production files only. Each one is a specific weakness to confirm, not a name match.
        "misuse_summary": dict(sorted(misuse_by_signal.items())),
        "misuse_notes": {name: crypto_misuse.NOTES[name] for name in sorted(misuse_by_signal)},
        "files": file_reports,
        "basis": "Identifier matches across bounded text files in the declared directory. "
                 "A match is not proof of use, and skipped/unscanned files or runtime defaults require separate evidence.",
    }


def _extract_occurrences(report):
    schema = report.get("schema")
    if schema == SCHEMA:
        path = report.get("path") or "<inline>"
        digest = report.get("source_sha256")
        return [(path, digest, row["line"], row["algorithm"], row["class"])
                for row in report.get("candidates", [])]
    if schema == DIR_SCHEMA:
        rows = []
        for entry in report.get("files", []):
            path, digest = entry["path"], entry["source_sha256"]
            for row in entry.get("candidates", []):
                rows.append((path, digest, row["line"], row["algorithm"], row["class"]))
        return rows
    raise ValueError("Expected crypto-inventory@1 or crypto-inventory-directory@1 report")


def to_cbom(report):
    """Export a crypto-inventory report as CycloneDX 1.7 CBOM JSON without echoing source code."""
    occurrences = _extract_occurrences(report)
    grouped = {}
    for path, digest, line, algorithm, kind in occurrences:
        bucket = grouped.setdefault((algorithm, kind), {"occurrences": [], "digests": set()})
        bucket["occurrences"].append({"location": path, "line": line})
        if digest:
            bucket["digests"].add(digest)

    components = []
    for (algorithm, kind), info in sorted(grouped.items()):
        primitive, param_set, classical_bits, nist_level = CBOM_META.get(algorithm, ("other", None, 0, 0))
        alg_props = {
            "primitive": primitive,
            "classicalSecurityLevel": classical_bits,
            "nistQuantumSecurityLevel": nist_level,
        }
        if param_set is not None:
            alg_props["parameterSetIdentifier"] = param_set
        bom_ref = f"crypto:{kind}:{algorithm.lower().replace(' ', '-').replace('/', '-')}"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": algorithm,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": alg_props,
            },
            "evidence": {
                "occurrences": info["occurrences"],
            },
            "properties": [
                {"name": "open-security-agent:class", "value": kind},
                {"name": "open-security-agent:review-state", "value": "needs-review"},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "open-security-agent",
                    "description": "Local cryptographic inventory candidate exporter (review required).",
                }],
            },
            "properties": [
                {"name": "open-security-agent:source-schema", "value": report["schema"]},
                {"name": "open-security-agent:source-digest",
                 "value": report.get("manifest_sha256") or report.get("source_sha256") or ""},
                {"name": "open-security-agent:complete",
                 "value": "false" if report.get("complete") is False else "true"},
            ],
        },
        "components": components,
    }


def compare_inventories(before, after):
    """Compare two crypto-inventory reports to detect newly introduced or removed algorithms."""
    before_occ = _extract_occurrences(before)
    after_occ = _extract_occurrences(after)

    def summarize(rows):
        counts = {}
        for path, _digest, _line, algorithm, kind in rows:
            key = (path, algorithm, kind)
            counts[key] = counts.get(key, 0) + 1
        return counts

    b_map = summarize(before_occ)
    a_map = summarize(after_occ)
    all_keys = sorted(set(b_map) | set(a_map))

    introduced = []
    removed = []
    for path, algorithm, kind in all_keys:
        b_count = b_map.get((path, algorithm, kind), 0)
        a_count = a_map.get((path, algorithm, kind), 0)
        if a_count > b_count:
            introduced.append({
                "path": path, "algorithm": algorithm, "class": kind,
                "before_count": b_count, "after_count": a_count, "delta": a_count - b_count,
            })
        elif b_count > a_count:
            removed.append({
                "path": path, "algorithm": algorithm, "class": kind,
                "before_count": b_count, "after_count": a_count, "delta": b_count - a_count,
            })

    regression_classes = {"classically-weak", "quantum-vulnerable", "pre-standard-post-quantum"}
    pqc_classes = {"post-quantum", "hybrid-key-exchange", "hybrid-signature"}
    regressions = [row for row in introduced if row["class"] in regression_classes]
    pqc_adopted = [row for row in introduced if row["class"] in pqc_classes]
    vulnerable_removed = [row for row in removed if row["class"] in regression_classes]

    if regressions:
        verdict = "regression"
    elif pqc_adopted or vulnerable_removed:
        verdict = "progress"
    else:
        verdict = "unchanged"

    return {
        "schema": DIFF_SCHEMA,
        "before_digest": before.get("manifest_sha256") or before.get("source_sha256"),
        "after_digest": after.get("manifest_sha256") or after.get("source_sha256"),
        "verdict": verdict,
        "regressions": regressions,
        "pqc_adopted": pqc_adopted,
        "vulnerable_removed": vulnerable_removed,
        "introduced": introduced,
        "removed": removed,
        "basis": "Candidate-level comparison between two inventories. Removal of an identifier does not by itself "
                 "prove that runtime protocol negotiation or stored data migration succeeded.",
    }
