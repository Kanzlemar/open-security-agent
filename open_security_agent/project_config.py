"""Read `.osa.toml`, the owner's declarations about a project the analyzers cannot work out alone.

    [route-audit]
    guards = ["requireOwner", "denyUnlessAdmin"]        # authorization helpers

    [stack]
    libraries = ["mongoose", "acme-odm=document-db"]    # data libraries, with a family for in-house ones

    [context]
    local_development = ["docker-compose.yml", "docker/dev/**"]   # files that never deploy

The file sits at the scope root. A missing, unreadable or malformed file declares nothing: it never
fails a run and never widens what is read. Every declaration that changes a result is echoed in the
analyzer output, so a reader can see what the owner stated and what the tool observed.
"""
import fnmatch
import re
from pathlib import Path

from .inputs import is_link

NAME = ".osa.toml"
MAX_BYTES = 64 * 1024
MAX_ITEMS = 200


def load(root):
    """The parsed `.osa.toml` at `root`, or {} when there is none to read."""
    config = Path(root) / NAME
    try:
        if not config.is_file() or is_link(config) or config.stat().st_size > MAX_BYTES:
            return {}
        import tomllib
        data = tomllib.loads(config.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def strings(data, table, key):
    """`[table] key = [...]` as a list of non-empty strings; anything else is ignored."""
    section = data.get(table) if isinstance(data, dict) else None
    values = section.get(key) if isinstance(section, dict) else None
    if not isinstance(values, list):
        return []
    return [str(v).strip() for v in values[:MAX_ITEMS] if isinstance(v, str) and v.strip()]


def split_names(items):
    """Flatten repeated `--flag a,b --flag c` values into ['a', 'b', 'c'], keeping order, dropping repeats."""
    names = [n.strip() for item in items or () for n in str(item).split(",") if n.strip()]
    return list(dict.fromkeys(names))


GLOB = re.compile(r"[A-Za-z0-9_.*?\[\]/@+ -]+")


def path_globs(items):
    """Repository-relative globs only: no absolute path, no `..`, no backslash."""
    kept = []
    for item in split_names(items):
        clean = item.strip("/")
        if clean and GLOB.fullmatch(clean) and ".." not in clean.split("/"):
            kept.append(clean)
    return kept


def matches(rel, globs):
    """The glob that covers `rel`, or None. `dir/**` covers everything under `dir`; a bare name matches at any depth."""
    for glob in globs:
        if fnmatch.fnmatchcase(rel, glob) or ("/" not in glob and fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], glob)):
            return glob
        if glob.endswith("/**") and (rel == glob[:-3] or rel.startswith(glob[:-2])):
            return glob
    return None
