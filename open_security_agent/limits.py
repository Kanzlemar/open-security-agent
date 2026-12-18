"""File limits shared by the analyzers that read application source.

A limit keeps a run bounded; it must not decide how big a project may be. The first limits stopped
at 3,000 files and refused a larger value, so a reviewer with 5,000 files in each half of a system
had to run the tool in blocks. The default now covers a large monolith in one run, the caller may
raise it to the ceiling, and a run that still stops says how many files it left unread and which
flag reads them.
"""
SOURCE_FILES = 50_000
SOURCE_FILES_CEILING = 1_000_000


def source_files(value=None):
    """Validate a --max-files value for a source analyzer; None means the default."""
    if value is None:
        return SOURCE_FILES
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= SOURCE_FILES_CEILING):
        raise ValueError(f"max_files must be between 1 and {SOURCE_FILES_CEILING}")
    return value


def files_label(max_files):
    return f"files>{max_files}"


def hint(report, flag="--max-files"):
    """One line for the terminal when a file limit stopped an analyzer, or None."""
    unread = (report.get("files_skipped") or {}).get("limit-reached")
    if not unread:
        return None
    return (f"Read {report.get('files_scanned')} files and left {unread} unread. Rerun with {flag} "
            f"{(report.get('files_scanned') or 0) + unread} (ceiling {SOURCE_FILES_CEILING}) to cover the whole scope.")
