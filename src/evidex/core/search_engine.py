"""Text and log search helper for EVIDEX case directories."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEFAULT_TEXT_EXTENSIONS: tuple[str, ...] = (
    ".txt",
    ".log",
    ".csv",
    ".json",
    ".xml",
    ".html",
    ".md",
    ".conf",
    ".ini",
    ".py",
    ".sh",
)

IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".venv",
        "venv",
        ".git",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "node_modules",
    }
)


@dataclass(frozen=True)
class SearchHit:
    """A single line match found during a forensic text search."""

    file_path: str
    line_number: int
    snippet: str


def _is_ignored_path(path: Path, root: Path) -> bool:
    """Return True if any path component relative to root is an ignored directory."""
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts
    for part in rel_parts[:-1]:
        if part in IGNORED_DIR_NAMES or part.endswith(".egg-info"):
            return True
    return False


def search_directory_text(
    root_dir: Path,
    query: str,
    case_sensitive: bool = False,
    max_file_bytes: int = 5 * 1024 * 1024,
) -> list[SearchHit]:
    """Search text/log files under root_dir for a query string."""
    resolved = root_dir.expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Search directory not found: {resolved}")

    needle = query if case_sensitive else query.lower()
    if not needle:
        return []

    hits: list[SearchHit] = []
    for path in sorted(resolved.rglob("*")):
        if not path.is_file() or _is_ignored_path(path, resolved):
            continue
        if path.suffix.lower() not in DEFAULT_TEXT_EXTENSIONS:
            continue
        if path.stat().st_size > max_file_bytes:
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for lineno, line in enumerate(content.splitlines(), start=1):
            haystack = line if case_sensitive else line.lower()
            if needle in haystack:
                hits.append(
                    SearchHit(
                        file_path=str(path),
                        line_number=lineno,
                        snippet=line.strip()[:160],
                    )
                )

    return hits