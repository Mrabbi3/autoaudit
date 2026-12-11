"""Read-only, sandboxed view of a repository for agents (list, read, grep).

Agents never get a shell. Every path is resolved inside the repo root, so a
malicious repo cannot steer an agent into reading files outside it.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".next", ".nuxt", "out", "target", "__pycache__",
    ".venv", "venv", "env", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", ".gradle",
    ".idea", ".vscode", "bower_components", "Pods", ".terraform", ".cache", "site-packages", ".turbo",
}
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z",
    ".jar", ".war", ".class", ".so", ".dylib", ".dll", ".exe", ".bin", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".mp3", ".mp4", ".mov", ".wav", ".avi", ".pyc", ".o", ".a", ".lib", ".db", ".sqlite", ".parquet",
    ".npy", ".pt", ".onnx", ".h5", ".pkl", ".svgz", ".psd", ".ai", ".sketch", ".fig", ".heic", ".ipynb_checkpoints",
}
LOCK_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock"}
MAX_FILE_BYTES = 1_500_000


class RepoFS:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self._files: list[str] | None = None

    # -- paths -------------------------------------------------------------
    def resolve(self, rel: str) -> Path:
        rel = (rel or ".").strip().lstrip("/")
        p = (self.root / rel).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError(f"path outside repository: {rel}")
        return p

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    def files(self) -> list[str]:
        """All text-ish source files (relative paths), vendored/binary/lock files skipped."""
        if self._files is None:
            out = []
            for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info"))
                for fn in sorted(filenames):
                    p = Path(dirpath) / fn
                    if p.is_symlink() or p.suffix.lower() in BINARY_EXT or fn in LOCK_FILES:
                        continue
                    try:
                        if p.stat().st_size > MAX_FILE_BYTES:
                            continue
                    except OSError:
                        continue
                    out.append(self.rel(p))
            self._files = out
        return self._files

    def read_text(self, rel: str) -> str:
        p = self.resolve(rel)
        data = p.read_bytes()[:MAX_FILE_BYTES]
        if b"\x00" in data[:4096]:
            raise ValueError(f"{rel} looks binary")
        return data.decode("utf-8", errors="replace")

    # -- agent tools ---------------------------------------------------------
    def list_files(self, path: str = ".", max_entries: int = 400) -> str:
        base = self.resolve(path)
        prefix = "" if base == self.root else self.rel(base) + "/"
        items = [f for f in self.files() if f.startswith(prefix)]
        if not items:
            return f"(no files under {path})"
        lines = []
        for f in items[:max_entries]:
            try:
                size = (self.root / f).stat().st_size
            except OSError:
                size = 0
            lines.append(f"{f}  ({size} B)")
        more = len(items) - max_entries
        if more > 0:
            lines.append(f"... {more} more files (list a subdirectory)")
        return "\n".join(lines)

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None, max_lines: int = 500) -> str:
        text = self.read_text(path)
        lines = text.splitlines()
        start = max(1, int(start_line or 1))
        end = int(end_line) if end_line else start + max_lines - 1
        end = min(end, start + max_lines - 1, len(lines))
        if start > len(lines):
            return f"{path} has only {len(lines)} lines"
        body = "\n".join(f"{i:5d}| {lines[i - 1]}" for i in range(start, end + 1))
        tail = f"\n... ({len(lines) - end} more lines; read with start_line={end + 1})" if end < len(lines) else ""
        return f"# {path} (lines {start}-{end} of {len(lines)})\n{body}{tail}"

    def grep(self, pattern: str, path: str = ".", glob: str | None = None, max_results: int = 120, ignore_case: bool = False) -> str:
        try:
            rx = re.compile(pattern, re.I if ignore_case else 0)
        except re.error as e:
            raise ValueError(f"bad regex: {e}")
        base = self.resolve(path)
        out: list[str] = []
        if base.is_file():
            candidates = [self.rel(base)]
        else:
            prefix = "" if base == self.root else self.rel(base) + "/"
            candidates = [f for f in self.files() if f.startswith(prefix)]
        if glob:
            candidates = [f for f in candidates if fnmatch.fnmatch(f, glob) or fnmatch.fnmatch(os.path.basename(f), glob)]
        total = 0
        for f in candidates:
            try:
                text = self.read_text(f)
            except (ValueError, OSError):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    total += 1
                    if len(out) < max_results:
                        out.append(f"{f}:{i}: {line.strip()[:240]}")
        if not out:
            return "(no matches)"
        if total > len(out):
            out.append(f"... {total - len(out)} more matches (narrow the pattern or path)")
        return "\n".join(out)

    def snippet(self, path: str, line: int, context: int = 12) -> str:
        try:
            return self.read_file(path, max(1, line - context), line + context)
        except (ValueError, OSError) as e:
            return f"(could not read {path}: {e})"
