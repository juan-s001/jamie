"""Content-addressed local artifact store with strict SHA-256 verification and 0700/0600 permissions."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class ArtifactIntegrityError(RuntimeError):
    """Raised when a stored artifact fails SHA-256 integrity verification."""


class ArtifactStore:
    """Stores raw tool outputs, PoC traces, and diffs addressed by SHA-256 digest."""

    def __init__(self, mission_dir: Path) -> None:
        self._root = (mission_dir / "artifacts").resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self._chmod_best_effort(self._root, 0o700)

    @property
    def root(self) -> Path:
        return self._root

    @staticmethod
    def _chmod_best_effort(path: Path, mode: int) -> None:
        if os.name == "posix":
            os.chmod(path, mode)

    def _validated_path(self, digest: str) -> Path:
        if not _SHA256_RE.match(digest):
            raise ValueError(f"Invalid artifact SHA-256 digest: {digest!r}")
        candidate = (self._root / digest).resolve()
        if candidate.parent != self._root:
            raise ValueError(f"Artifact path escapes store root: {digest!r}")
        return candidate

    def put_bytes(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        target = self._validated_path(digest)
        if not target.exists():
            tmp_path = self._root / f".tmp-{digest}-{os.getpid()}"
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            fd = os.open(tmp_path, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            os.replace(tmp_path, target)
            self._chmod_best_effort(target, 0o600)
        return digest

    def put_text(self, text: str) -> str:
        return self.put_bytes(text.encode("utf-8"))

    def get_bytes(self, digest: str) -> bytes:
        target = self._validated_path(digest)
        data = target.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise ArtifactIntegrityError(
                f"Artifact {digest} failed integrity check (actual {actual})"
            )
        return data

    def get_text(self, digest: str) -> str:
        return self.get_bytes(digest).decode("utf-8")

    def exists(self, digest: str) -> bool:
        try:
            return self._validated_path(digest).is_file()
        except ValueError:
            return False
