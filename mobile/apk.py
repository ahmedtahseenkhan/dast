"""APK intake — open an Android package and expose its entries and printable strings.

An APK is a ZIP. This wrapper validates it looks like an Android package (an
``AndroidManifest.xml`` entry), lets callers iterate entries, and extracts printable
strings from any entry (``classes*.dex``, resources, assets) the way the ``strings``
tool would — which is what the secret / pattern scanners consume.

Defensive by design: a corrupt or hostile archive yields :class:`ApkError` or is
skipped entry-by-entry, never a crash. Entry sizes are capped so a zip bomb cannot
exhaust memory.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterator
from pathlib import Path

_MAX_ENTRY_BYTES = 64 * 1024 * 1024  # per-entry read cap (zip-bomb guard)
_MIN_STRING_LEN = 5
_PRINTABLE = re.compile(rb"[\x20-\x7e]{%d,}" % _MIN_STRING_LEN)


class ApkError(Exception):
    """The file is not a readable APK."""


class Apk:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        try:
            self._zip = zipfile.ZipFile(self.path)
        except (zipfile.BadZipFile, OSError) as exc:
            raise ApkError(f"not a readable zip/APK: {exc}") from exc
        if "AndroidManifest.xml" not in self._zip.namelist():
            self._zip.close()
            raise ApkError("no AndroidManifest.xml — not an Android APK")

    def __enter__(self) -> Apk:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._zip.close()

    def names(self) -> list[str]:
        return self._zip.namelist()

    def read(self, name: str) -> bytes:
        info = self._zip.getinfo(name)
        if info.file_size > _MAX_ENTRY_BYTES:
            with self._zip.open(name) as fh:
                return fh.read(_MAX_ENTRY_BYTES)
        return self._zip.read(name)

    def entries(self) -> Iterator[tuple[str, bytes]]:
        """Yield ``(name, data)`` for every non-directory entry, skipping unreadable ones."""
        for name in self._zip.namelist():
            if name.endswith("/"):
                continue
            try:
                yield name, self.read(name)
            except (zipfile.BadZipFile, OSError, RuntimeError):
                continue  # skip a corrupt/encrypted entry, keep scanning

    def iter_strings(self, name: str, data: bytes) -> Iterator[str]:
        """Printable ASCII runs in ``data`` (>= 5 chars), like the ``strings`` tool."""
        for m in _PRINTABLE.finditer(data):
            yield m.group().decode("ascii", "replace")

    @property
    def dex_names(self) -> list[str]:
        return [n for n in self._zip.namelist() if n.endswith(".dex")]
