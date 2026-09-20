"""IPA intake — open an iOS package and expose its entries and printable strings.

An IPA is a ZIP whose app bundle lives under ``Payload/<Name>.app/``. This wrapper
mirrors :class:`mobile.apk.Apk`: it validates the archive looks like an iOS package
(a ``Payload/*.app/Info.plist`` entry), lets callers iterate entries, and extracts
printable strings from any entry — the Mach-O binary, plists, assets — the way the
``strings`` tool would, which is what the secret / endpoint scanners consume.

Defensive by design: a corrupt or hostile archive yields :class:`IpaError` or is
skipped entry-by-entry, never a crash. Entry sizes are capped so a zip bomb cannot
exhaust memory (the same guard as the APK reader).
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterator
from pathlib import Path

_MAX_ENTRY_BYTES = 64 * 1024 * 1024  # per-entry read cap (zip-bomb guard)
_MIN_STRING_LEN = 5
_PRINTABLE = re.compile(rb"[\x20-\x7e]{%d,}" % _MIN_STRING_LEN)

# Top-level app bundle Info.plist: Payload/<Name>.app/Info.plist (not a nested framework).
_INFO_PLIST_RE = re.compile(r"^Payload/[^/]+\.app/Info\.plist$")
_APP_DIR_RE = re.compile(r"^(Payload/[^/]+\.app)/")


class IpaError(Exception):
    """The file is not a readable IPA."""


class Ipa:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        try:
            self._zip = zipfile.ZipFile(self.path)
        except (zipfile.BadZipFile, OSError) as exc:
            raise IpaError(f"not a readable zip/IPA: {exc}") from exc
        names = self._zip.namelist()
        info_plists = sorted((n for n in names if _INFO_PLIST_RE.match(n)), key=len)
        if not info_plists:
            self._zip.close()
            raise IpaError("no Payload/*.app/Info.plist — not an iOS IPA")
        self._info_plist_name = info_plists[0]

    def __enter__(self) -> Ipa:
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
    def info_plist_name(self) -> str:
        """The archive path of the app bundle's top-level ``Info.plist``."""
        return self._info_plist_name

    @property
    def app_dir(self) -> str:
        """The app bundle directory, e.g. ``Payload/MyApp.app``."""
        m = _APP_DIR_RE.match(self._info_plist_name)
        return m.group(1) if m else "Payload"

    @property
    def mobileprovision_names(self) -> list[str]:
        return [n for n in self._zip.namelist() if n.endswith(".mobileprovision")]
