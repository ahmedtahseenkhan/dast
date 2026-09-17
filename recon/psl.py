"""Public Suffix List — registrable ("apex") domain resolution.

Splitting a hostname on dots and taking the last two labels is wrong for every
country-code second-level suffix: ``easypaisa.com.pk`` becomes ``com.pk`` and the
"organisation label" becomes ``com``. Every derived probe (bucket names, SPF/DMARC
lookups) is then aimed at a domain the target does not own — a false finding raised
against the wrong organisation, at whatever severity the probe carries.

This module answers "what is the registrable domain of this host?" using Mozilla's
Public Suffix List, vendored at ``recon/data/public_suffix_list.dat`` so resolution
is offline and deterministic. Rules follow the PSL algorithm:

* an exact rule (``com.pk``) matches that suffix;
* a wildcard rule (``*.ck``) matches any single label under it;
* an exception rule (``!www.ck``) overrides a wildcard for that name;
* the longest matching rule wins; a host with no matching rule uses the implicit
  ``*`` rule (its last label is the public suffix).

The registrable domain is the public suffix plus one more label. A host that *is* a
public suffix, an IP literal, or a single label has no registrable domain and
yields ``""`` — callers must treat that as "nothing to derive from".

Refresh the vendored list with::

    curl -sS https://publicsuffix.org/list/public_suffix_list.dat \
        -o recon/data/public_suffix_list.dat
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path

_DATA_PATH = Path(__file__).with_name("data") / "public_suffix_list.dat"


@lru_cache(maxsize=1)
def _rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """(exact, wildcard-parents, exceptions) from the vendored list; ICANN and
    private sections both count (``foo.github.io`` is its own registrable domain)."""
    exact: set[str] = set()
    wildcard: set[str] = set()
    exception: set[str] = set()
    try:
        text = _DATA_PATH.read_text(encoding="utf-8")
    except OSError:
        return frozenset(), frozenset(), frozenset()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        line = line.split()[0].lower()
        if line.startswith("!"):
            exception.add(line[1:])
        elif line.startswith("*."):
            wildcard.add(line[2:])
        else:
            exact.add(line)
    return frozenset(exact), frozenset(wildcard), frozenset(exception)


def _normalise(host: str) -> list[str]:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        return []
    try:
        ipaddress.ip_address(host)
        return []  # an IP literal has no domain labels
    except ValueError:
        pass
    labels = host.split(".")
    if any(not lbl for lbl in labels):
        return []
    return labels


def public_suffix(host: str) -> str:
    """The public suffix of ``host`` per the PSL, or ``""`` for IPs / empty input."""
    labels = _normalise(host)
    if not labels:
        return ""
    exact, wildcard, exception = _rules()
    # Longest match wins; walk suffixes from longest to shortest.
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in exception:
            # An exception rule makes *this* name registrable: its suffix is the parent.
            return ".".join(labels[i + 1 :])
        if candidate in exact:
            return candidate
        parent = ".".join(labels[i + 1 :])
        if parent and parent in wildcard:
            return candidate
    return labels[-1]  # implicit "*" rule


def registrable_domain(host: str) -> str:
    """The registrable (apex) domain — public suffix plus one label — or ``""`` when
    the host is itself a public suffix, a bare label, or an IP literal."""
    labels = _normalise(host)
    if not labels:
        return ""
    suffix = public_suffix(host)
    suffix_len = len(suffix.split(".")) if suffix else 0
    if len(labels) <= suffix_len:
        return ""
    return ".".join(labels[-(suffix_len + 1) :])


def organisation_label(host: str) -> str:
    """The label an organisation actually chose (``easypaisa`` for
    ``www.easypaisa.com.pk``), or ``""`` if there is no registrable domain."""
    apex = registrable_domain(host)
    return apex.split(".")[0] if apex else ""


__all__ = ["organisation_label", "public_suffix", "registrable_domain"]
