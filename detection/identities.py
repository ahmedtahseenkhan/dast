"""The other signed-in identities the access-control checks compare with the scan's.

Built by the scan runner from its personas (scanner/personas.py), each with its own
engine and session. Read by the IDOR/BOLA check (every identity that does not share the
main account's data) and the vertical privilege-escalation check (``lower`` ones).
"""

from __future__ import annotations

from dataclasses import dataclass

from scanner.personas import LOWER, PEER, SECOND_IDENTITY
from scanner.transport import Prober

__all__ = ["LOWER", "PEER", "SECOND_IDENTITY", "Identity", "joined"]


@dataclass(frozen=True)
class Identity:
    label: str
    level: str
    prober: Prober
    #: May see the main account's data (a teammate): IDOR does not ask it for objects.
    shares_data: bool = False


def joined(labels: list[str]) -> str:
    """ "member", "member and guest", "member, guest and auditor"."""
    if len(labels) <= 1:
        return "".join(labels)
    return f"{', '.join(labels[:-1])} and {labels[-1]}"
