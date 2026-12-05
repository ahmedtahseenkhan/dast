"""Personas: the other accounts a scan tests access control with.

The scan signs in as its main account, crawls as it and finds that account's objects
and pages. Each persona is another account with a label ("member", "guest") and a
level relative to the main account:

  * ``peer`` — another user at the same level. Asked for the main account's objects
    (IDOR/BOLA): reading one is horizontal escalation.
  * ``lower`` — an account with less privilege. Asked for the main account's objects
    too, and for the pages the app offers the main account and not this one
    (vertical privilege escalation).

An account that may legitimately see the main account's data (a teammate in the same
workspace) is marked ``shares_data``: it is never asked for the main account's objects,
since reading them is its job; a lower one is still asked for the admin pages.

So the main account should be the most privileged one. A persona signs in with a form
login (or a session cookie, as the main login can) or sends fixed headers (a bearer
token). The older single ``secondary_login`` is the persona ``second identity`` at
level ``lower``, so its scans and finding titles are unchanged.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from scanner.http_engine import FormLoginConfig

LOWER = "lower"
PEER = "peer"
LEVELS = (LOWER, PEER)
#: The command line's word for a lower account that shares the main account's data.
TEAM = "team"
#: Each persona adds its own sign-in and two requests per tested object.
MAX_PERSONAS = 5
#: The label the older single second account carries.
SECOND_IDENTITY = "second identity"


@dataclass
class Persona:
    label: str
    level: str = LOWER
    login: FormLoginConfig | None = None
    headers: dict[str, str] | None = None
    #: May see the main account's data (a teammate): never asked for its objects.
    shares_data: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"label": self.label, "level": self.level,
                "login": asdict(self.login) if self.login is not None else None,
                "headers": dict(self.headers) if self.headers else None,
                "shares_data": self.shares_data}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Persona:
        login = raw.get("login")
        return cls(label=str(raw.get("label") or SECOND_IDENTITY),
                   level=raw.get("level") if raw.get("level") in LEVELS else LOWER,
                   login=FormLoginConfig(**login) if login else None,
                   headers=dict(raw["headers"]) if raw.get("headers") else None,
                   shares_data=bool(raw.get("shares_data")))

    def summary(self) -> dict[str, Any]:
        """What may be shown about it: never a password, cookie or token."""
        return {"label": self.label, "level": self.level, "shares_data": self.shares_data,
                "kind": "login" if self.login is not None else "headers",
                "username": (self.login.username or None) if self.login is not None else None,
                "header_names": sorted(self.headers) if self.headers else []}


def scan_personas(secondary_login: FormLoginConfig | None,
                  personas: list[Persona] | None) -> list[Persona]:
    """Every extra account a scan tests with: the older second account first (as the
    ``second identity``, lower), then the personas."""
    out: list[Persona] = []
    if secondary_login is not None:
        out.append(Persona(SECOND_IDENTITY, LOWER, login=secondary_login))
    out.extend(personas or [])
    return out


def parse_option(value: str, *, token: bool) -> tuple[str, str, str, str]:
    """A command-line persona: ``LABEL:LEVEL:USER:PASSWORD`` (the password may hold
    colons) or, with ``token``, ``LABEL:LEVEL:TOKEN``. LEVEL is lower, peer or team (a
    lower account that shares the main account's data; see ``level_and_sharing``).
    Returns (label, level, user, secret); user is "" for a token."""
    parts = value.split(":", 2 if token else 3)
    shape = "LABEL:LEVEL:TOKEN" if token else "LABEL:LEVEL:USER:PASSWORD"
    if len(parts) != (3 if token else 4) or not parts[0].strip() or not parts[-1]:
        raise ValueError(f"a persona is {shape} (got {value.split(':', 1)[0]!r}…)")
    if parts[1] not in (*LEVELS, TEAM):
        raise ValueError(f"a persona's level is lower, peer or team (got {parts[1]!r})")
    return parts[0].strip(), parts[1], "" if token else parts[2], parts[-1]


def level_and_sharing(level: str) -> tuple[str, bool]:
    """A command-line level as (level, shares_data): team is a lower account that may
    see the main account's data."""
    return (LOWER, True) if level == TEAM else (level, False)

