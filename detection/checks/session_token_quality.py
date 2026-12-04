"""Site check: session-identifier quality — predictability, entropy, and lifetime.

The passive :class:`~detection.checks.session_hygiene.SessionHygieneCheck` judges a
session cookie from a *single* response: is it persistent, is the response cacheable.
Two of the checklist's session items need more than one observation and so cannot be
passive:

  * **predictable / low-entropy session identifier (CWE-330)** — a session id is only
    a secret if it is unguessable. Judged across *several* freshly-issued identifiers:
    a value that repeats verbatim, or that increments in small steps, is *proven*
    predictable; a short or small-alphabet value is reported inferentially.
  * **insufficient session expiry (CWE-613)** — a session identifier whose absolute
    lifetime is measured in days (or, for a JWT session, that carries no ``exp``)
    keeps a stolen session usable long after it should have lapsed.

It GETs a bounded set of the host's pages through the scope-guarded prober and reads
only ``Set-Cookie`` — no state is changed. Where the server re-issues a fresh session
identifier per response we can compare them; where it does not, the single observed
value is still judged on its intrinsic entropy. Findings that cannot be proven
outright are emitted ``verified=False`` with the evidence note that says so.
"""

from __future__ import annotations

import re

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import CREDENTIAL_ATTACK_ENABLER, WEAK_HARDENING
from ..engine import Finding, Severity
from .base import SiteCheck
from .session_hygiene import _session_setcookies

_MAX_PAGES = 8
#: How many fresh (cookie-cleared) sessions to open when a fresh-session prober is
#: available: enough independent identifiers to tell a repeating/sequential generator
#: from a sound one, without hammering the entry point.
_FRESH_SESSIONS = 5
#: Below this length (or this few distinct characters) a session id is too small to
#: resist guessing — reported inferentially, since a short value is not proof of a
#: weak generator, only a strong hint.
_MIN_TOKEN_LEN = 16
_MIN_CHARSET = 8
#: A session identifier whose absolute lifetime is at least this long (1 day) keeps a
#: stolen session alive far longer than an idle/absolute timeout should allow.
_LONG_LIFETIME_SECONDS = 24 * 60 * 60

_MAXAGE_RE = re.compile(r";\s*max-age\s*=\s*(-?\d+)", re.IGNORECASE)
_JWT_LIKE_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")

_REMEDIATION_ENTROPY = (
    "Generate session identifiers from a cryptographically-secure RNG with at least "
    "128 bits of entropy, so they are unique per session and cannot be guessed or "
    "predicted. Do not derive them from a counter, timestamp, or user attribute."
)
_REMEDIATION_EXPIRY = (
    "Give session identifiers a short absolute and idle timeout enforced server-side, "
    "and expire them on logout. For JWT sessions include a short-lived `exp` claim and "
    "validate it on every request, pairing long-lived access with revocable refresh "
    "tokens."
)


def _cookie_value(setcookie: str) -> tuple[str, str]:
    """``(name, value)`` from one ``Set-Cookie`` value (attributes stripped)."""
    pair = setcookie.split(";", 1)[0]
    name, _, value = pair.partition("=")
    return name.strip(), value.strip()


def _lifetime_seconds(setcookie: str) -> int | None:
    """The cookie's absolute lifetime in seconds from ``Max-Age`` (deterministic),
    or None when it carries no ``Max-Age`` (a pure session cookie, or Expires-only)."""
    m = _MAXAGE_RE.search(setcookie)
    return int(m.group(1)) if m else None


class SessionTokenQualityCheck(SiteCheck):
    check_id = "session-token-quality"
    name = "Session identifier predictability and lifetime"
    cwe = "CWE-330"
    also_cwes = ("CWE-613",)
    also_emits = ("session-token-entropy", "session-token-expiry")
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = CREDENTIAL_ATTACK_ENABLER

    def __init__(self, fresh_prober: Prober | None = None) -> None:
        # A prober that clears its cookie jar before each request, so every GET opens a
        # NEW session and the server mints a fresh identifier. Only then do "the same
        # id came back" or "the ids increment" mean a weak generator. Without it, the
        # scan's own session returns its one identifier repeatedly — which is expected,
        # so the reused/sequential verdicts are suppressed (a Laravel app's false positive).
        self._fresh = fresh_prober

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        observed, proof_tx, from_fresh = await self._collect(base_url, endpoints, prober)
        if not observed:
            return []
        findings: list[Finding] = []
        for name, setcookies in observed.items():
            findings += self._judge(name, setcookies, base_url, proof_tx, from_fresh)
        return findings

    async def _collect(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> tuple[dict[str, list[str]], HttpTransaction | None, bool]:
        """``(name -> Set-Cookie strings, a proving transaction, from_fresh)``.

        With a fresh-session prober each GET opens an independent session, so the
        identifiers are genuinely distinct observations. Otherwise we read the scan's
        own session across pages, where a repeated identifier is not evidence of
        anything and the predictability verdicts are held back."""
        observed: dict[str, list[str]] = {}
        proof_tx: HttpTransaction | None = None
        if self._fresh is not None:
            for _ in range(_FRESH_SESSIONS):
                res = await self._fresh.send(ProbeRequest("GET", base_url))
                if not res.ok or res.transaction is None:
                    continue
                # One identifier per session: the last Set-Cookie of each name, which
                # is the one a browser keeps. PHP often sends the same Set-Cookie twice
                # in one response (DVWA does), and counting both read one session's id
                # as "reused across sessions" — a verified Medium on unique ids (recall
                # scan of DVWA, 2026-11-28).
                this_session: dict[str, str] = {}
                for setcookie in _session_setcookies(res.transaction):
                    name, _ = _cookie_value(setcookie)
                    this_session[name] = setcookie
                for name, setcookie in this_session.items():
                    observed.setdefault(name, []).append(setcookie)
                    proof_tx = res.transaction
            return observed, proof_tx, True
        seen: set[str] = set()
        for url in [base_url, *endpoints]:
            endpoint = canonical_endpoint(url)
            if endpoint in seen:
                continue
            seen.add(endpoint)
            if len(seen) > _MAX_PAGES:
                break
            res = await prober.send(ProbeRequest("GET", url))
            if not res.ok or res.transaction is None:
                continue
            for setcookie in _session_setcookies(res.transaction):
                name, _ = _cookie_value(setcookie)
                observed.setdefault(name, []).append(setcookie)
                proof_tx = res.transaction
        return observed, proof_tx, False

    def _judge(
        self, name: str, setcookies: list[str], base_url: str,
        proof_tx: HttpTransaction | None, from_fresh: bool
    ) -> list[Finding]:
        values = [_cookie_value(sc)[1] for sc in setcookies if _cookie_value(sc)[1]]
        if not values:
            return []
        findings: list[Finding] = []
        entropy = self._entropy_finding(name, values, base_url, proof_tx, from_fresh)
        if entropy is not None:
            findings.append(entropy)
        expiry = self._expiry_finding(name, setcookies, values, base_url)
        if expiry is not None:
            findings.append(expiry)
        return findings

    def _entropy_finding(
        self, name: str, values: list[str], base_url: str,
        proof_tx: HttpTransaction | None, from_fresh: bool
    ) -> Finding | None:
        verdict = self._judge_entropy(values, from_fresh)
        if verdict is None:
            return None
        issue, verified, detail = verdict
        return Finding(
            check_id="session-token-entropy",
            title="Predictable or low-entropy session identifier",
            severity=Severity.HIGH if verified else Severity.MEDIUM,
            confidence=0.85 if verified else 0.5,
            cwe="CWE-330",
            cvss=CREDENTIAL_ATTACK_ENABLER,
            target_url=base_url,
            param=name,
            location="cookie",
            method="GET",
            owasp=self.owasp,
            evidence={
                "subtype": "entropy",
                "cookie": name,
                "issue": issue,
                "identifiers_observed": len(values),
                "shortest_length": min(len(v) for v in values),
                "distinct_characters": len(set("".join(values))),
                "detail": detail,
                **(
                    {}
                    if verified
                    else {
                        "verification": "Collect more freshly-issued identifiers and "
                        "confirm the low entropy / structure before treating it as "
                        "guessable."
                    }
                ),
            },
            remediation=_REMEDIATION_ENTROPY,
            transaction=proof_tx if verified else None,
            verified=verified,
        )

    @staticmethod
    def _judge_entropy(values: list[str], from_fresh: bool) -> tuple[str, bool, str] | None:
        """The strongest predictability weakness the values show, or None if strong.
        Verified only when *proven* (a reused or sequential identifier).

        The reused/sequential verdicts compare identifiers *across sessions*, so they
        only hold when the values came from independent (freshly-issued) sessions.
        Reading the scan's own session returns its one identifier repeatedly — that is
        not reuse — so those verdicts are skipped and only intrinsic low entropy of the
        single observed value is judged."""
        if from_fresh:
            unique = list(dict.fromkeys(values))
            if len(unique) < len(values):
                return (
                    "reused",
                    True,
                    "The same session identifier was issued to independent sessions, so "
                    "identifiers are not unique per session.",
                )
            if len(values) >= 2 and all(v.isdigit() for v in values):
                nums = sorted(int(v) for v in values)
                if all(0 < b - a <= 1000 for a, b in zip(nums, nums[1:], strict=False)):
                    return (
                        "sequential",
                        True,
                        "Session identifiers are numeric and increase in small, "
                        "predictable steps, so an attacker can guess other users' "
                        "sessions.",
                    )
        shortest = min(len(v) for v in values)
        charset = len(set("".join(values)))
        if shortest < _MIN_TOKEN_LEN or charset < _MIN_CHARSET:
            return (
                "low-entropy",
                False,
                f"The session identifier is short/low-entropy (min length {shortest}, "
                f"{charset} distinct characters observed), so brute-forcing a valid "
                "session is feasible.",
            )
        return None

    def _expiry_finding(
        self, name: str, setcookies: list[str], values: list[str], base_url: str
    ) -> Finding | None:
        lifetimes = [lt for sc in setcookies if (lt := _lifetime_seconds(sc)) is not None]
        long_lived = max(lifetimes) if lifetimes else None
        jwt_no_exp = any(_JWT_LIKE_RE.match(v) and self._jwt_missing_exp(v) for v in values)
        if not (jwt_no_exp or (long_lived is not None and long_lived >= _LONG_LIFETIME_SECONDS)):
            return None
        if jwt_no_exp:
            detail = (
                "The session identifier is a JWT with no exp claim, so the session "
                "never expires — a stolen token is valid forever."
            )
        else:
            days = long_lived / 86400  # type: ignore[operator]
            detail = (
                f"The session identifier has an absolute lifetime of ~{days:.1f} days "
                f"(Max-Age={long_lived}), far longer than an idle/absolute session "
                "timeout should allow, so a stolen session stays usable for that long."
            )
        return Finding(
            check_id="session-token-expiry",
            title="Session identifier has insufficient (over-long) expiry",
            severity=Severity.LOW,
            confidence=0.6,
            cwe="CWE-613",
            cvss=WEAK_HARDENING,
            target_url=base_url,
            param=name,
            location="cookie",
            method="GET",
            owasp=self.owasp,
            evidence={
                "subtype": "expiry",
                "cookie": name,
                "max_age_seconds": long_lived,
                "jwt_without_exp": jwt_no_exp,
                "detail": detail,
                "verification": "Confirm the server enforces an idle/absolute timeout "
                "independent of the cookie lifetime before relying on this.",
            },
            remediation=_REMEDIATION_EXPIRY,
            verified=False,  # a long cookie lifetime does not prove no server-side timeout
        )

    @staticmethod
    def _jwt_missing_exp(value: str) -> bool:
        from .jwt_flaws import _decode_json

        parts = value.split(".")
        if len(parts) != 3:
            return False
        header = _decode_json(parts[0])
        claims = _decode_json(parts[1])
        if not isinstance(header, dict) or "alg" not in header or not isinstance(claims, dict):
            return False
        return "exp" not in claims


def counting_session_ids(
    issued: dict[str, list[str]], base_url: str
) -> list[Finding]:
    """A session identifier the target re-issued with values that count up.

    ``issued`` is what the scan's engine saw (``issued_session_cookies``): each name's
    values in arrival order, distinct consecutive values only. A per-session id the
    framework mints once is seen once (or the same value again), so this never reads
    one session's id as many — the false positive :meth:`SessionTokenQualityCheck._collect`
    guards against. Three or more distinct numeric values rising in small steps are a
    counter, and a counter is guessable: an attacker who sees their own id knows the
    next user's. DVWA's ``dvwaSession`` (weak_id) is issued this way, by a form POST."""
    out: list[Finding] = []
    for name, values in issued.items():
        distinct = list(dict.fromkeys(values))
        if len(distinct) < 3 or not all(v.isdigit() for v in distinct):
            continue
        nums = [int(v) for v in distinct]
        steps = [b - a for a, b in zip(nums, nums[1:], strict=False)]
        if not all(0 < s <= 1000 for s in steps):
            continue
        out.append(Finding(
            check_id="session-token-entropy",
            title="Predictable or low-entropy session identifier",
            severity=Severity.HIGH,
            confidence=0.85,
            cwe="CWE-330",
            cvss=CREDENTIAL_ATTACK_ENABLER,
            target_url=base_url,
            param=name,
            location="cookie",
            method="GET",
            owasp="A07:2021 Identification and Authentication Failures",
            evidence={
                "subtype": "entropy",
                "cookie": name,
                "issue": "sequential",
                "values_observed": distinct[:6],
                "detail": (
                    f"The target issued {name} with values that rise by small steps "
                    f"({', '.join(distinct[:6])}) as the scan used the application, so "
                    "the next value — another user's session — can be guessed."
                ),
            },
            remediation=(
                "Generate session identifiers with a cryptographically secure random "
                "generator (at least 128 bits), never a counter, timestamp or hash of one."
            ),
            verified=True,
        ))
    return out
