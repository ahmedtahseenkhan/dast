"""CVSS v3.1 base scoring.

A pure implementation of the base-metric equations from the CVSS v3.1
specification (§7.1 and Appendix A). No network, no state, no dependencies — the
score is a deterministic function of the metrics a check declares.

Why this exists: the HTML report used to look the score up from a five-row table
keyed on our own ``Severity`` band, so every HIGH finding carried an identical score
*and an identical vector string*. An SSRF and a stored XSS came out metrically
indistinguishable, which any security-literate reader spots immediately. A vector is
a claim about how the vulnerability behaves — attack path, privileges needed, what
it costs the target — and it has to be per-vulnerability to mean anything.

The metrics live on the check classes (see ``detection/checks/base.py``), because
the check is the thing that knows what it proved.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum

# --------------------------------------------------------------------- metrics


class AttackVector(StrEnum):
    NETWORK = "N"
    ADJACENT = "A"
    LOCAL = "L"
    PHYSICAL = "P"


class AttackComplexity(StrEnum):
    LOW = "L"
    HIGH = "H"


class PrivilegesRequired(StrEnum):
    NONE = "N"
    LOW = "L"
    HIGH = "H"


class UserInteraction(StrEnum):
    NONE = "N"
    REQUIRED = "R"


class Scope(StrEnum):
    UNCHANGED = "U"
    CHANGED = "C"


class Impact(StrEnum):
    NONE = "N"
    LOW = "L"
    HIGH = "H"


_AV_WEIGHT = {
    AttackVector.NETWORK: 0.85,
    AttackVector.ADJACENT: 0.62,
    AttackVector.LOCAL: 0.55,
    AttackVector.PHYSICAL: 0.2,
}
_AC_WEIGHT = {AttackComplexity.LOW: 0.77, AttackComplexity.HIGH: 0.44}
# Privileges Required is the one metric whose weight depends on Scope: escaping the
# vulnerable component makes holding privileges there worth more to an attacker.
_PR_WEIGHT_UNCHANGED = {
    PrivilegesRequired.NONE: 0.85,
    PrivilegesRequired.LOW: 0.62,
    PrivilegesRequired.HIGH: 0.27,
}
_PR_WEIGHT_CHANGED = {
    PrivilegesRequired.NONE: 0.85,
    PrivilegesRequired.LOW: 0.68,
    PrivilegesRequired.HIGH: 0.50,
}
_UI_WEIGHT = {UserInteraction.NONE: 0.85, UserInteraction.REQUIRED: 0.62}
_IMPACT_WEIGHT = {Impact.HIGH: 0.56, Impact.LOW: 0.22, Impact.NONE: 0.0}


def _roundup(value: float) -> float:
    """The spec's Roundup: smallest 1-decimal number >= input.

    Implemented per CVSS v3.1 Appendix A — integer arithmetic rather than a naive
    ``round(x, 1)``, because floating-point representation otherwise pushes scores
    such as 8.6 down to 8.5. Uses ``floor(x + 0.5)`` rather than Python's ``round``,
    which is banker's rounding and would break ties the wrong way.
    """
    int_input = math.floor(value * 100_000 + 0.5)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


@dataclass(frozen=True)
class CvssMetrics:
    """CVSS v3.1 base metrics for one vulnerability class."""

    attack_vector: AttackVector = AttackVector.NETWORK
    attack_complexity: AttackComplexity = AttackComplexity.LOW
    privileges_required: PrivilegesRequired = PrivilegesRequired.NONE
    user_interaction: UserInteraction = UserInteraction.NONE
    scope: Scope = Scope.UNCHANGED
    confidentiality: Impact = Impact.NONE
    integrity: Impact = Impact.NONE
    availability: Impact = Impact.NONE

    @property
    def vector(self) -> str:
        """The canonical vector string, e.g. ``CVSS:3.1/AV:N/AC:L/...``."""
        return (
            "CVSS:3.1"
            f"/AV:{self.attack_vector.value}"
            f"/AC:{self.attack_complexity.value}"
            f"/PR:{self.privileges_required.value}"
            f"/UI:{self.user_interaction.value}"
            f"/S:{self.scope.value}"
            f"/C:{self.confidentiality.value}"
            f"/I:{self.integrity.value}"
            f"/A:{self.availability.value}"
        )

    @property
    def score(self) -> float:
        """The CVSS v3.1 base score, 0.0–10.0."""
        changed = self.scope is Scope.CHANGED

        iss = 1.0 - (
            (1.0 - _IMPACT_WEIGHT[self.confidentiality])
            * (1.0 - _IMPACT_WEIGHT[self.integrity])
            * (1.0 - _IMPACT_WEIGHT[self.availability])
        )
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss

        if impact <= 0:
            return 0.0

        pr_weight = (_PR_WEIGHT_CHANGED if changed else _PR_WEIGHT_UNCHANGED)[
            self.privileges_required
        ]
        exploitability = (
            8.22
            * _AV_WEIGHT[self.attack_vector]
            * _AC_WEIGHT[self.attack_complexity]
            * pr_weight
            * _UI_WEIGHT[self.user_interaction]
        )

        raw = impact + exploitability
        if changed:
            raw *= 1.08
        return _roundup(min(raw, 10.0))

    @property
    def rating(self) -> str:
        """The spec's qualitative rating for this score.

        Reported alongside our own ``Severity``, never in place of it: severity is
        what ``--fail-on`` gates on and what triage sorts by, and re-deriving it from
        CVSS would silently change both contracts.
        """
        score = self.score
        if score == 0.0:
            return "None"
        if score < 4.0:
            return "Low"
        if score < 7.0:
            return "Medium"
        if score < 9.0:
            return "High"
        return "Critical"


def from_vector(vector: str) -> CvssMetrics | None:
    """Parse a canonical CVSS v3.1 vector string back into metrics.

    The vector is what we persist — it is the standard's own lossless
    representation, and storing it rather than a score means a stored finding can
    never disagree with itself. Returns ``None`` for anything unparseable (an empty
    column, or a row written before this field existed) rather than raising: a
    malformed score must not stop a report from rendering.
    """
    if not vector or not vector.startswith("CVSS:3.1/"):
        return None
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
        return CvssMetrics(
            attack_vector=AttackVector(parts["AV"]),
            attack_complexity=AttackComplexity(parts["AC"]),
            privileges_required=PrivilegesRequired(parts["PR"]),
            user_interaction=UserInteraction(parts["UI"]),
            scope=Scope(parts["S"]),
            confidentiality=Impact(parts["C"]),
            integrity=Impact(parts["I"]),
            availability=Impact(parts["A"]),
        )
    except (KeyError, ValueError):
        return None


# ------------------------------------------------------------------- presets
# Named metric sets for the vulnerability shapes our checks actually prove. Keeping
# them here (rather than inline on each check) makes the scoring rationale reviewable
# in one place and stops two checks of the same shape drifting apart.

#: Injection giving arbitrary read/write/execute against the application — SQLi,
#: command injection, SSTI. Remote, no privileges, no interaction, total loss.
FULL_COMPROMISE = CvssMetrics(
    confidentiality=Impact.HIGH, integrity=Impact.HIGH, availability=Impact.HIGH
)

#: Unauthenticated remote read of arbitrary data, no write — path traversal, XXE
#: file read, sensitive-file exposure.
REMOTE_FILE_READ = CvssMetrics(confidentiality=Impact.HIGH)

#: Reflected/DOM XSS: needs a victim to follow a crafted link, and executing in the
#: victim's browser escapes the vulnerable component, so Scope is Changed.
REFLECTED_XSS = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: Stored XSS: same shape, but the attacker needs an account to plant the payload.
STORED_XSS = CvssMetrics(
    privileges_required=PrivilegesRequired.LOW,
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: SSRF: the server is coerced into reaching systems the attacker cannot, so the
#: impact lands outside the vulnerable component (Scope: Changed).
SSRF = CvssMetrics(scope=Scope.CHANGED, confidentiality=Impact.HIGH)

#: Open redirect / phishing-enablers: victim interaction, escapes the component,
#: integrity of what the victim believes they are visiting.
REDIRECT_PHISHING = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: Authentication bypass / default credentials: full account takeover, remote.
AUTH_BYPASS = CvssMetrics(
    confidentiality=Impact.HIGH, integrity=Impact.HIGH, availability=Impact.HIGH
)

#: Broken access control between accounts (IDOR): needs an account, reads and writes
#: another user's data.
BROKEN_ACCESS_CONTROL = CvssMetrics(
    privileges_required=PrivilegesRequired.LOW,
    confidentiality=Impact.HIGH,
    integrity=Impact.HIGH,
)

#: Information disclosure with no integrity or availability consequence — version
#: banners, verbose errors, directory listings.
INFO_DISCLOSURE = CvssMetrics(confidentiality=Impact.LOW)

#: An application's AI feature steered by its own input: text sent as *data* is obeyed
#: as an *instruction*, so the attacker controls what the feature outputs. Integrity
#: Low — the feature's output is compromised, not the server; anything worse depends on
#: what consumes that output, and is scored where it is proven (see REFLECTED_XSS).
PROMPT_INJECTION = CvssMetrics(integrity=Impact.LOW)

#: A rule the server should enforce once and does not — a single-use coupon, voucher or
#: reward redeemed again. Needs an account (PR:L); integrity Low, because the loss is
#: bounded by the value of the benefit, not a takeover of data or the server.
SINGLE_USE_BYPASS = CvssMetrics(
    privileges_required=PrivilegesRequired.LOW, integrity=Impact.LOW
)

#: Read of a server config/metadata file that reveals structure — rewrite rules,
#: internal paths, directory layout — but no credentials. Distinct from
#: ``REMOTE_FILE_READ``: reading ``.htaccess`` is a partial confidentiality loss, not
#: a total one, and scoring it as total is what made a Low finding carry a 7.5.
CONFIG_FILE_READ = CvssMetrics(confidentiality=Impact.LOW)

#: A browser-scoped API identifier that the vendor documents as safe to ship to
#: clients (a Firebase Web API key, a publishable Stripe key). The exposure itself is
#: not the vulnerability — missing key restrictions or backend rules would be — so
#: this scores as disclosure that needs that second flaw (AC:H), not as leaked key
#: material. 3.7 Low, the severity the checks report it at.
CLIENT_SCOPED_KEY = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH, confidentiality=Impact.LOW
)

#: Absent rate limiting demonstrated by a burst that was never throttled. We prove
#: the control is missing, not that the service fell over, so availability impact is
#: Low — ``RESOURCE_EXHAUSTION`` (A:H) claims an outage we did not observe.
MISSING_THROTTLING = CvssMetrics(availability=Impact.LOW)

#: Plaintext HTTP, mixed content, an untrusted certificate: an attacker must already
#: hold a network position (AC:H) and a victim must use the page (UI:R) to read the
#: unprotected leg. The shape of FIRST's own POODLE example (CVE-2014-3566), 3.1 Low.
PASSIVE_INTERCEPTION = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    user_interaction=UserInteraction.REQUIRED,
    confidentiality=Impact.LOW,
)

#: Missing hardening that enables an attack rather than being one — absent security
#: headers, weak cookie flags, missing SRI. It matters only once another flaw exists
#: (AC:H), needs a victim (UI:R), and costs integrity Low. 3.1 Low: it was 4.3, so
#: every Low hardening finding carried a Medium score.
WEAK_HARDENING = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    user_interaction=UserInteraction.REQUIRED,
    integrity=Impact.LOW,
)

#: Disclosure that only helps an attacker orient — a version banner, an HTML comment,
#: an internal address or path, a token without an expiry. Using it needs another flaw
#: or condition first (AC:H). 3.7 Low; ``INFO_DISCLOSURE`` (5.3) is for data that is
#: itself sensitive.
MINOR_EXPOSURE = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH, confidentiality=Impact.LOW
)

#: A channel that carries application data in clear (ws://): an on-path attacker
#: (AC:H) reads and alters it. 4.8 Medium.
CLEARTEXT_CHANNEL = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: Mail spoofing the domain allows (SPF/DMARC missing or weak): a recipient has to
#: trust the message (UI:R), receiving servers' own checks may still stop it (AC:H),
#: and the harm lands on recipients, not the web target (S:C). 3.4 Low.
MAIL_SPOOFING = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    integrity=Impact.LOW,
)

#: A form with no anti-CSRF token the scan could see. SameSite cookies or a header
#: check may still stop the forged request (AC:H). 3.4 Low; ``CSRF`` (4.7) is for a
#: token shown to be static.
UNCONFIRMED_CSRF = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    integrity=Impact.LOW,
)

#: Wildcard ``Access-Control-Allow-Origin`` without credentials: only what is public
#: anyway is readable unless the response is gated by network position (AC:H). 3.4 Low.
CORS_WILDCARD = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
)

#: An arbitrary origin is trusted but credentials are not sent (or the browser refuses
#: them with a wildcard): an attacker page reads responses the victim can reach, not
#: their signed-in data. 4.7 Medium; ``CORS_MISCONFIG`` (7.4) is the credentialed case.
CORS_UNCREDENTIALED = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
)

#: A burst that drew no throttling, where nothing more was shown: the absent limit is
#: an enabler (AC:H) with Low availability impact. 3.7 Low.
MISSING_RATE_LIMIT = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH, availability=Impact.LOW
)

#: Sensitive values in browser storage: only script running in the origin reads them,
#: so another flaw is needed first (AC:H); what it reads may be a session (C:H).
#: 5.9 Medium.
SCRIPT_READABLE_SECRET = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH, confidentiality=Impact.HIGH
)

#: A price, quantity or balance the server accepted as tampered: an account is needed
#: (PR:L) and the transaction's integrity is lost (I:H), not other users' data.
#: 6.5 Medium.
TRANSACTION_TAMPERING = CvssMetrics(
    privileges_required=PrivilegesRequired.LOW, integrity=Impact.HIGH
)

#: A serialized object seen in a client-controlled place, with no gadget chain shown:
#: exploitation needs one in the target's dependencies (AC:H) and its impact is not
#: shown, so Low across the board. 5.6 Medium; ``DESERIALIZATION_SURFACE`` (8.1) is
#: for the active check that saw the object being deserialized.
DESERIALIZATION_EXPOSURE = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
    availability=Impact.LOW,
)

#: A session that outlives the logout that should end it, or survives the login that
#: should replace it: harm needs the identifier stolen or planted first (AC:H). 4.8
#: Medium.
STOLEN_SESSION_REUSE = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: A reset link built from the request's Host header: a victim has to follow the
#: poisoned link (UI:R) and the mail has to carry it (AC:H), then the account is
#: taken. 6.8 Medium — it was scored as a 9.8 authentication bypass.
RESET_LINK_POISONING = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    user_interaction=UserInteraction.REQUIRED,
    confidentiality=Impact.HIGH,
    integrity=Impact.HIGH,
)

#: An account takeover that needs a condition the scan did not prove: a one-time code
#: with no attempt limit still has to be guessed in its window, a predictable token
#: still has to be predicted, an unsigned token still has to be accepted. AC:H,
#: C:H/I:H, 7.4 High.
CONDITIONAL_TAKEOVER = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.HIGH,
    integrity=Impact.HIGH,
)

#: An operation documented as protected that answered without credentials: its data
#: is readable (C:H); a write is shown only where the operation is one. 8.2 High.
UNAUTHENTICATED_OPERATION = CvssMetrics(
    confidentiality=Impact.HIGH, integrity=Impact.LOW
)

#: A template expression the server evaluated: server-side data is reachable through
#: it (C:H); code execution is not shown, so integrity Low and no availability
#: impact. 8.2 High; ``FULL_COMPROMISE`` is for checks that show code running.
TEMPLATE_EVALUATION = CvssMetrics(
    confidentiality=Impact.HIGH, integrity=Impact.LOW
)

#: Transport weaknesses — deprecated TLS, untrusted certificate. A network position
#: is required (High complexity), and it costs both confidentiality and integrity.
WEAK_TRANSPORT = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.HIGH,
    integrity=Impact.HIGH,
)

#: TLS 1.0 / 1.1 still accepted next to modern versions, or a weak cipher the check
#: rates Medium: a client must be downgraded and a CBC-mode attack landed, and what
#: leaks is partial (a cookie, a byte at a time) — Low impact both ways, not
#: WEAK_TRANSPORT's High. Scores 4.8 (Medium).
DEPRECATED_TLS = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: Request smuggling / cache poisoning: high complexity to land, but it poisons
#: responses served to other users, so Scope is Changed.
REQUEST_DESYNC = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.HIGH,
)

#: CSRF: forces a state-changing action, requires the victim to be authenticated and
#: to interact, escapes the component.
CSRF = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    integrity=Impact.LOW,
)

#: Denial-of-service-shaped issues — unbounded query batching, missing rate limits.
RESOURCE_EXHAUSTION = CvssMetrics(availability=Impact.HIGH)

#: Injection that reaches the data store but not the OS — LDAP, XPath, NoSQL, GraphQL
#: arguments. Reads data the query should not return (C:H); writes are limited to
#: what the query language allows and are not shown (I:L); no availability impact.
#: 8.2 High: it was 9.1, a Critical score on findings the checks rate High.
INJECTION_DATA_ACCESS = CvssMetrics(
    confidentiality=Impact.HIGH, integrity=Impact.LOW
)

#: XXE and equivalent parser abuse: reads server-side files *and* reaches internal
#: systems, so the impact leaves the vulnerable component.
XXE = CvssMetrics(scope=Scope.CHANGED, confidentiality=Impact.HIGH)

#: CRLF / response splitting: the attacker controls response headers, which poisons
#: what other clients receive.
RESPONSE_SPLITTING = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.HIGH,
)

#: Permissive CORS: an attacker page reads authenticated responses cross-origin.
#: Needs the victim to visit that page; the impact lands outside the component.
CORS_MISCONFIG = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.HIGH,
)

#: Unrestricted file upload. Privileges Required: Low, because in practice the upload
#: endpoint sits behind a login — where it does not, this under-scores rather than
#: over-scores, which is the direction we prefer to be wrong in.
UNRESTRICTED_UPLOAD = CvssMetrics(
    privileges_required=PrivilegesRequired.LOW,
    confidentiality=Impact.HIGH,
    integrity=Impact.HIGH,
    availability=Impact.HIGH,
)

#: Serialized-object attack surface exposed in a client-controlled location. High
#: complexity because exploitation needs a viable gadget chain in the target's
#: dependency set — we prove the surface, not the exploit.
DESERIALIZATION_SURFACE = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.HIGH,
    integrity=Impact.HIGH,
    availability=Impact.HIGH,
)

#: A dangling DNS record an attacker can claim, giving them a hostname inside the
#: target's namespace — cookies, trust, and phishing all follow from it. Scored with
#: User Interaction: Required and only Low confidentiality impact, because harming
#: anyone still needs them to visit the claimed host, and the real damage is to the
#: integrity of the namespace rather than wholesale data loss. Without those two, the
#: arithmetic returns a flat 10.0, which no one would believe.
SUBDOMAIN_TAKEOVER = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.HIGH,
)

#: Weaknesses that make credential attacks practical rather than being a compromise
#: themselves — absent lockout, a weak password policy, a reset flow without limits.
#: High complexity: the attacker still has to win the guess, and what one guess wins
#: is one account (Low, Low). 4.8 Medium: it was C:H/I:H (7.4), scoring a policy gap
#: as the takeover it might enable. ``CONDITIONAL_TAKEOVER`` is for the cases where
#: the guess itself was shown to be practical.
CREDENTIAL_ATTACK_ENABLER = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

#: Purely informational observations that carry no exploitable impact. Scores 0.0,
#: which is the honest answer — not every finding is a vulnerability.
NO_IMPACT = CvssMetrics()
