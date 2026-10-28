"""Technology-stack detection from responses — what a fix should be written for.

A finding's remediation is only useful if it is written for the target's stack:
"set the header" helps nobody; ``add_header … always;`` in the nginx ``server``
block does. This module reads the stack off the responses a scan already received
— nothing extra is sent — and records, for every technology it names, the
**evidence** that named it (``Server: nginx``, cookie ``csrftoken``,
``/wp-content/`` in the page). A fix rendered for "nginx" can then say *why* it
assumed nginx, and a reader can tell a strong signal from a weak one.

Deterministic substring and pattern tests; no network, no model. Three sources, in
order of how much they can be trusted:

* **Response headers** — ``Server``, ``X-Powered-By``, ``X-AspNet-Version``,
  ``X-Generator``, a WordPress ``Link: …/wp-json/``, CDN request-id headers.
* **Cookie names** — ``PHPSESSID``, ``JSESSIONID``, ``ASP.NET_SessionId``,
  ``csrftoken``, ``laravel_session``, ``connect.sid``… Names only; a value is
  never read.
* **Page markers** — ``/wp-content/``, ``csrfmiddlewaretoken``, ``__VIEWSTATE``,
  ``__NEXT_DATA__``, a ``generator`` meta tag.

Each technology belongs to a **layer**: the *server* that answers HTTP (nginx,
Apache, IIS), a *cdn* in front of it, the *platform* the application is written in
(WordPress, Django, Express, ASP.NET…), and the *frontend* framework. Config fixes
(headers, banners, directory listing) are written for the server layer; code fixes
(SQL injection, XSS, CSRF) for the platform.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

#: Technology id → (display label, layer). The ids are what the fix library keys on.
TECHNOLOGIES: dict[str, tuple[str, str]] = {
    # server
    "nginx": ("nginx", "server"),
    "apache": ("Apache httpd", "server"),
    "iis": ("Microsoft IIS", "server"),
    "litespeed": ("LiteSpeed", "server"),
    "caddy": ("Caddy", "server"),
    "tomcat": ("Apache Tomcat", "server"),
    # cdn / edge
    "cloudflare": ("Cloudflare", "cdn"),
    "cloudfront": ("Amazon CloudFront", "cdn"),
    "fastly": ("Fastly", "cdn"),
    "akamai": ("Akamai", "cdn"),
    "vercel": ("Vercel", "cdn"),
    "netlify": ("Netlify", "cdn"),
    # platform (most specific first within a language family — see PLATFORM_ORDER)
    "wordpress": ("WordPress", "platform"),
    "drupal": ("Drupal", "platform"),
    "laravel": ("Laravel", "platform"),
    "php": ("PHP", "platform"),
    "django": ("Django", "platform"),
    "flask": ("Flask", "platform"),
    "python": ("Python", "platform"),
    "nextjs": ("Next.js", "platform"),
    "express": ("Express", "platform"),
    "node": ("Node.js", "platform"),
    "aspnet": ("ASP.NET", "platform"),
    "spring": ("Spring", "platform"),
    "java": ("Java", "platform"),
    "rails": ("Ruby on Rails", "platform"),
    # frontend
    "react": ("React", "frontend"),
    "angular": ("Angular", "frontend"),
    "vue": ("Vue", "frontend"),
}

#: A framework implies its language: a fix for "PHP" also applies to a WordPress
#: site when no WordPress-specific fix exists.
IMPLIES: dict[str, tuple[str, ...]] = {
    "wordpress": ("php",),
    "drupal": ("php",),
    "laravel": ("php",),
    "django": ("python",),
    "flask": ("python",),
    "nextjs": ("node", "react"),
    "express": ("node",),
    "spring": ("java",),
    "tomcat": ("java",),
}

#: Platforms from most to least specific: when two are detected, the more specific
#: one's fix is shown first.
PLATFORM_ORDER = (
    "wordpress", "drupal", "laravel", "django", "flask", "nextjs", "express", "aspnet",
    "spring", "rails", "php", "python", "node", "java",
)

# (header, pattern, tech) — header names lower-case.
_HEADER_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("server", re.compile(r"\bnginx", re.I), "nginx"),
    ("server", re.compile(r"\bopenresty", re.I), "nginx"),
    ("server", re.compile(r"^apache(?!-coyote)", re.I), "apache"),
    ("server", re.compile(r"microsoft-iis", re.I), "iis"),
    ("server", re.compile(r"litespeed", re.I), "litespeed"),
    ("server", re.compile(r"\bcaddy", re.I), "caddy"),
    ("server", re.compile(r"apache-coyote|tomcat", re.I), "tomcat"),
    ("server", re.compile(r"^cloudflare$", re.I), "cloudflare"),
    ("server", re.compile(r"cloudfront", re.I), "cloudfront"),
    ("server", re.compile(r"akamaighost", re.I), "akamai"),
    ("server", re.compile(r"^vercel$", re.I), "vercel"),
    ("server", re.compile(r"^netlify$", re.I), "netlify"),
    ("server", re.compile(r"werkzeug", re.I), "flask"),
    ("server", re.compile(r"gunicorn|uvicorn|waitress|hypercorn", re.I), "python"),
    ("server", re.compile(r"\bkestrel\b", re.I), "aspnet"),
    ("x-powered-by", re.compile(r"\bphp", re.I), "php"),
    ("x-powered-by", re.compile(r"\bexpress\b", re.I), "express"),
    ("x-powered-by", re.compile(r"next\.js", re.I), "nextjs"),
    ("x-powered-by", re.compile(r"asp\.net", re.I), "aspnet"),
    ("x-powered-by", re.compile(r"servlet|jsp", re.I), "java"),
    ("x-powered-by", re.compile(r"wp engine", re.I), "wordpress"),
    ("x-aspnet-version", re.compile(r"."), "aspnet"),
    ("x-aspnetmvc-version", re.compile(r"."), "aspnet"),
    ("x-generator", re.compile(r"drupal", re.I), "drupal"),
    ("x-drupal-cache", re.compile(r"."), "drupal"),
    ("x-drupal-dynamic-cache", re.compile(r"."), "drupal"),
    ("link", re.compile(r"/wp-json/|api\.w\.org", re.I), "wordpress"),
    ("x-pingback", re.compile(r"xmlrpc\.php", re.I), "wordpress"),
    ("x-litespeed-cache", re.compile(r"."), "litespeed"),
    ("x-runtime", re.compile(r"^\d+\.\d+$"), "rails"),
    ("cf-ray", re.compile(r"."), "cloudflare"),
    ("x-amz-cf-id", re.compile(r"."), "cloudfront"),
    ("x-served-by", re.compile(r"cache-", re.I), "fastly"),
    ("x-vercel-id", re.compile(r"."), "vercel"),
    ("x-nf-request-id", re.compile(r"."), "netlify"),
)

# (cookie-name pattern, tech) — names only.
_COOKIE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^PHPSESSID$", re.I), "php"),
    (re.compile(r"^laravel_session$", re.I), "laravel"),
    (re.compile(r"^(wordpress_|wp-settings-|wordpress_logged_in_|wp_lang$)", re.I), "wordpress"),
    (re.compile(r"^SESS[0-9a-f]{32}$|^SSESS[0-9a-f]{32}$"), "drupal"),
    (re.compile(r"^csrftoken$"), "django"),
    (re.compile(r"^django_language$"), "django"),
    (re.compile(r"^JSESSIONID$", re.I), "java"),
    (re.compile(r"^(ASP\.NET_SessionId|\.AspNetCore\.|\.ASPXAUTH|ARRAffinity)", re.I), "aspnet"),
    (re.compile(r"^connect\.sid$"), "express"),
    (re.compile(r"^_[a-z0-9_]+_session$"), "rails"),
    (re.compile(r"^__cf_bm$|^cf_clearance$"), "cloudflare"),
)

# (body pattern, tech) — searched in the first part of HTML bodies only.
_BODY_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/wp-content/|/wp-includes/", re.I), "wordpress"),
    (re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']wordpress", re.I),
     "wordpress"),
    (re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']drupal", re.I), "drupal"),
    (re.compile(r"drupal-settings-json|/sites/default/files/", re.I), "drupal"),
    (re.compile(r"csrfmiddlewaretoken"), "django"),
    (re.compile(r"__VIEWSTATE|__EVENTVALIDATION"), "aspnet"),
    (re.compile(r"__NEXT_DATA__|/_next/static/"), "nextjs"),
    (re.compile(r"\bng-version=", re.I), "angular"),
    (re.compile(r"data-reactroot|react-dom", re.I), "react"),
    (re.compile(r"data-v-app|__NUXT__|data-server-rendered", re.I), "vue"),
    (re.compile(r"\bwire:(?:id|snapshot)=|livewire", re.I), "laravel"),
    (re.compile(r"name=[\"']authenticity_token[\"']|csrf-param[\"'][^>]+authenticity_token",
                re.I), "rails"),
)

#: How much of a body is searched, and how many bodies — a stack shows itself on
#: the first pages; reading every page of a large crawl adds nothing.
_BODY_PREFIX = 200_000
_MAX_BODIES = 20


@dataclass(frozen=True)
class DetectedTech:
    tech: str
    label: str
    layer: str
    #: Short, human-readable reasons ("Server: nginx/1.24", "cookie csrftoken").
    evidence: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"tech": self.tech, "label": self.label, "layer": self.layer,
                "evidence": list(self.evidence)}


@dataclass
class StackObserver:
    """Accumulates signals across the responses of one scan."""

    _evidence: dict[str, list[str]] = field(default_factory=dict)
    _bodies: int = 0

    def _add(self, tech: str, why: str) -> None:
        reasons = self._evidence.setdefault(tech, [])
        if why not in reasons and len(reasons) < 5:
            reasons.append(why)

    def observe_headers(self, headers: Mapping[str, str]) -> None:
        lowered = {str(k).lower(): str(v) for k, v in headers.items()}
        for name, pattern, tech in _HEADER_RULES:
            value = lowered.get(name)
            if value and pattern.search(value):
                shown = value if len(value) <= 60 else value[:57] + "…"
                self._add(tech, f"{_header_label(name)}: {shown}")

    def observe_cookies(self, names: Iterable[str]) -> None:
        for name in names:
            for pattern, tech in _COOKIE_RULES:
                if pattern.search(name):
                    self._add(tech, f"cookie {name}")

    def observe_body(self, body: str) -> None:
        if not body or self._bodies >= _MAX_BODIES:
            return
        self._bodies += 1
        head = body[:_BODY_PREFIX]
        for pattern, tech in _BODY_RULES:
            m = pattern.search(head)
            if m:
                self._add(tech, f"page contains {m.group(0)[:40]!r}")

    def observe(
        self, headers: Mapping[str, str], body: str = "", cookie_names: Iterable[str] = ()
    ) -> None:
        self.observe_headers(headers)
        self.observe_cookies(cookie_names)
        content_type = str({k.lower(): v for k, v in headers.items()}.get("content-type", ""))
        if "html" in content_type.lower() or not content_type:
            self.observe_body(body)

    def merge(self, detected: Iterable[dict]) -> None:
        """Fold in a previously serialised detection (``DetectedTech.to_dict``)."""
        for d in detected:
            for why in d.get("evidence") or []:
                if d.get("tech") in TECHNOLOGIES:
                    self._add(d["tech"], str(why))

    def detected(self) -> list[DetectedTech]:
        """Every technology with evidence, plus what the frameworks imply (marked
        as implied), ordered by layer then specificity."""
        evidence = {k: list(v) for k, v in self._evidence.items()}
        for tech in list(evidence):
            for implied in IMPLIES.get(tech, ()):
                label = TECHNOLOGIES[tech][0]
                evidence.setdefault(implied, []).append(f"implied by {label}")
        layer_rank = {"server": 0, "cdn": 1, "platform": 2, "frontend": 3}
        platform_rank = {t: i for i, t in enumerate(PLATFORM_ORDER)}
        ordered = sorted(
            evidence,
            key=lambda t: (layer_rank[TECHNOLOGIES[t][1]], platform_rank.get(t, 99), t),
        )
        return [
            DetectedTech(tech=t, label=TECHNOLOGIES[t][0], layer=TECHNOLOGIES[t][1],
                         evidence=tuple(evidence[t]))
            for t in ordered
        ]


def _header_label(name: str) -> str:
    special = {"x-aspnet-version": "X-AspNet-Version", "x-aspnetmvc-version":
               "X-AspNetMvc-Version", "cf-ray": "CF-Ray", "x-amz-cf-id": "X-Amz-Cf-Id"}
    return special.get(name) or "-".join(p.capitalize() for p in name.split("-"))


def detect_stack(
    responses: Iterable[tuple[Mapping[str, str], str]],
    cookie_names: Iterable[str] = (),
) -> list[DetectedTech]:
    """One-shot detection over ``(headers, body)`` pairs."""
    observer = StackObserver()
    for headers, body in responses:
        observer.observe(headers, body)
    observer.observe_cookies(cookie_names)
    return observer.detected()


__all__ = [
    "IMPLIES",
    "PLATFORM_ORDER",
    "TECHNOLOGIES",
    "DetectedTech",
    "StackObserver",
    "detect_stack",
]
