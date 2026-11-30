"""Fix snippets written for the target's own stack — remediation without an LLM.

A finding's ``remediation`` text says *what* to do ("set Strict-Transport-Security",
"use parameterised queries"). A developer still has to translate that into their
server's or framework's syntax, and that translation is where fixes stall. This
module does it for them, deterministically:

1. The scan detected the stack (:mod:`scanner.stack`) and recorded the evidence
   for each technology — ``Server: nginx``, cookie ``csrftoken``.
2. Each finding maps to a fix **topic** (``headers``, ``sqli``, ``csrf`` …) by its
   check id.
3. For the detected technologies that have a snippet for that topic, the snippet is
   returned with **why** that technology was assumed, so a reader can see a fix
   for "nginx" rests on ``Server: nginx/1.24`` and not on a guess.

Two topics are generated rather than looked up: missing security headers produce
exactly the lines for the headers the finding says are missing, and an insecure
cookie produces the attributes it says are missing.

When nothing was detected — or nothing detected has a snippet — no snippet is
returned: the finding's generic remediation stands on its own, and nothing is
presented as specific to a stack the scan did not see. Snippets are deliberately
plain (a middleware, a config line) rather than tied to one release of a library,
and each says where it goes.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from scanner.stack import IMPLIES, PLATFORM_ORDER, TECHNOLOGIES


@dataclass(frozen=True)
class Fix:
    tech: str
    #: Display name of the technology ("nginx", "Django").
    label: str
    #: Where the snippet goes ("nginx.conf — server block").
    where: str
    #: Syntax of ``code``, for highlighting ("nginx", "php", "python" …).
    language: str
    code: str
    note: str = ""
    #: Why this technology was assumed ("Server: nginx/1.24.0").
    because: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "tech": self.tech, "label": self.label, "where": self.where,
            "language": self.language, "code": self.code, "note": self.note,
            "because": self.because,
        }


# ----------------------------------------------------------------- topics
TOPIC_BY_CHECK: dict[str, str] = {
    "security-headers": "headers",
    "insecure-cookie": "cookies",
    "server-version-disclosure": "banner",
    "phpinfo-disclosure": "phpinfo",
    "sql-injection": "sqli",
    "sql-injection-oob": "sqli",
    "graphql-injection": "sqli",
    "reflected-xss": "xss",
    "stored-xss": "xss",
    "aspx-cookieless-xss": "xss",
    "css-injection": "xss",
    "dom-xss": "dom-xss",
    "missing-csrf-token": "csrf",
    "static-csrf-token": "csrf",
    "open-redirect": "redirect",
    "path-traversal": "traversal",
    "command-injection": "cmdi",
    "command-injection-oob": "cmdi",
    "xxe": "xxe",
    "ssti": "ssti",
    "cors-misconfiguration": "cors",
    "error-message-disclosure": "errors",
    "path-disclosure": "errors",
    "host-header-validation": "host",
    "insecure-transport": "https",
    "sensitive-file-exposure": "hidden-files",
    "user-enumeration": "user-enum",
    "jwt-weakness": "jwt",
    "jwt-signature-not-verified": "jwt",
    "dangerous-http-methods": "methods",
    "tls-configuration": "tls",
}

#: Topics fixed in server/CDN configuration as well as (or instead of) app code: a
#: fix is offered for the detected server *and* the detected platform.
_CONFIG_TOPICS = frozenset(
    {"headers", "cookies", "banner", "dir-listing", "methods", "hidden-files", "https",
     "host", "cors", "errors"}
)


def topic_for(finding: Any) -> str | None:
    """The fix topic for a finding, or None when there is no stack-specific fix."""
    check_id = getattr(finding, "check_id", "")
    if check_id == "server-config":
        title = (getattr(finding, "title", "") or "").lower()
        if "directory listing" in title:
            return "dir-listing"
        if "method enabled" in title:
            return "methods"
        return None
    return TOPIC_BY_CHECK.get(check_id)


# ------------------------------------------------------- security headers
def _c(text: str) -> str:
    """A snippet written as an indented block in this file, as the reader sees it."""
    return textwrap.dedent(text).strip("\n")


_HEADER_VALUES: tuple[tuple[str, str, str], ...] = (
    # (token as SecurityHeadersCheck reports it, header, recommended value)
    ("Content-Security-Policy", "Content-Security-Policy",
     "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
    ("Strict-Transport-Security", "Strict-Transport-Security",
     "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options: nosniff", "X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options / CSP frame-ancestors", "X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)

_CSP_NOTE = (
    "The Content-Security-Policy shown is a strict starting point that will block inline "
    "scripts and third-party resources. Ship it first as "
    "Content-Security-Policy-Report-Only, watch the reports, then widen it before enforcing."
)

#: (where, language, code, note) — what every snippet source returns.
Snippet = tuple[str, str, str, str]


def _missing_headers(finding: Any) -> list[tuple[str, str]]:
    missing = (getattr(finding, "evidence", None) or {}).get("missing")
    if not isinstance(missing, list) or not missing:
        return [(h, v) for _, h, v in _HEADER_VALUES]
    wanted = {str(m) for m in missing}
    return [(h, v) for token, h, v in _HEADER_VALUES if token in wanted]


def _lines(template: str, pairs: list[tuple[str, str]], indent: str = "") -> str:
    return "\n".join(indent + template.format(h=h, v=v) for h, v in pairs)


def _headers_fix(tech: str, pairs: list[tuple[str, str]]) -> Snippet | None:
    """Exactly the lines that set ``pairs``, in ``tech``'s syntax."""
    if not pairs:
        return None
    csp = _CSP_NOTE if any(h == "Content-Security-Policy" for h, _ in pairs) else ""

    def note(extra: str = "") -> str:
        return " ".join(p for p in (extra, csp) if p)

    if tech == "nginx":
        return (
            "nginx.conf — inside the server { } block (or http { } for every site)", "nginx",
            _lines('add_header {h} "{v}" always;', pairs),
            note("A location block with its own add_header drops every inherited one — "
                 "repeat these lines there."),
        )
    if tech in {"apache", "litespeed"}:
        return (
            "VirtualHost config or .htaccess (needs mod_headers)", "apache",
            _lines('Header always set {h} "{v}"', pairs), note(),
        )
    if tech == "iis":
        adds = _lines('<add name="{h}" value="{v}" />', pairs, " " * 4)
        return (
            "web.config — inside <system.webServer>", "xml",
            f"<httpProtocol>\n  <customHeaders>\n{adds}\n  </customHeaders>\n</httpProtocol>",
            note(),
        )
    if tech == "caddy":
        return ("Caddyfile — inside the site block", "caddy",
                "header {\n" + _lines('{h} "{v}"', pairs, "    ") + "\n}", note())
    if tech == "cloudflare":
        return (
            "Cloudflare dashboard", "text",
            "Rules → Transform Rules → Modify Response Header → Create rule\n"
            "  When incoming requests match: All incoming requests\n"
            + _lines("  Set static: {h} = {v}", pairs),
            note("Setting headers at the edge covers every response, including ones the "
                 "origin never produces."),
        )
    if tech in {"express", "node"}:
        return (
            "before your routes", "javascript",
            "app.use((req, res, next) => {\n"
            + _lines('res.setHeader("{h}", "{v}");', pairs, "  ")
            + "\n  next();\n});",
            note("The helmet package sets most of these by default."),
        )
    if tech == "nextjs":
        items = _lines('{{ key: "{h}", value: "{v}" }},', pairs, " " * 10)
        return (
            "next.config.js", "javascript",
            "module.exports = {\n  async headers() {\n    return [\n      {\n"
            '        source: "/:path*",\n        headers: [\n'
            + items + "\n        ],\n      },\n    ];\n  },\n};",
            note(),
        )
    if tech == "django":
        settings: list[str] = []
        rest: list[tuple[str, str]] = []
        for h, v in pairs:
            if h == "Strict-Transport-Security":
                settings += ["SECURE_HSTS_SECONDS = 31536000",
                             "SECURE_HSTS_INCLUDE_SUBDOMAINS = True"]
            elif h == "X-Content-Type-Options":
                settings.append("SECURE_CONTENT_TYPE_NOSNIFF = True")
            elif h == "X-Frame-Options":
                settings.append('X_FRAME_OPTIONS = "SAMEORIGIN"  # needs XFrameOptionsMiddleware')
            elif h == "Referrer-Policy":
                settings.append(f'SECURE_REFERRER_POLICY = "{v}"')
            else:
                rest.append((h, v))
        code = "# settings.py — SecurityMiddleware must be in MIDDLEWARE\n" + "\n".join(settings)
        if rest:
            code += (
                "\n\n# the rest in a small middleware — add its dotted path to MIDDLEWARE\n"
                "def security_headers(get_response):\n"
                "    def middleware(request):\n"
                "        response = get_response(request)\n"
                + _lines('response.setdefault("{h}", "{v}")', rest, " " * 8)
                + "\n        return response\n    return middleware"
            )
        return "settings.py", "python", code.strip(), note()
    if tech in {"flask", "python"}:
        return (
            "where the Flask app is created", "python",
            "@app.after_request\ndef security_headers(response):\n"
            + _lines('response.headers.setdefault("{h}", "{v}")', pairs, "    ")
            + "\n    return response",
            note(),
        )
    if tech == "laravel":
        return (
            "a global middleware (php artisan make:middleware SecurityHeaders)", "php",
            "public function handle(Request $request, Closure $next): Response\n{\n"
            "    $response = $next($request);\n"
            + _lines("$response->headers->set('{h}', \"{v}\");", pairs, "    ")
            + "\n    return $response;\n}",
            note(),
        )
    if tech == "wordpress":
        return (
            "wp-content/mu-plugins/security-headers.php", "php",
            "<?php\nadd_action('send_headers', function () {\n"
            + _lines("header(\"{h}: {v}\");", pairs, "    ") + "\n});",
            note(),
        )
    if tech in {"php", "drupal"}:
        return ("the front controller (index.php), before any output", "php",
                _lines('header("{h}: {v}");', pairs), note())
    if tech == "aspnet":
        return (
            "Program.cs (ASP.NET Core), before the endpoints are mapped", "csharp",
            "app.Use(async (context, next) =>\n{\n"
            + _lines('context.Response.Headers["{h}"] = "{v}";', pairs, "    ")
            + "\n    await next();\n});",
            note("On classic ASP.NET under IIS, use the web.config customHeaders instead."),
        )
    if tech == "spring":
        return (
            "the SecurityFilterChain bean", "java",
            "http.headers(headers -> headers\n"
            + _lines('.addHeaderWriter(new StaticHeadersWriter("{h}", "{v}"))', pairs, "    ")
            + "\n);",
            note("Spring Security already sends HSTS, nosniff and X-Frame-Options unless "
                 "headers() was disabled — check that first."),
        )
    if tech in {"java", "tomcat"}:
        return (
            "a servlet filter", "java",
            '@WebFilter("/*")\n'
            "public class SecurityHeadersFilter implements Filter {\n"
            "    public void doFilter(ServletRequest req, ServletResponse res,\n"
            "                         FilterChain chain) throws IOException, ServletException {\n"
            "        HttpServletResponse response = (HttpServletResponse) res;\n"
            + _lines('response.setHeader("{h}", "{v}");', pairs, " " * 8)
            + "\n        chain.doFilter(req, res);\n    }\n}",
            note(),
        )
    if tech == "rails":
        return (
            "config/application.rb", "ruby",
            "config.action_dispatch.default_headers.merge!(\n"
            + _lines('"{h}" => "{v}",', pairs, "  ") + "\n)",
            note(),
        )
    return None


# --------------------------------------------------------------- cookies
_COOKIE_NOTE = ("Session cookies need all three. A cookie your JavaScript must read cannot "
                "be HttpOnly — keep that one free of secrets.")


def _cookie_fix(tech: str, missing: set[str]) -> Snippet | None:
    """Secure / HttpOnly / SameSite for ``tech``. ``missing`` (lower-case attribute
    names from the finding) trims the php.ini lines; framework settings are shown
    whole, because setting one of the three alone is never the right end state."""
    want = missing or {"secure", "httponly", "samesite"}
    if tech in {"php", "wordpress", "drupal"}:
        ini = "\n".join(line for attr, line in (
            ("secure", "session.cookie_secure = 1"),
            ("httponly", "session.cookie_httponly = 1"),
            ("samesite", "session.cookie_samesite = Lax"),
        ) if attr in want)
        code = ini + "\n\n" + _c("""
            ; cookies you set yourself (PHP 7.3+):
            ; setcookie($name, $value, ['secure' => true, 'httponly' => true,
            ;                           'samesite' => 'Lax', 'path' => '/']);
        """)
        extra = (" WordPress's own login cookies are already HttpOnly, and Secure when the "
                 "site URL is https; this covers plugin and theme cookies."
                 if tech == "wordpress" else "")
        return "php.ini (or .user.ini)", "ini", code, _COOKIE_NOTE + extra
    library: dict[str, Snippet] = {
        "laravel": ("config/session.php", "php", _c("""
            'secure' => env('SESSION_SECURE_COOKIE', true),
            'http_only' => true,
            'same_site' => 'lax',
        """), _COOKIE_NOTE),
        "django": ("settings.py", "python", _c("""
            SESSION_COOKIE_SECURE = True
            CSRF_COOKIE_SECURE = True
            SESSION_COOKIE_HTTPONLY = True
            SESSION_COOKIE_SAMESITE = "Lax"
        """), _COOKIE_NOTE),
        "flask": ("where the Flask app is configured", "python", _c("""
            app.config.update(
                SESSION_COOKIE_SECURE=True,
                SESSION_COOKIE_HTTPONLY=True,
                SESSION_COOKIE_SAMESITE="Lax",
            )
        """), _COOKIE_NOTE),
        "express": ("the session / cookie setup", "javascript", _c("""
            app.set("trust proxy", 1); // when behind a TLS-terminating proxy
            app.use(session({
              // …
              cookie: { secure: true, httpOnly: true, sameSite: "lax" },
            }));

            res.cookie(name, value, { secure: true, httpOnly: true, sameSite: "lax" });
        """), _COOKIE_NOTE),
        "nextjs": ("a route handler or server action", "javascript", _c("""
            import { cookies } from "next/headers";

            (await cookies()).set(name, value, { secure: true, httpOnly: true, sameSite: "lax" });
        """), _COOKIE_NOTE),
        "aspnet": ("Program.cs (ASP.NET Core)", "csharp", _c("""
            builder.Services.Configure<CookiePolicyOptions>(options =>
            {
                options.Secure = CookieSecurePolicy.Always;
                options.HttpOnly = HttpOnlyPolicy.Always;
                options.MinimumSameSitePolicy = SameSiteMode.Lax;
            });
            // …
            app.UseCookiePolicy();
        """), _COOKIE_NOTE),
        "iis": ("web.config — inside <system.web> (classic ASP.NET)", "xml", _c("""
            <httpCookies requireSSL="true" httpOnlyCookies="true" sameSite="Lax" />
        """), _COOKIE_NOTE),
        "spring": ("application.properties (Spring Boot)", "properties", _c("""
            server.servlet.session.cookie.secure=true
            server.servlet.session.cookie.http-only=true
            server.servlet.session.cookie.same-site=lax
        """), _COOKIE_NOTE),
        "java": ("WEB-INF/web.xml", "xml", _c("""
            <session-config>
              <cookie-config>
                <http-only>true</http-only>
                <secure>true</secure>
              </cookie-config>
            </session-config>
        """), _COOKIE_NOTE + " SameSite is a container setting (Tomcat: "
              '<CookieProcessor sameSiteCookies="lax"/> in context.xml).'),
        "rails": ("config/initializers/session_store.rb", "ruby", _c("""
            Rails.application.config.session_store :cookie_store,
              key: "_app_session", secure: Rails.env.production?,
              httponly: true, same_site: :lax
        """), _COOKIE_NOTE),
        "nginx": ("nginx.conf — the location that proxies to the app (nginx 1.19.3+)",
                  "nginx", "proxy_cookie_flags ~ secure httponly samesite=lax;",
                  _COOKIE_NOTE + " Prefer fixing it in the application; this rewrites every "
                  "proxied cookie."),
        "apache": ("VirtualHost config (mod_headers)", "apache", _c(r"""
            Header edit Set-Cookie "^(?!.*;\s*[Ss]ecure)(.*)$" "$1; Secure"
            Header edit Set-Cookie "^(?!.*;\s*[Hh]ttp[Oo]nly)(.*)$" "$1; HttpOnly"
            Header edit Set-Cookie "^(?!.*;\s*[Ss]ame[Ss]ite)(.*)$" "$1; SameSite=Lax"
        """), _COOKIE_NOTE + " Prefer fixing it in the application; this rewrites every cookie."),
    }
    library["node"] = library["express"]
    library["python"] = library["flask"]
    library["tomcat"] = library["java"]
    library["litespeed"] = library["apache"]
    return library.get(tech)


# ------------------------------------------------------------ static library
# topic -> tech -> (where, language, code, note)
_LIB: dict[str, dict[str, Snippet]] = {
    "banner": {
        "nginx": ("nginx.conf — http { } block", "nginx", "server_tokens off;",
                  "Hides the version; the product name stays."),
        "apache": ("apache2.conf / httpd.conf", "apache", _c("""
            ServerTokens Prod
            ServerSignature Off
        """), ""),
        "litespeed": ("WebAdmin → Server → General", "text",
                      "Server Signature: Hide Version", ""),
        "iis": ("web.config — inside <configuration> (IIS 10+)", "xml", _c("""
            <system.webServer>
              <security>
                <requestFiltering removeServerHeader="true" />
              </security>
              <httpProtocol>
                <customHeaders>
                  <remove name="X-Powered-By" />
                </customHeaders>
              </httpProtocol>
            </system.webServer>
            <system.web>
              <httpRuntime enableVersionHeader="false" />
            </system.web>
        """), ""),
        "php": ("php.ini", "ini", "expose_php = Off", "Removes X-Powered-By: PHP/x.y."),
        "wordpress": ("php.ini, and the theme's functions.php", "php", _c("""
            ; php.ini
            expose_php = Off

            // functions.php — drop the generator meta tag
            remove_action('wp_head', 'wp_generator');
        """), ""),
        "express": ("where the app is created", "javascript",
                    'app.disable("x-powered-by");', ""),
        "nextjs": ("next.config.js", "javascript", _c("""
            module.exports = {
              poweredByHeader: false,
            };
        """), ""),
        "aspnet": ("Program.cs (ASP.NET Core)", "csharp",
                   "builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false);", ""),
    },
    "phpinfo": {
        "php": ("php.ini", "ini", "disable_functions = phpinfo",
                "And delete the file that calls phpinfo() — it should never be deployed."),
    },
    "dir-listing": {
        "nginx": ("nginx.conf — server or location block", "nginx", "autoindex off;", ""),
        "apache": ("VirtualHost config or .htaccess", "apache", "Options -Indexes", ""),
        "iis": ("web.config — inside <system.webServer>", "xml",
                '<directoryBrowse enabled="false" />', ""),
        "tomcat": ("conf/web.xml — the default servlet's init-params", "xml", _c("""
            <init-param>
              <param-name>listings</param-name>
              <param-value>false</param-value>
            </init-param>
        """), ""),
    },
    "methods": {
        "nginx": ("nginx.conf — server block", "nginx", _c("""
            if ($request_method !~ ^(GET|HEAD|POST|PUT|PATCH|DELETE)$) {
                return 405;
            }
        """), "Keep only the methods the application uses; TRACE should never be on."),
        "apache": ("httpd.conf (TraceEnable) and the VirtualHost", "apache", _c("""
            TraceEnable Off
            <Location "/">
                <LimitExcept GET HEAD POST>
                    Require all denied
                </LimitExcept>
            </Location>
        """), "Add PUT/PATCH/DELETE to LimitExcept if the application is an API that uses them."),
        "iis": ("web.config — inside <system.webServer>", "xml", _c("""
            <security>
              <requestFiltering>
                <verbs allowUnlisted="false">
                  <add verb="GET" allowed="true" />
                  <add verb="HEAD" allowed="true" />
                  <add verb="POST" allowed="true" />
                </verbs>
              </requestFiltering>
            </security>
        """), ""),
    },
    "hidden-files": {
        "nginx": ("nginx.conf — server block", "nginx", _c(r"""
            location ~ /\.(?!well-known/) {
                deny all;
            }
        """), "Blocks .git, .env, .htpasswd and other dot-files but keeps /.well-known/. "
              "Also remove the files from the web root — and rotate any secret they held."),
        "apache": ("VirtualHost config or .htaccess", "apache",
                   r"RedirectMatch 404 /\.(?!well-known/)",
                   "Also remove the files from the web root — and rotate any secret they held."),
        "iis": ("web.config — inside <system.webServer>", "xml", _c("""
            <security>
              <requestFiltering>
                <hiddenSegments>
                  <add segment=".git" />
                  <add segment=".env" />
                </hiddenSegments>
              </requestFiltering>
            </security>
        """), ""),
    },
    # Where TLS terminates is what the internet negotiates with: behind a CDN the
    # origin's own ssl_protocols line is never seen, so the CDN setting comes first.
    "tls": {
        "cloudflare": ("Cloudflare dashboard (TLS ends at Cloudflare's edge)", "text",
                       "SSL/TLS → Edge Certificates → Minimum TLS Version: TLS 1.2",
                       "The origin's own TLS config is not what visitors negotiate while "
                       "the site is proxied through Cloudflare."),
        "cloudfront": ("CloudFront distribution → Settings (TLS ends at CloudFront)",
                       "text", "Security policy: TLSv1.2_2021 (or newer)",
                       "Applies to the viewer connection; set the origin protocol policy "
                       "to TLSv1.2 as well."),
        "fastly": ("Fastly TLS configuration (TLS ends at Fastly)", "text",
                   "Use a TLS configuration whose minimum protocol is TLS 1.2", ""),
        "akamai": ("Akamai Property Manager / certificate settings", "text",
                   "Disable TLS 1.0 and 1.1 on the edge hostname's certificate deployment",
                   ""),
        "nginx": ("nginx.conf — the server block listening on 443", "nginx",
                  "ssl_protocols TLSv1.2 TLSv1.3;", ""),
        "apache": ("ssl.conf / the HTTPS VirtualHost", "apache",
                   "SSLProtocol -all +TLSv1.2 +TLSv1.3", ""),
        "caddy": ("Caddyfile — the site block", "text", _c("""
            tls {
                protocols tls1.2 tls1.3
            }
        """), "Caddy already defaults to TLS 1.2+; an explicit tls1.0/1.1 setting is "
              "what re-enables them."),
        "iis": ("Windows registry (SCHANNEL), then reboot", "text", _c("""
            HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols
              TLS 1.0\\Server  Enabled=0  DisabledByDefault=1
              TLS 1.1\\Server  Enabled=0  DisabledByDefault=1
        """), "IIS Crypto can set the same keys."),
    },
    "https": {
        "nginx": ("nginx.conf — a server block for port 80", "nginx", _c("""
            server {
                listen 80;
                server_name example.com;
                return 301 https://$host$request_uri;
            }
        """), ""),
        "apache": ("the port-80 VirtualHost (mod_rewrite)", "apache", _c("""
            RewriteEngine On
            RewriteCond %{HTTPS} off
            RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
        """), ""),
        "cloudflare": ("Cloudflare dashboard", "text",
                       "SSL/TLS → Edge Certificates → Always Use HTTPS: On", ""),
        "django": ("settings.py", "python", _c("""
            SECURE_SSL_REDIRECT = True
            # behind a TLS-terminating proxy:
            SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
        """), ""),
        "aspnet": ("Program.cs (ASP.NET Core)", "csharp", "app.UseHttpsRedirection();", ""),
        "rails": ("config/environments/production.rb", "ruby", "config.force_ssl = true",
                  "Also sends HSTS and marks cookies Secure."),
    },
    "errors": {
        "php": ("php.ini (production)", "ini", _c("""
            display_errors = Off
            log_errors = On
        """), ""),
        "wordpress": ("wp-config.php", "php", _c("""
            define('WP_DEBUG', false);
            define('WP_DEBUG_DISPLAY', false);
            @ini_set('display_errors', '0');
        """), ""),
        "laravel": (".env (production)", "ini", _c("""
            APP_ENV=production
            APP_DEBUG=false
        """), ""),
        "django": ("settings.py (production)", "python", "DEBUG = False",
                   "Django then requires ALLOWED_HOSTS — set it too."),
        "flask": ("how the app is started", "python",
                  "app.run(debug=False)  # or unset FLASK_DEBUG and serve with gunicorn", ""),
        "express": ("after all routes", "javascript", _c("""
            app.use((err, req, res, next) => {
              console.error(err);
              res.status(500).send("Something went wrong.");
            });
        """), "And run with NODE_ENV=production."),
        "aspnet": ("Program.cs (ASP.NET Core)", "csharp", _c("""
            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
            }
        """), 'Classic ASP.NET: <customErrors mode="RemoteOnly" /> in web.config.'),
        "spring": ("application.properties", "properties", _c("""
            server.error.include-stacktrace=never
            server.error.include-message=never
        """), ""),
        "rails": ("config/environments/production.rb", "ruby",
                  "config.consider_all_requests_local = false", ""),
    },
    "host": {
        "django": ("settings.py", "python", 'ALLOWED_HOSTS = ["www.example.com"]', ""),
        "nginx": ("nginx.conf — a catch-all server block (nginx 1.19.4+)", "nginx", _c("""
            server {
                listen 80 default_server;
                listen 443 ssl default_server;
                server_name _;
                ssl_reject_handshake on;
                return 444;
            }
        """), "Requests whose Host is none of your server_names land here and are dropped."),
        "aspnet": ("appsettings.json", "json", _c("""
            {
              "AllowedHosts": "www.example.com"
            }
        """), ""),
        "rails": ("config/environments/production.rb", "ruby",
                  'config.hosts << "www.example.com"', ""),
        "express": ("before your routes", "javascript", _c("""
            const ALLOWED_HOSTS = new Set(["www.example.com"]);
            app.use((req, res, next) =>
              ALLOWED_HOSTS.has(req.hostname) ? next() : res.status(400).end());
        """), "Never build absolute URLs (password-reset links) from the Host header."),
    },
    "cors": {
        "express": ("where the app is created", "javascript", _c("""
            const cors = require("cors");

            app.use(cors({
              origin: ["https://app.example.com"],
              credentials: true,
            }));
        """), "Never reflect the request's Origin back while allowing credentials."),
        "django": ("settings.py (django-cors-headers)", "python", _c("""
            CORS_ALLOWED_ORIGINS = ["https://app.example.com"]
            CORS_ALLOW_CREDENTIALS = True
        """), "Never set CORS_ALLOW_ALL_ORIGINS together with credentials."),
        "laravel": ("config/cors.php", "php", _c("""
            'allowed_origins' => ['https://app.example.com'],
            'supports_credentials' => true,
        """), ""),
        "aspnet": ("Program.cs (ASP.NET Core)", "csharp", _c("""
            builder.Services.AddCors(o => o.AddPolicy("app", p => p
                .WithOrigins("https://app.example.com")
                .AllowCredentials()
                .AllowAnyHeader()
                .AllowAnyMethod()));
            // …
            app.UseCors("app");
        """), ""),
        "spring": ("a WebMvcConfigurer", "java", _c("""
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                    .allowedOrigins("https://app.example.com")
                    .allowCredentials(true);
            }
        """), ""),
        "rails": ("config/initializers/cors.rb (rack-cors)", "ruby", _c("""
            Rails.application.config.middleware.insert_before 0, Rack::Cors do
              allow do
                origins "https://app.example.com"
                resource "*", headers: :any, methods: :any, credentials: true
              end
            end
        """), ""),
        "flask": ("where the app is created (flask-cors)", "python",
                  'CORS(app, origins=["https://app.example.com"], supports_credentials=True)', ""),
    },
    "sqli": {
        "wordpress": ("the plugin or theme code that builds the query", "php", _c("""
            $order = $wpdb->get_row(
                $wpdb->prepare(
                    "SELECT * FROM {$wpdb->prefix}orders WHERE id = %d AND status = %s",
                    $id,
                    $status
                )
            );
        """), "Never interpolate request values into the SQL string."),
        "laravel": ("the query", "php", _c("""
            $orders = DB::select('SELECT * FROM orders WHERE id = ?', [$id]);
            // or
            $orders = Order::where('id', $id)->get();
        """), "whereRaw / DB::raw / orderByRaw do not escape — bind values with ? and an array."),
        "php": ("the query", "php", _c("""
            $stmt = $pdo->prepare('SELECT * FROM orders WHERE id = ?');
            $stmt->execute([$id]);
            $order = $stmt->fetch();
        """), ""),
        "django": ("the query", "python", _c("""
            Order.objects.filter(id=order_id)

            # raw SQL: parameters go separately
            with connection.cursor() as cursor:
                cursor.execute("SELECT * FROM orders WHERE id = %s", [order_id])
        """), "Never format values into .raw(), .extra() or cursor.execute() strings."),
        "python": ("the query", "python", _c("""
            cursor.execute("SELECT * FROM orders WHERE id = %s", (order_id,))

            # SQLAlchemy
            session.execute(text("SELECT * FROM orders WHERE id = :id"), {"id": order_id})
        """), "The placeholder style depends on the driver (%s, ?, :name) — never f-strings."),
        "node": ("the query", "javascript", _c("""
            // mysql2
            const [rows] = await db.execute("SELECT * FROM orders WHERE id = ?", [id]);

            // pg
            const { rows } = await client.query("SELECT * FROM orders WHERE id = $1", [id]);
        """), "With Prisma, use $queryRaw tagged templates, never $queryRawUnsafe."),
        "aspnet": ("the query", "csharp", _c("""
            using var cmd = new SqlCommand("SELECT * FROM Orders WHERE Id = @id", conn);
            cmd.Parameters.AddWithValue("@id", id);

            // EF Core: interpolated values become parameters here
            var orders = db.Orders.FromSqlInterpolated($"SELECT * FROM Orders WHERE Id = {id}");
        """), "FromSqlRaw with string concatenation is not safe."),
        "spring": ("the query", "java", _c("""
            List<Order> orders = jdbcTemplate.query(
                "SELECT * FROM orders WHERE id = ?", orderRowMapper, id);

            // Spring Data JPA
            @Query("select o from Order o where o.id = :id")
            Order findOrder(@Param("id") Long id);
        """), ""),
        "java": ("the query", "java", _c("""
            PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE id = ?");
            ps.setLong(1, id);
            ResultSet rs = ps.executeQuery();
        """), ""),
        "rails": ("the query", "ruby", _c("""
            Order.where(id: params[:id])
            Order.where("status = ?", params[:status])
        """), "Never interpolate params into a where / order / find_by_sql string."),
    },
    "xss": {
        "wordpress": ("the template or plugin output", "php", _c("""
            <a href="<?php echo esc_url($url); ?>" title="<?php echo esc_attr($title); ?>">
                <?php echo esc_html($name); ?>
            </a>
        """), "Escape late — at output — with the function for the context."),
        "laravel": ("the Blade view", "php", _c("""
            {{ $name }}    {{-- escaped --}}
            {!! $name !!}  {{-- NOT escaped: avoid with user data --}}
        """), ""),
        "php": ("wherever request data is echoed", "php",
                "echo htmlspecialchars($name, ENT_QUOTES | ENT_HTML5, 'UTF-8');", ""),
        "django": ("the template, or the view building HTML", "python", _c("""
            {{ name }}   {# autoescaped — do not add |safe #}

            # in Python: format_html, never mark_safe on user data
            format_html("<b>{}</b>", name)
        """), ""),
        "flask": ("the Jinja template", "python",
                  "{{ name }}  {# autoescaped in .html templates — do not add |safe #}",
                  "Never pass user input to render_template_string."),
        "python": ("wherever request data is written into HTML", "python", _c("""
            from markupsafe import escape

            html = f"<b>{escape(name)}</b>"
        """), ""),
        "express": ("the view or handler", "javascript", _c("""
            // EJS: <%= name %> escapes, <%- name %> does not
            const escapeHtml = require("escape-html");
            res.send(`<b>${escapeHtml(req.query.name)}</b>`);
        """), ""),
        "node": ("wherever request data is written into HTML", "javascript", _c("""
            const escapeHtml = require("escape-html");
            res.end(`<b>${escapeHtml(name)}</b>`);
        """), ""),
        "nextjs": ("the component", "javascript", _c("""
            <b>{name}</b>  // JSX escapes

            // only when HTML is really needed:
            <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
        """), ""),
        "react": ("the component", "javascript", _c("""
            <b>{name}</b>  // JSX escapes

            // only when HTML is really needed:
            <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
        """), ""),
        "angular": ("the component template", "html", _c("""
            <p>{{ value }}</p>               <!-- escaped -->
            <p [innerHTML]="value"></p>      <!-- sanitized by Angular -->
        """), "Never pass user data to DomSanitizer.bypassSecurityTrustHtml()."),
        "vue": ("the component template", "html", _c("""
            <p>{{ value }}</p>        <!-- escaped -->
            <p v-html="value"></p>    <!-- NOT escaped: never with user data -->
        """), ""),
        "aspnet": ("the Razor view", "csharp", _c("""
            <b>@Model.Name</b>          @* encoded *@
            @Html.Raw(Model.Name)       @* NOT encoded: avoid *@
        """), ""),
        "spring": ("the Thymeleaf template", "html", _c("""
            <b th:text="${name}"></b>    <!-- escaped -->
            <b th:utext="${name}"></b>   <!-- NOT escaped: avoid -->
        """), ""),
        "java": ("the JSP", "html", '<c:out value="${param.name}" />',
                 "Or the OWASP Java Encoder: Encode.forHtml(name)."),
        "rails": ("the view", "ruby", _c("""
            <%= name %>             <%# escaped %>
            <%= raw name %>         <%# NOT escaped: avoid %>
            <%= name.html_safe %>   <%# NOT escaped: avoid %>
        """), ""),
    },
    "dom-xss": {
        "javascript": ("the client-side script that writes into the page", "javascript", _c("""
            element.textContent = value;   // not innerHTML

            // when markup is genuinely needed:
            element.innerHTML = DOMPurify.sanitize(value);
        """), "Also keep values from location, postMessage and storage away from eval(), "
              "new Function(), document.write() and setTimeout(string)."),
    },
    "csrf": {
        "django": ("the form template, and settings.py", "python", _c("""
            <form method="post">{% csrf_token %} …</form>

            # settings.py — keep this in MIDDLEWARE and avoid @csrf_exempt
            "django.middleware.csrf.CsrfViewMiddleware",
        """), ""),
        "laravel": ("the Blade form", "php", _c("""
            <form method="POST" action="/profile">
                @csrf
                …
            </form>
        """), "Don't add the route to the CSRF middleware's except list."),
        "wordpress": ("the form and its handler", "php", _c("""
            // in the form
            wp_nonce_field('save_profile');

            // in an admin-screen handler
            check_admin_referer('save_profile');

            // in a front-end handler
            if (!wp_verify_nonce($_POST['_wpnonce'] ?? '', 'save_profile')) {
                wp_die('This form has expired — reload and try again.', 403);
            }
        """), ""),
        "php": ("the session, the form and the handler", "php", _c("""
            // once per session
            $_SESSION['csrf'] ??= bin2hex(random_bytes(32));

            // in the form
            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf'] ?>">

            // in the handler
            if (!hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
                http_response_code(403);
                exit;
            }
        """), ""),
        "flask": ("where the app is created (Flask-WTF)", "python", _c("""
            from flask_wtf.csrf import CSRFProtect

            CSRFProtect(app)

            # in each form
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        """), ""),
        "aspnet": ("Program.cs (ASP.NET Core MVC)", "csharp", _c("""
            builder.Services.AddControllersWithViews(options =>
                options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
        """), "Forms built with the form tag helper carry the token automatically."),
        "spring": ("the SecurityFilterChain", "java", _c("""
            // CSRF protection is on by default — remove any
            http.csrf(csrf -> csrf.disable());
        """), "Thymeleaf forms with th:action get the token automatically."),
        "rails": ("app/controllers/application_controller.rb", "ruby",
                  "protect_from_forgery with: :exception",
                  "Build forms with form_with so the token is included."),
        "express": ("the session and form handling", "javascript", _c("""
            // SameSite=Lax on the session cookie blocks most cross-site POSTs …
            cookie: { sameSite: "lax", secure: true, httpOnly: true }

            // … and a per-session token checked on every state-changing request
            const sent = Buffer.from(String(req.body.csrf ?? ""));
            const expected = Buffer.from(req.session.csrf);
            const ok = sent.length === expected.length && crypto.timingSafeEqual(sent, expected);
        """), ""),
    },
    "redirect": {
        "django": ("the view that redirects", "python", _c("""
            from django.utils.http import url_has_allowed_host_and_scheme

            if not url_has_allowed_host_and_scheme(
                next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
            ):
                next_url = "/"
            return redirect(next_url)
        """), ""),
        "wordpress": ("the redirect", "php", _c("""
            wp_safe_redirect($url);
            exit;
        """), "wp_safe_redirect refuses hosts outside allowed_redirect_hosts."),
        "php": ("the redirect", "php", _c(r"""
            $next = $_GET['next'] ?? '/';
            if (!str_starts_with($next, '/') || str_starts_with($next, '//')
                    || str_contains($next, '\\')) {
                $next = '/';
            }
            header('Location: ' . $next);
        """), "Allow only same-site paths, or an explicit allowlist of hosts."),
        "python": ("the redirect", "python", _c(r"""
            from urllib.parse import urlparse

            parts = urlparse(next_url)
            if parts.scheme or parts.netloc or not next_url.startswith("/") or "\\" in next_url:
                next_url = "/"
        """), ""),
        "node": ("the redirect", "javascript", _c(r"""
            const next = String(req.query.next ?? "/");
            const safe = next.startsWith("/") && !next.startsWith("//") && !next.includes("\\");
            res.redirect(safe ? next : "/");
        """), ""),
        "aspnet": ("the controller", "csharp", _c("""
            if (Url.IsLocalUrl(returnUrl))
                return LocalRedirect(returnUrl);
            return RedirectToAction("Index", "Home");
        """), ""),
        "java": ("the controller", "java", _c(r"""
            String next = request.getParameter("next");
            boolean safe = next != null && next.startsWith("/") && !next.startsWith("//")
                    && !next.contains("\\");
            response.sendRedirect(safe ? next : "/");
        """), ""),
        "rails": ("the controller", "ruby", "redirect_to url_from(params[:next]) || root_path",
                  "url_from (Rails 7+) returns nil for a URL on another host."),
    },
    "traversal": {
        "php": ("where the file path is built", "php", _c("""
            $base = realpath('/var/app/files');
            $path = realpath($base . '/' . $name);
            if ($path === false || !str_starts_with($path, $base . DIRECTORY_SEPARATOR)) {
                http_response_code(404);
                exit;
            }
        """), ""),
        "python": ("where the file path is built", "python", _c("""
            from pathlib import Path

            BASE = Path("/var/app/files").resolve()
            path = (BASE / name).resolve()
            if not path.is_relative_to(BASE):  # Python 3.9+
                abort(404)
        """), ""),
        "node": ("where the file path is built", "javascript", _c("""
            const BASE = path.resolve("/var/app/files");
            const target = path.resolve(BASE, name);
            if (!target.startsWith(BASE + path.sep)) return res.status(404).end();
        """), ""),
        "aspnet": ("where the file path is built", "csharp", _c("""
            var baseDir = Path.GetFullPath("/var/app/files") + Path.DirectorySeparatorChar;
            var full = Path.GetFullPath(Path.Combine(baseDir, name));
            if (!full.StartsWith(baseDir, StringComparison.Ordinal)) return NotFound();
        """), ""),
        "java": ("where the file path is built", "java", _c("""
            Path base = Paths.get("/var/app/files").toRealPath();
            Path target = base.resolve(name).normalize();
            if (!target.startsWith(base)) throw new SecurityException("bad path");
        """), ""),
        "rails": ("where the file path is built", "ruby", _c("""
            base = File.expand_path("/var/app/files")
            path = File.expand_path(name, base)
            head :not_found and return unless path.start_with?(base + File::SEPARATOR)
        """), ""),
    },
    "cmdi": {
        "php": ("where the command runs", "php", _c("""
            // PHP 7.4+: an argument array never goes through a shell
            $proc = proc_open(['convert', $input, $output], $descriptors, $pipes);

            // if a shell string is unavoidable, quote every value
            exec('convert ' . escapeshellarg($input) . ' ' . escapeshellarg($output));
        """), ""),
        "python": ("where the command runs", "python",
                   'subprocess.run(["convert", input_path, output_path], check=True)',
                   "Pass a list, and never shell=True with input in the command."),
        "node": ("where the command runs", "javascript", _c("""
            const { execFile } = require("node:child_process");

            execFile("convert", [inputPath, outputPath], callback);  // not exec()
        """), ""),
        "aspnet": ("where the process starts", "csharp", _c("""
            var psi = new ProcessStartInfo("convert");
            psi.ArgumentList.Add(inputPath);
            psi.ArgumentList.Add(outputPath);
            Process.Start(psi);
        """), ""),
        "java": ("where the process starts", "java",
                 'new ProcessBuilder("convert", inputPath, outputPath).start();',
                 "Not Runtime.exec(String), which splits a single string on spaces."),
        "rails": ("where the command runs", "ruby",
                  'system("convert", input_path, output_path)  # several arguments: no shell', ""),
    },
    "xxe": {
        "php": ("where XML is parsed", "php", _c("""
            // PHP 8+: external entities are off by default — never pass LIBXML_NOENT
            $doc = new DOMDocument();
            $doc->loadXML($xml, LIBXML_NONET);
        """), ""),
        "python": ("where XML is parsed", "python", _c("""
            import defusedxml.ElementTree as ET

            root = ET.fromstring(xml)
        """), ""),
        "java": ("where the parser is created", "java", _c("""
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);
        """), ""),
        "aspnet": ("where XML is parsed", "csharp", _c("""
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
            };
            using var reader = XmlReader.Create(stream, settings);
        """), ""),
        "node": ("where XML is parsed (libxmljs)", "javascript",
                 "const doc = libxmljs.parseXml(xml, { noent: false, nonet: true });", ""),
    },
    "ssti": {
        "python": ("where the template is rendered", "python", _c("""
            # the template is fixed; user input is only ever a variable
            render_template("greeting.html", name=name)

            # never: render_template_string("Hello " + name)
        """), ""),
        "php": ("where the template is rendered (Twig)", "php", _c("""
            echo $twig->render('greeting.html.twig', ['name' => $name]);

            // never: $twig->createTemplate('Hello ' . $name)
        """), ""),
        "node": ("where the template is rendered", "javascript", _c("""
            res.render("greeting", { name });

            // never compile a template string built from input
        """), ""),
        "java": ("where the template is rendered", "java", _c("""
            // a fixed template; input is model data only
            model.addAttribute("name", name);
            return "greeting";
        """), "Never build a Velocity, FreeMarker or Thymeleaf template string from input."),
    },
    "user-enum": {
        "wordpress": ("wp-content/mu-plugins/no-user-enumeration.php", "php", _c(r"""
            <?php
            // hide the users endpoint from anonymous visitors
            add_filter('rest_endpoints', function ($endpoints) {
                if (!is_user_logged_in()) {
                    unset($endpoints['/wp/v2/users']);
                    unset($endpoints['/wp/v2/users/(?P<id>[\d]+)']);
                }
                return $endpoints;
            });

            // stop ?author=N from revealing the author's login slug
            add_action('template_redirect', function () {
                if (is_author() && !is_user_logged_in()) {
                    wp_safe_redirect(home_url(), 301);
                    exit;
                }
            });
        """), "Also make the login form answer the same for unknown users and wrong passwords."),
    },
    "jwt": {
        "node": ("where the token is verified (jsonwebtoken)", "javascript", _c("""
            const claims = jwt.verify(token, publicKey, {
              algorithms: ["RS256"],
              issuer: "https://auth.example.com",
              audience: "my-api",
            });
        """), "Pin the algorithm — never let the token choose — and never make an access "
              "decision on jwt.decode()."),
        "python": ("where the token is verified (PyJWT)", "python", _c("""
            claims = jwt.decode(
                token, public_key, algorithms=["RS256"],
                audience="my-api", issuer="https://auth.example.com",
            )
        """), "Pin the algorithm list; never decode with signature verification off."),
    },
}

#: When the only detected platform for a topic is a framework without its own
#: snippet, fall back along these (beyond ``scanner.stack.IMPLIES``).
_FALLBACK: dict[str, tuple[str, ...]] = {
    "flask": ("python",), "express": ("node",), "nextjs": ("react", "node"),
    "spring": ("java",), "tomcat": ("java",), "litespeed": ("apache",),
    "drupal": ("php",), "laravel": ("php",), "wordpress": ("php",), "django": ("python",),
}


def _candidates(tech: str) -> list[str]:
    out = [tech]
    for t in (*_FALLBACK.get(tech, ()), *IMPLIES.get(tech, ())):
        if t not in out:
            out.append(t)
    return out


def _snippet(topic: str, tech: str, finding: Any) -> Snippet | None:
    if topic == "headers":
        return _headers_fix(tech, _missing_headers(finding))
    if topic == "cookies":
        evidence = getattr(finding, "evidence", None) or {}
        missing = {str(m).lower() for m in (evidence.get("missing_attributes") or [])}
        return _cookie_fix(tech, missing)
    return _LIB.get(topic, {}).get(tech)


def _sqli_context(finding: Any) -> str:
    """Which request and field the SQL example is about. The library's example binds
    ``id`` in an ``orders`` query, which a reader fixing a login form's ``username`` had
    to translate unaided; naming the real input says what to bind, whatever the table."""
    param = str(getattr(finding, "param", "") or "")
    if not param:
        return ""
    method = str(getattr(finding, "method", "") or "GET").upper()
    path = urlsplit(str(getattr(finding, "target_url", "") or "")).path or "/"
    where = {"query": "query parameter", "body": "form or body field",
             "json_pointer": "JSON field", "header": "header", "cookie": "cookie",
             "path": "path segment"}.get(str(getattr(finding, "location", "") or "").lower(),
                                         "input")
    return (f"The vulnerable input is the `{param}` {where} of {method} {path}: bind that "
            "value as a parameter exactly as the example binds `id` (the table and column "
            "names are placeholders).")


def _because(entry: dict) -> str:
    evidence = [str(e) for e in entry.get("evidence") or []]
    if not evidence:
        return ""
    more = f" (+{len(evidence) - 1} more)" if len(evidence) > 1 else ""
    return f"{evidence[0]}{more}"


def fixes_for(finding: Any, stack: list[dict], limit: int = 3) -> list[Fix]:
    """Snippets for ``finding`` on the detected ``stack`` (``DetectedTech.to_dict``
    rows), most specific first; [] when there is nothing stack-specific to offer."""
    topic = topic_for(finding)
    # DOM XSS lives in the browser, so its plain-JavaScript fix needs no backend stack.
    if topic is None or (not stack and topic != "dom-xss"):
        return []
    by_tech = {d.get("tech"): d for d in stack if d.get("tech") in TECHNOLOGIES}
    platform_rank = {t: i for i, t in enumerate(PLATFORM_ORDER)}
    platforms = sorted(
        (t for t, d in by_tech.items() if d.get("layer") in {"platform", "frontend"}),
        key=lambda t: platform_rank.get(t, 50),
    )
    servers = [t for t, d in by_tech.items() if d.get("layer") == "server"]
    cdns = [t for t, d in by_tech.items() if d.get("layer") == "cdn"]

    def first_fix(techs: list[str]) -> Fix | None:
        for tech in techs:
            for candidate in _candidates(tech):
                found = _snippet(topic, candidate, finding)
                if found is None:
                    continue
                where, language, code, note = found
                if topic == "sqli":
                    note = " ".join(x for x in (_sqli_context(finding), note) if x)
                source = by_tech.get(tech) or {}
                because = _because(source)
                if candidate != tech:
                    because = f"{source.get('label', tech)}: {because}" if because else ""
                return Fix(
                    tech=candidate, label=TECHNOLOGIES[candidate][0] if candidate in TECHNOLOGIES
                    else candidate.capitalize(), where=where, language=language, code=code,
                    note=note, because=because,
                )
        return None

    fixes: list[Fix] = []
    if topic == "dom-xss":
        # Client-side: the backend is irrelevant. A detected frontend framework's own
        # rendering rules first, then the plain-DOM fix that applies everywhere.
        for tech in ("nextjs", "react", "angular", "vue"):
            if tech in by_tech and tech in _LIB["xss"]:
                where, language, code, note = _LIB["xss"][tech]
                fixes.append(Fix(tech=tech, label=TECHNOLOGIES[tech][0], where=where,
                                 language=language, code=code, note=note,
                                 because=_because(by_tech[tech])))
                break
        generic = _LIB["dom-xss"]["javascript"]
        fixes.append(Fix(tech="javascript", label="JavaScript", where=generic[0],
                         language=generic[1], code=generic[2], note=generic[3],
                         because="the vulnerable sink runs in the browser"))
        return fixes[:limit]

    groups = [platforms]
    if topic == "tls":
        # The application framework never terminates TLS; the edge does, then the server.
        groups = [cdns, servers]
    elif topic in _CONFIG_TOPICS:
        groups = [platforms, servers, cdns]
    seen: set[str] = set()
    for group in groups:
        fix = first_fix(group)
        if fix is not None and fix.tech not in seen:
            seen.add(fix.tech)
            fixes.append(fix)
    return fixes[:limit]


def stack_from_findings(findings: list[Any]) -> list[dict]:
    """Fallback detection for a scan that recorded no stack (scans from before this
    existed, and API scans with no crawl): what the stored proving responses show.
    Cookie names are not recoverable here — stored ``Set-Cookie`` values are masked."""
    from scanner.stack import StackObserver

    observer = StackObserver()
    for f in findings:
        tx = getattr(f, "transaction", None)
        if tx is not None:
            headers = {k: v for k, v in (tx.response_headers or {}).items()
                       if k.lower() != "set-cookie"}
            observer.observe(headers, tx.text or "")
    return [d.to_dict() for d in observer.detected()]


__all__ = ["TOPIC_BY_CHECK", "Fix", "fixes_for", "stack_from_findings", "topic_for"]
