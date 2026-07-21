"""Server-side template injection payloads.

We inject an arithmetic expression the template engine will evaluate. Using a
distinctive product (191*7 = 1337) makes a coincidental match unlikely, and the
verification pass uses a *different* computation so the engine must actually be
evaluating, not echoing.
"""

from __future__ import annotations

# ``%s`` receives the arithmetic expression (e.g. "191*7").
SSTI_TEMPLATES: tuple[str, ...] = (
    "{{%s}}",       # Jinja2, Twig, Nunjucks, ...
    "${%s}",        # JSP EL, Freemarker, Thymeleaf
    "#{%s}",        # Ruby, some JSP
    "<%%= %s %%>",  # ERB / EJS  (%% -> % after formatting)
)
