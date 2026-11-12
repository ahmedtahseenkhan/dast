"""Server-side template injection payloads.

We inject an arithmetic expression the template engine will evaluate: a
multiplication of operands picked at random per probe (detection/checks/_arith.py),
so the product cannot already be on the page, and a second, different one to verify.
"""

from __future__ import annotations

# ``%s`` receives the arithmetic expression (e.g. "4821*57303").
SSTI_TEMPLATES: tuple[str, ...] = (
    "{{%s}}",       # Jinja2, Twig, Nunjucks, ...
    "${%s}",        # JSP EL, Freemarker, Thymeleaf
    "#{%s}",        # Ruby, some JSP
    "<%%= %s %%>",  # ERB / EJS  (%% -> % after formatting)
)
