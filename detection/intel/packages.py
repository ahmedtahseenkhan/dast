"""Which package-registry package each feed product is, and back.

The CVE feed names products the way the checks print them ("jQuery", "Moment.js");
OSV.dev names them by registry package ("npm"/"jquery", "npm"/"moment"). The feed
updater needs one direction, the dependency check the other: a ``jquery`` read out
of a lockfile must be reported as the same "jQuery" the script-filename check reports,
so the two findings merge into one per host instead of reading as two components.

Pure data, no I/O.
"""

from __future__ import annotations

#: Feed product -> (OSV ecosystem, package name).
OSV_PRODUCTS: dict[str, tuple[str, str]] = {
    "jQuery": ("npm", "jquery"),
    "jQuery UI": ("npm", "jquery-ui"),
    "Bootstrap": ("npm", "bootstrap"),
    "AngularJS": ("npm", "angular"),
    "Angular": ("npm", "@angular/core"),
    "React": ("npm", "react"),
    "React DOM": ("npm", "react-dom"),
    "Vue": ("npm", "vue"),
    "lodash": ("npm", "lodash"),
    "Moment.js": ("npm", "moment"),
    "Axios": ("npm", "axios"),
    "Express": ("npm", "express"),
    "Handlebars": ("npm", "handlebars"),
    "Underscore": ("npm", "underscore"),
    "DOMPurify": ("npm", "dompurify"),
    "Next.js": ("npm", "next"),
    "Django": ("PyPI", "django"),
    "Flask": ("PyPI", "flask"),
}

_BY_PACKAGE: dict[tuple[str, str], str] = {
    (eco.lower(), name.lower()): product for product, (eco, name) in OSV_PRODUCTS.items()
}


def product_for(ecosystem: str, package: str) -> str:
    """The display name for a registry package: the feed's product name when the feed
    knows it (so findings merge with the other component checks), else the package
    name as the registry spells it."""
    return _BY_PACKAGE.get((ecosystem.lower(), package.lower()), package)


def feed_product(ecosystem: str, package: str) -> str | None:
    """The bundled feed's product for a registry package, or None when the feed does
    not carry it."""
    return _BY_PACKAGE.get((ecosystem.lower(), package.lower()))
