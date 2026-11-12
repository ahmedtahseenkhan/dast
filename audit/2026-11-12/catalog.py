"""Dump the full check catalog (every collaborator enabled) as JSON rows."""
import inspect, json, sys
from unittest.mock import MagicMock
from detection.orchestrator import build_default_engine
from detection.api_coverage import *  # noqa
eng = build_default_engine(oast=MagicMock(), idor_secondary=MagicMock(), dom_renderer=MagicMock(),
                           allow_destructive=True, profile="deep", site_type="web",
                           api_operations=[MagicMock()], anonymous_prober=MagicMock(),
                           graphql_schema={"x": 1})
rows = []
for kind, checks in (("active", eng.active_checks), ("passive", eng.passive_checks),
                     ("site", eng.site_checks), ("flow", eng.flow_checks)):
    for c in checks:
        cv = getattr(c, "cvss", None)
        rows.append({
            "kind": kind, "check_id": getattr(c, "check_id", "?"), "class": type(c).__name__,
            "file": inspect.getsourcefile(type(c)).split("Dast/")[-1],
            "severity": str(getattr(c, "severity", "")), "cwe": getattr(c, "cwe", ""),
            "owasp": getattr(c, "owasp", ""),
            "cvss": cv.vector if cv else None, "score": cv.score if cv else None,
        })
json.dump(rows, sys.stdout, indent=1)
