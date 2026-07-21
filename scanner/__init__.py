"""Scanner core — the layer that touches target traffic.

Phase 1 implements the safety-critical parts:
  * ``scanner.scope``        — scope manager + authorization gate (built).
  * ``scanner.http_engine``  — scope-guarded async request sender (built).

Later phases (stubs / TODOs, see PLAN.md):
  * ``scanner.crawler``      — static + dynamic (Playwright) discovery.
  * ``scanner.importers``    — OpenAPI / Postman / GraphQL / HAR discovery.
  * ``scanner.executor``     — applies probe plans, captures transactions.
  * ``scanner.proxy``        — passive discovery MITM proxy.
  * ``scanner.agent``        — distributed scanner-agent runtime.
"""

from __future__ import annotations

__version__ = "0.1.0"
