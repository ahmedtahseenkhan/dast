"""Command-injection separators.

The check echoes a shell *arithmetic expansion* (``$((7*7))``) wrapped in unique
markers. If the marker appears around the computed value (``49``) the shell ran the
command; if the raw ``$((7*7))`` comes back instead, the input was merely reflected
— so this cleanly distinguishes execution from reflection.
"""

from __future__ import annotations

CMDI_SEPARATORS: tuple[str, ...] = (";", "|", "&&", "&", "\n")
