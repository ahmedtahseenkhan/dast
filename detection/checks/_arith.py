"""The arithmetic-evaluation oracle the template- and code-injection checks share.

The evidence is a product the server computed from operands the scanner picked at
random for that one probe. A fixed product is not evidence: ``191*7 = 1337`` is in
content-hashed asset names (``app-9f1337ab.js``), ids, prices and phone numbers, and a
catch-all SPA shell that never reads the input serves it on every route, so a
fixed-product check reports code execution on a static page. A product of a random
4-digit and a random 5-digit operand shows up only if something multiplied them.

The literal expression must be absent too: a page that echoes ``4821*57303`` back
reflected the input, it did not evaluate it.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober, mutate

from ..attack import limited
from ..responder import is_application

#: What a locale-formatting engine puts between digit groups: Freemarker prints
#: 276257763 as "276,257,763" by default, other locales use ".", a space, a no-break
#: or narrow no-break space, or an apostrophe.
_GROUP_SEP = "[,.'   ]?"


def _grouped(digits: str) -> re.Pattern[str]:
    """``digits``, allowing a thousands separator between each group of three."""
    groups: list[str] = []
    rest = digits
    while len(rest) > 3:
        groups.insert(0, rest[-3:])
        rest = rest[:-3]
    groups.insert(0, rest)
    return re.compile(_GROUP_SEP.join(re.escape(g) for g in groups))


@dataclass(frozen=True)
class Arithmetic:
    """One random multiplication: what to inject and how to recognise its result."""

    expr: str
    product: str

    def evaluated_in(self, text: str) -> str | None:
        """The product as ``text`` shows it, when ``text`` carries the product and not
        the literal expression. None when it doesn't."""
        if not text or self.expr in text:
            return None
        match = _grouped(self.product).search(text)
        return match.group(0) if match else None


def random_arithmetic() -> Arithmetic:
    """A fresh multiplication. Operands are 1000-9999 and 10000-99999, so the product
    has 8 or 9 digits and stays under 2**31: engines on 32-bit integers (Velocity,
    some EL implementations) compute it without overflowing."""
    a = 1000 + secrets.randbelow(9000)
    b = 10000 + secrets.randbelow(90000)
    return Arithmetic(f"{a}*{b}", str(a * b))


@dataclass(frozen=True)
class Evaluation:
    """Two independent random multiplications the target computed through one template."""

    detect_payload: str
    detect: Arithmetic
    verify_payload: str
    verify: Arithmetic
    #: The product as the verification response shows it: what a replay must show.
    proof: str
    transaction: HttpTransaction


async def _evaluates(
    inp: InjectableInput, prober: Prober, template: str, arith: Arithmetic
) -> tuple[str, HttpTransaction, str] | None:
    payload = template % arith.expr
    result = await prober.send(mutate(inp, payload))
    tx = result.transaction
    if not result.ok or tx is None or not is_application(tx):
        return None
    shown = arith.evaluated_in(tx.text or "")
    return (payload, tx, shown) if shown else None


async def find_evaluation(
    inp: InjectableInput, prober: Prober, templates: tuple[str, ...]
) -> Evaluation | None:
    """Try each template with a random multiplication. The first that comes back
    computed is tried again with a second, different multiplication, through the same
    template, so the finding names the syntax that reached the evaluator."""
    for template in limited(templates):
        detect = random_arithmetic()
        first = await _evaluates(inp, prober, template, detect)
        if first is None:
            continue
        verify = random_arithmetic()
        second = await _evaluates(inp, prober, template, verify)
        if second is None:
            continue
        verify_payload, tx, shown = second
        return Evaluation(first[0], detect, verify_payload, verify, shown, tx)
    return None
