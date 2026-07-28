"""PHP and JavaScript server-side code injection (arithmetic-marker technique)."""

from __future__ import annotations

from detection.checks import JsCodeInjectionCheck, PhpCodeInjectionCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult, merge_query


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/run",
        method="GET",
        location=InputLocation.QUERY,
        name="expr",
        example_value="1",
    )


class _EvalServer:
    """Evaluates an arithmetic payload of the form <wrapper>%s<wrapper> and echoes the
    product, never the literal expression — i.e. a real code-eval sink."""

    def __init__(self, evaluate: bool) -> None:
        self._evaluate = evaluate

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        url = merge_query(probe.url, probe.params)
        value = probe.params.get("expr", "")
        body = "result: "
        # Extract an N*M arithmetic core and compute it if we "evaluate".
        import re
        m = re.search(r"(\d+)\*(\d+)", value)
        if self._evaluate and m:
            body += str(int(m.group(1)) * int(m.group(2)))  # product, literal absent
        else:
            body += value  # reflect verbatim (no eval)
        tx = HttpTransaction("GET", url, 200, {}, body, 1.0)
        return ProbeResult(probe, tx)


async def test_php_code_injection_detected() -> None:
    findings = await PhpCodeInjectionCheck().run(_inp(), _EvalServer(evaluate=True))
    assert findings and findings[0].check_id == "php-code-injection"
    assert findings[0].severity == "critical"


async def test_js_code_injection_detected() -> None:
    findings = await JsCodeInjectionCheck().run(_inp(), _EvalServer(evaluate=True))
    assert findings and findings[0].check_id == "js-code-injection"


async def test_no_finding_when_reflected_not_evaluated() -> None:
    # The literal expression is echoed back → not evaluation → no finding.
    assert await PhpCodeInjectionCheck().run(_inp(), _EvalServer(evaluate=False)) == []
    assert await JsCodeInjectionCheck().run(_inp(), _EvalServer(evaluate=False)) == []
