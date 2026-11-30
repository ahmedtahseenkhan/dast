"""Reproduction commands: correct, and above all safe to paste into a shell.

The headline risk is specific and easy to get wrong. Our payloads *are* command
injection strings — ``;echo DAST$((7*7))END``, ``$(curl http://oast/…)``, backticks.
If those reach a shell unquoted, the analyst who pastes our "reproduction" command
runs our injection payload against their own machine. Several tests below actually
execute the generated command through a real shell to prove that cannot happen.
"""

from __future__ import annotations

import subprocess

from detection import Finding, Severity
from detection.evidence import capture
from reports.reproduction import curl_command, reproduction_notes
from scanner.transport import HttpTransaction


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    tx_over = over.pop("tx", {})
    base_tx = dict(
        method="GET",
        url="https://app.example.com/search?q=test",
        status_code=200,
        response_headers={"content-type": "text/html"},
        text="ok",
        elapsed_ms=10.0,
        request_headers={"Accept": "*/*"},
        request_body=None,
    )
    base_tx.update(tx_over)
    base = dict(
        check_id="reflected-xss",
        title="Reflected XSS",
        severity=Severity.HIGH,
        confidence=0.9,
        cwe="CWE-79",
        target_url="https://app.example.com/search",
        param="q",
        location="query",
        transaction=capture(HttpTransaction(**base_tx)),  # type: ignore[arg-type]
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


def _shell_argv(command: str) -> list[str]:
    """Ask a real shell how it would parse our command, without running curl.

    ``printf '%s\\n'`` echoes its arguments verbatim, so this shows exactly what curl
    would have received — and would reveal any substitution the shell performed.
    """
    echoing = command.replace("curl ", "printf '%s\\n' ", 1)
    out = subprocess.run(
        ["/bin/sh", "-c", echoing], capture_output=True, text=True, timeout=10
    )
    assert out.returncode == 0, out.stderr
    return out.stdout.splitlines()


# ------------------------------------------------------- shell-injection safety
def test_command_injection_payload_does_not_execute_in_the_analysts_shell() -> None:
    """The payload is a live command substitution. Paste-and-run must not run it."""
    payload = "https://app.example.com/ping?host=;echo PWNED$((7*7))END"
    argv = _shell_argv(curl_command(_finding(tx={"url": payload})))
    assert any(";echo PWNED$((7*7))END" in a for a in argv), argv
    # If the shell had expanded the arithmetic, we would see 49 rather than the
    # literal expression.
    assert not any("PWNED49END" in a for a in argv), argv


def test_backtick_payload_is_not_executed() -> None:
    argv = _shell_argv(
        curl_command(_finding(tx={"url": "https://app.example.com/?x=`id`"}))
    )
    assert any("`id`" in a for a in argv), argv
    assert not any("uid=" in a for a in argv), argv


def test_dollar_paren_payload_is_not_executed() -> None:
    argv = _shell_argv(
        curl_command(_finding(tx={"url": "https://app.example.com/?x=$(whoami)"}))
    )
    assert any("$(whoami)" in a for a in argv), argv


def test_single_quote_in_payload_does_not_break_quoting() -> None:
    """SQLi payloads are full of single quotes — the character we quote *with*."""
    url = "https://app.example.com/item?id=1' OR '1'='1"
    argv = _shell_argv(curl_command(_finding(tx={"url": url})))
    assert url in argv, argv


def test_payload_in_the_body_is_quoted_too() -> None:
    body = "comment=<svg onload=alert(1)>&token=$(id)"
    argv = _shell_argv(
        curl_command(_finding(tx={"method": "POST", "request_body": body}))
    )
    assert body in argv, argv
    assert not any("uid=" in a for a in argv), argv


def test_hostile_header_value_is_quoted() -> None:
    argv = _shell_argv(
        curl_command(_finding(tx={"request_headers": {"X-Evil": "a; rm -rf /tmp/nope"}}))
    )
    assert "X-Evil: a; rm -rf /tmp/nope" in argv, argv


# --------------------------------------------------------------------- content
def test_get_request_omits_redundant_method_flag() -> None:
    assert "-X GET" not in curl_command(_finding())


def test_non_get_method_is_emitted() -> None:
    assert "-X POST" in curl_command(_finding(tx={"method": "POST"}))


def test_body_is_sent_with_data_raw() -> None:
    """--data-raw, not --data: --data strips newlines and mangles an @-prefixed
    payload into a file read."""
    cmd = curl_command(_finding(tx={"method": "POST", "request_body": "a=1"}))
    assert "--data-raw" in cmd


def test_curl_managed_headers_are_dropped() -> None:
    cmd = curl_command(
        _finding(
            tx={
                "request_headers": {
                    "Host": "app.example.com",
                    "Content-Length": "42",
                    "Accept": "*/*",
                }
            }
        )
    )
    assert "Host:" not in cmd
    assert "Content-Length:" not in cmd
    assert "Accept: */*" in cmd


def test_path_traversal_gets_path_as_is() -> None:
    """Without this flag curl collapses ../ out of the path and the reproduction
    quietly tests a different URL than the scanner did."""
    cmd = curl_command(
        _finding(tx={"url": "https://app.example.com/files/../../etc/passwd"})
    )
    assert "--path-as-is" in cmd


def test_query_only_traversal_does_not_need_the_flag() -> None:
    cmd = curl_command(_finding(tx={"url": "https://app.example.com/get?f=../../etc/passwd"}))
    assert "--path-as-is" not in cmd


# ----------------------------------------------------------------- credentials
def test_redacted_credential_becomes_a_visible_placeholder() -> None:
    """Emitting the masked value verbatim would give the reader a command that 401s
    and looks like the finding was wrong."""
    cmd = curl_command(
        _finding(tx={"request_headers": {"Authorization": "Bearer realtokenvalue123"}})
    )
    assert "realtokenvalue123" not in cmd
    assert "[redacted]" not in cmd
    assert "<PASTE_YOUR_OWN_CREDENTIAL_HERE>" in cmd
    assert "Bearer <PASTE_YOUR_OWN_CREDENTIAL_HERE>" in cmd


def test_notes_warn_when_a_credential_must_be_substituted() -> None:
    notes = reproduction_notes(
        _finding(tx={"request_headers": {"Cookie": "SESSION=abcdef123456"}})
    )
    assert any("Replace" in n for n in notes)


def test_a_masked_session_cookie_alone_does_not_claim_a_login_is_needed() -> None:
    """A scan's cookie is often the anonymous session every visitor gets; saying the
    command "will return 401/403" without a real one was false for a public login form
    (a blind SQL injection, client engagement 2026-11-30)."""
    notes = reproduction_notes(
        _finding(tx={"request_headers": {"Cookie": "PHPSESSID=abcdef123456"}}))
    text = " ".join(notes)
    assert "401" not in text and "403" not in text
    assert "delete that -H line" in text and "Replace" in text


def test_a_masked_authorization_header_still_needs_a_real_one() -> None:
    notes = reproduction_notes(
        _finding(tx={"request_headers": {"Authorization": "Bearer tok123456789"}}))
    assert any("401/403" in n for n in notes)


def test_notes_state_the_expected_status() -> None:
    notes = reproduction_notes(_finding(tx={"status_code": 500}))
    assert any("HTTP 500" in n for n in notes)


def test_tls_note_only_appears_for_https_targets() -> None:
    """-k is meaningless over plain HTTP; mentioning it there is noise that makes the
    report look auto-generated."""
    https_notes = reproduction_notes(_finding(tx={"url": "https://app.example.com/x"}))
    http_notes = reproduction_notes(_finding(tx={"url": "http://app.example.com/x"}))
    assert any("-k" in n for n in https_notes)
    assert not any("-k" in n for n in http_notes)


# ---------------------------------------------------------------- blind findings
def test_blind_finding_gets_no_command() -> None:
    """A command that cannot reproduce anything is worse than no command."""
    blind = Finding(
        check_id="command-injection-oob",
        title="Blind OS command injection",
        severity=Severity.CRITICAL,
        confidence=0.97,
        cwe="CWE-78",
        target_url="https://app.example.com/ping",
    )
    assert curl_command(blind) == ""
    assert any("out-of-band" in n for n in reproduction_notes(blind))
