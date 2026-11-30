"""v2.26.0 — an intensive QA pass: one real leak, and three properties that
were correct but unguarded.

The sweep covered extraction robustness against hostile input, HTML report
injection, SARIF validity, the SSRF guard, and redaction across every output
format. Four came back clean. The fifth did not, and the suite had been green
through it: 1234 tests passed while the JSON deliverable carried credentials
in full.

The three clean ones are now guarded too. A property that holds today and is
asserted nowhere is one refactor away from not holding.

Nothing here is a credential. Every value is assembled at runtime.
"""

from __future__ import annotations

import ipaddress
import json
import random
import re

import pytest

import netguard
import report
import scanner

ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def rnd(seed: int):
    rng = random.Random(seed)
    return lambda alphabet, n: "".join(rng.choice(alphabet) for _ in range(n))


def _pair_findings(seed: int = 11):
    """The canonical adjacent-credential case, through the real scan path."""
    r = rnd(seed)
    access = "AKIA" + r("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
    secret = r(ALNUM, 40)
    asset = (f'const cfg = {{ accessKeyId: "{access}", '
             f'secretAccessKey: "{secret}" }};\n')
    raws = scanner.extract_secrets("s", "https://t.test", "https://t.test/app.js", asset)
    vals = [scanner.ValidatedFinding(raw=x, is_valid=True, confidence=90,
                                     reason="t", impact="i", public_by_design=False)
            for x in raws]
    return access, secret, vals


# ── The defect: a snippet masked its own secret and showed its neighbour's ──

def test_two_credentials_in_one_window_are_both_found():
    """Guards the premise. If the pair stops being detected the leak test
    below would pass for the wrong reason."""
    _, _, vals = _pair_findings()
    types = sorted(v.raw.secret_type for v in vals)
    assert "AWS Access Key" in types and "AWS Secret Access Key" in types


def test_a_snippet_masks_every_credential_in_view_not_only_its_own():
    """A context snippet is a window of surrounding code, and `to_dict` used to
    redact it against the finding's own value alone. That is fine until two
    credentials share a window — which is not an edge case but the most
    important one there is:

        const cfg = { accessKeyId: "AKIA…", secretAccessKey: "wJal…" };

    The access key's snippet masked the access key and showed the secret key in
    full; the secret key's snippet did the reverse. Both `raw_match` fields
    were masked correctly, so everything looked redacted.

    The scanner is at its most valuable exactly when it finds a pair like this
    — the composite detector exists to catch it — so it leaked most reliably
    when it was working best.
    """
    access, secret, vals = _pair_findings()
    for rec in scanner.redact_cross_findings(vals):
        snippet = rec["context_snippet"]
        assert access not in snippet, f"access key in full: {rec['secret_type']}"
        assert secret not in snippet, f"secret key in full: {rec['secret_type']}"


def test_the_json_deliverable_carries_no_credential_in_full():
    """The format the docstring itself calls out as the one most likely to be
    piped into another tool or committed to a triage repo."""
    access, secret, vals = _pair_findings()
    recs = scanner.redact_cross_findings(vals)
    blob = json.dumps(report.generate_json_report({"confirmed_findings": recs}))
    assert access not in blob
    assert secret not in blob


def test_masking_is_longest_first_so_a_substring_cannot_chew_a_hole():
    """A short secret that happens to sit inside a longer one must not be
    replaced first, leaving the rest of the longer one readable."""
    long_v = "AKIA" + "Q7W2E9R4T6Y1U3I5"
    short_v = long_v[4:12]
    out = scanner._mask_all(f'k="{long_v}";', long_v, (short_v,))
    assert long_v not in out and short_v not in out


def test_redaction_happens_before_the_snippet_is_truncated():
    """`to_dict` cuts the snippet to 400 characters. Redacting after that cut
    would let a neighbouring secret be sliced in half and survive as a
    readable fragment."""
    r = rnd(5)
    secret = r(ALNUM, 40)
    raw = scanner.RawFinding(
        scan_id="s", target_url="https://t.test", source_url="https://t.test/a.js",
        secret_type="Generic High-Entropy Secret", raw_match="AKIAQ7W2E9R4T6Y1U3I5",
        context_snippet="x" * 380 + secret, entropy=4.0)
    v = scanner.ValidatedFinding(raw=raw, is_valid=True, confidence=90,
                                 reason="t", impact="i", public_by_design=False)
    rec = v.to_dict(also_mask=(secret,))
    assert secret[:20] not in rec["context_snippet"], \
        "a truncated tail of the neighbouring secret survived"


# ── Clean, and now guarded: the HTML report renders hostile content inertly ──

HOSTILE_HTML = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    '"><svg onload=alert(1)>',
    "<iframe src=javascript:alert(1)></iframe>",
]


@pytest.mark.parametrize("payload", HOSTILE_HTML)
def test_a_hostile_target_cannot_inject_into_the_html_report(payload):
    """The scanner reads attacker-controlled JavaScript and renders it into a
    report a human opens. Every field below is influenced by the target."""
    scan = {
        "target_url": f"https://evil.test/{payload}",
        "confirmed_findings": [{
            "secret_type": f"AWS Access Key {payload}", "raw_match": f"AKIA{payload}",
            "masked": payload, "url": f"https://evil.test/{payload}/app.js",
            "context_snippet": payload, "severity": "CRITICAL", "confidence": 95,
            "reason": payload, "impact": payload, "remediation": payload,
            "cwe": "CWE-798"}],
        "needs_review_findings": [], "informational_findings": [],
        "posture_findings": [], "discovered_endpoints": [payload],
        "associated_hosts": [payload], "storage_references": [], "errors": [payload],
    }
    html = report.generate_html_report(scan)
    assert payload not in html, "raw payload reached the report unescaped"


def test_the_report_never_renders_a_target_supplied_url_as_a_link():
    """URLs come from the scanned page, so a `javascript:` or `data:` URL in an
    href would be a click away from running in the analyst's browser. They are
    rendered as inert text instead, and that is the property to keep."""
    scan = {"target_url": "https://t.test", "confirmed_findings": [],
            "needs_review_findings": [], "informational_findings": [],
            "posture_findings": [],
            "discovered_endpoints": ["javascript:alert(1)",
                                     "data:text/html,<script>alert(1)</script>"],
            "associated_hosts": [], "storage_references": [], "errors": []}
    html = report.generate_html_report(scan)
    for anchor in re.finditer(r'<a\b[^>]*href\s*=\s*["\']?([^"\'>\s]+)', html, re.I):
        href = anchor.group(1)
        assert href.startswith(("http://", "https://", "#")), f"risky href: {href}"


# ── Clean, and now guarded: SARIF stays consumable ──────────────────────────

def test_sarif_is_structurally_valid_and_consumable():
    """SARIF is a published format read by other tools, so a malformed field
    is a silent integration failure rather than a visible error."""
    scan = {"target_url": "https://t.test", "confirmed_findings": [{
        "secret_type": "AWS Access Key", "raw_match": "AKIA***", "masked": "AKIA***",
        "url": "https://t.test/app.js", "context_snippet": "x", "severity": "CRITICAL",
        "confidence": 95, "reason": "r", "impact": "i", "remediation": "m",
        "cwe": "CWE-798"}],
        "needs_review_findings": [], "informational_findings": [],
        "posture_findings": [], "discovered_endpoints": [], "associated_hosts": [],
        "storage_references": [], "errors": []}
    out = report.generate_sarif_report(scan)
    doc = json.loads(out) if isinstance(out, str) else out

    assert doc["version"] == "2.1.0" and "$schema" in doc
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]
    assert run["tool"]["driver"]["name"] and run["tool"]["driver"]["version"]
    assert len({r["id"] for r in rules}) == len(rules), "duplicate rule ids"
    assert {r["ruleId"] for r in results} <= {r["id"] for r in rules}, \
        "a result points at a rule that is not declared"
    assert all(r.get("locations") for r in results)
    # GitHub code scanning reads security-severity as a float in 0.0-10.0; a
    # non-numeric value makes it drop the severity silently.
    for r in rules:
        sev = float(r["properties"]["security-severity"])
        assert 0.0 <= sev <= 10.0, f"{r['id']}: {sev}"


# ── Clean, and now guarded: the scanner is not an SSRF primitive ────────────

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8000/admin",
    "http://localhost/",
    "http://169.254.169.254/latest/meta-data/",   # cloud metadata
    "http://[::1]/",
    "http://0.0.0.0/",
    "http://10.0.0.5/internal",
    "http://192.168.1.1/",
    "http://172.16.0.1/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "file:///etc/passwd",
    "gopher://127.0.0.1:11211/_stats",
    "http://2130706433/",                          # decimal-encoded 127.0.0.1
    "http://0x7f000001/",                          # hex-encoded
    "http://127.1/",                               # short form
    "http://[0:0:0:0:0:ffff:127.0.0.1]/",          # IPv4-mapped IPv6
    "http://spoofed.example.com@127.0.0.1/",       # userinfo confusion
])
def test_the_guard_refuses_every_known_ssrf_shape(url):
    """A target controls the URLs this scanner is pointed at and the redirects
    it follows. The encodings below are the standard ways of smuggling a
    loopback or metadata address past a naive check."""
    with pytest.raises(netguard.BlockedTarget):
        netguard.assert_public_target(url)


@pytest.mark.parametrize("addr,forbidden", [
    ("127.0.0.1", True), ("169.254.169.254", True), ("10.1.2.3", True),
    ("::1", True), ("0.0.0.0", True), ("fd00::1", True),
    ("::ffff:127.0.0.1", True), ("8.8.8.8", False),
])
def test_address_classification(addr, forbidden):
    assert netguard.is_forbidden_address(ipaddress.ip_address(addr)) is forbidden
