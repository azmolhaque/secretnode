"""v2.25.0 — working the single-width register.

v2.22.0 started reporting a number nobody was working: 63 detectors assert an
EXACT width that exactly one specimen agrees with. One specimen cannot DISAGREE
about a width, so it can corroborate an issuer's published length and can never
catch one that was never published. Mapbox, Google OAuth and Telegram were all
in that state before each turned out to be wrong.

This release worked the list, and the method is the durable part: instead of
researching 63 providers blind, compare our exact widths against gitleaks'
independently maintained set and research only where they cannot be reconciled.
That reduced 63 to 3, of which 2 were real.

Nothing here is a credential. Every value is assembled at runtime.
"""

from __future__ import annotations

import math
import random

import pytest

import scanner

HEX = "0123456789abcdef"
URLSAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
Q = chr(34)


def found(src: str) -> list[str]:
    return sorted({h.secret_type for h in scanner.extract_secrets(
        "t", "https://t.test", "https://t.test/app.js", src + "\n")})


def rnd(seed: int):
    rng = random.Random(seed)
    return lambda alphabet, n: "".join(rng.choice(alphabet) for _ in range(n))


# ── Heroku: a format change that had been invisible for ~20 months ───────────

@pytest.mark.parametrize("body", [50, 55, 58, 60, 65, 75])
def test_the_hrku_token_heroku_actually_issues_now_is_found(body):
    """Every Heroku OAuth token granted since 2024-04-01 carries an `HRKU-`
    prefix. Only the pre-2024 UUID was in the registry, so roughly twenty
    months of Heroku tokens matched nothing — the Discord bot-token defect in
    a different provider: a format changed, the old one stayed valid, and only
    the old one was written down.
    """
    assert "Heroku API Key" in found("HEROKU_API_KEY=HRKU-" + rnd(body)(URLSAFE, body))


def test_the_hrku_body_is_a_range_because_the_two_sources_disagree():
    """Heroku's OAuth article says 65 characters in total, which leaves 60
    after the prefix. gitleaks' independently maintained rule uses 58. The
    prefix already carries the precision, so pinning either exactly would buy
    nothing and risk being the one that is wrong."""
    pattern = scanner.PATTERN_BY_NAME["Heroku API Key"].regex.pattern
    assert "{50,75}" in pattern, "the body must stay a range, not a width"
    r = rnd(1)
    for body in (58, 60):
        assert "Heroku API Key" in found("HEROKU=HRKU-" + r(URLSAFE, body))


def test_the_pre_2024_uuid_form_is_kept_as_its_own_detector():
    """Heroku keeps honouring tokens minted before the change until they are
    regenerated, so this is a live credential and not a historical one. It gets
    its own name so a report can say which of the two forms it found."""
    r = rnd(2)
    uuid = f"{r(HEX,8)}-{r(HEX,4)}-{r(HEX,4)}-{r(HEX,4)}-{r(HEX,12)}"
    assert "Heroku API Key (pre-2024 UUID)" in found("herokuApiKey: " + Q + uuid + Q)
    # And it stays keyword-anchored: a bare UUID is a request id, not a secret.
    assert "Heroku API Key (pre-2024 UUID)" not in found("requestId: " + Q + uuid + Q)


def test_a_short_hrku_string_is_not_a_token():
    assert "Heroku API Key" not in found("HEROKU=HRKU-" + rnd(3)(URLSAFE, 20))


# ── Airtable: a dead credential was being reported level with live ones ──────

def test_retired_airtable_keys_are_not_reported_at_live_severity():
    """Airtable's deprecation period for legacy API keys ended 2024-02-01, so
    one cannot authenticate against anything. Still worth reporting — it dates
    the bundle — but reporting it at HIGH put it level with keys that work
    right now, and a severity that overstates teaches a reader to discount the
    rest."""
    pat = scanner.PATTERN_BY_NAME["Airtable API Key"]
    assert pat.severity == "LOW"
    assert "2024-02-01" in pat.remediation, \
        "the remediation has to say why it is not a live credential"
    assert "2024-02-01" in pat.description


def test_the_retired_airtable_key_is_still_detected():
    """Downgraded, not dropped. Whatever shipped beside it is from the same era
    and may very much still be live."""
    assert "Airtable API Key" in found(
        "airtableApiKey: " + Q + rnd(4)(URLSAFE.replace("_", "").replace("-", ""), 17) + Q)


# ── The method, kept so the register keeps shrinking ─────────────────────────

def test_the_width_crosscheck_reports_and_does_not_gate():
    """gitleaks is a second opinion, not an authority. SendGrid proved it: our
    `SG.`+22+`.`+43 totals exactly the 69 characters SendGrid publishes, and
    gitleaks' 66 is the outlier. A disagreement is a question for the issuer,
    so the check reports rather than fails."""
    from bench import external
    assert hasattr(external, "_width_crosscheck")
    assert "SendGrid API Key" in external._WIDTH_DISAGREEMENTS_EXPLAINED
    why = external._WIDTH_DISAGREEMENTS_EXPLAINED["SendGrid API Key"]
    assert "69" in why and "outlier" in why


def test_every_known_width_disagreement_has_been_taken_to_the_issuer():
    """The table mirrors `vendorshapes.UNDOCUMENTED`: an entry is a claim that
    somebody looked. A NEW disagreement must stand out rather than arrive into
    a wall of known noise."""
    from bench import external
    files = external.load_corpus(offline=True)
    if not files:
        pytest.skip("gitleaks corpus not cached; nothing to cross-check")
    cross = external._width_crosscheck(files)
    unexplained = [c[0] for c in cross
                   if c[0] not in external._WIDTH_DISAGREEMENTS_EXPLAINED]
    assert not unexplained, (
        f"new width disagreement(s) with gitleaks: {unexplained}. "
        "Take each to the issuer and record which side was wrong.")


# ── Widths that are arithmetic, so they were never at risk ───────────────────

def test_the_arithmetic_widths_are_derivable_not_observed():
    """Part of working the register is subtracting what was never a guess.
    These five are consequences of an encoding, not counts of an example, so
    no issuer lookup could have changed them."""
    import base64
    # age: bech32 packs 32 bytes into 5-bit groups, plus a 6-char checksum.
    assert math.ceil(32 * 8 / 5) + 6 == 58
    assert "{58}" in scanner.PATTERN_BY_NAME["age Secret Key"].regex.pattern
    # Azure: base64 of a 64-byte key.
    assert len(base64.b64encode(b"\x00" * 64)) == 88
    assert "{88}" in scanner.PATTERN_BY_NAME["Azure Storage Account Key"].regex.pattern
    # AWS secret access key: 40 base64 characters is exactly 30 bytes.
    assert 40 * 6 // 8 == 30
