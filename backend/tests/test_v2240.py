"""v2.24.0 — two credentials this scanner's own asset class leaks, and a
measurement that had been quietly skipping.

The detectors here were chosen by testing a hypothesis rather than by browsing
a provider list: this tool reads PUBLIC WEB ASSETS, so the interesting gap is
credentials that characteristically end up in a shipped bundle. Ten were tried;
eight produced nothing at all and one produced the wrong provider's name.

Nothing here is a credential. Every value is assembled at runtime.
"""

from __future__ import annotations

import pathlib
import random
import tomllib

import pytest

import scanner

HEX = "0123456789abcdef"
DIGITS = "0123456789"
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
ROOT = pathlib.Path(__file__).resolve().parents[2]


def found(src: str) -> list[str]:
    return sorted({h.secret_type for h in scanner.extract_secrets(
        "t", "https://t.test", "https://t.test/app.js", src + "\n")})


def rnd(seed: int):
    rng = random.Random(seed)
    return lambda alphabet, n: "".join(rng.choice(alphabet) for _ in range(n))


# ── Cloudinary: the whole credential travels as one string ───────────────────

@pytest.mark.parametrize("seed,key_len,secret_len,cloud", [
    (1, 15, 27, "acme-media"),
    (2, 9, 16, "c1"),
    (3, 20, 48, "acme-production-media-eu"),
])
def test_a_cloudinary_url_is_found_whatever_the_part_lengths(seed, key_len, secret_len, cloud):
    """Cloudinary documents the STRUCTURE of CLOUDINARY_URL and no length for
    any of its three parts. Its CLI example uses a 15-digit key and a
    27-character secret; encoding that would repeat the Mapbox mistake, so the
    scheme carries the precision and the widths are left alone.
    """
    r = rnd(seed)
    url = f"cloudinary://{r(DIGITS, key_len)}:{r(ALNUM, secret_len)}@{cloud}"
    assert "Cloudinary URL" in found(f'cloudinary.config({{ url: "{url}" }});')


def test_cloudinary_delivery_urls_are_not_credentials():
    """res.cloudinary.com URLs are in every page that shows an image. The
    credential form has `key:secret@`; a delivery URL has neither."""
    assert "Cloudinary URL" not in found(
        'const img = "https://res.cloudinary.com/demo/image/upload/v1/sample.jpg";')
    assert "Cloudinary URL" not in found(
        'const u = process.env.CLOUDINARY_URL;')


# ── Algolia: named for what it can actually tell you ─────────────────────────

@pytest.mark.parametrize("src", [
    'algoliasearch("XJ3K2PQ9ZW", "{v}")',
    'const ALGOLIA_API_KEY = "{v}";',
    'ALGOLIA_API_KEY={v}',
])
def test_an_algolia_key_is_found_when_the_provider_name_is_beside_it(src):
    assert "Algolia API Key" in found(src.format(v=rnd(4)(HEX, 32)))


def test_a_bare_32_hex_run_is_not_an_algolia_key():
    """Without the keyword this detector must stay silent: 32 hex characters is
    every MD5, every ETag and every cache key in the bundle. Algolia publishes
    no shape at all, so the provider name is the entire discriminator."""
    assert "Algolia API Key" not in found(f'const etag = "{rnd(6)(HEX, 32)}";')
    assert "Algolia API Key" not in found('const ALGOLIA_APP_ID = "XJ3K2PQ9ZW";')


def test_the_algolia_detector_does_not_claim_to_know_which_key_it_found():
    """An admin key and a search-only key are the same 32 characters, and the
    search-only one is MEANT to ship in frontend code. The detector therefore
    must not be named "Admin": that is a claim its evidence cannot support, and
    a finding that overstates itself teaches a reader to discount the ones that
    do not. The remediation has to carry the distinction instead.
    """
    assert "Algolia API Key" in scanner.PATTERN_BY_NAME
    assert "Algolia Admin" not in " ".join(scanner.PATTERN_BY_NAME)
    rem = scanner.PATTERN_BY_NAME["Algolia API Key"].remediation.lower()
    assert "search-only" in rem, "remediation must explain the ambiguity"
    assert "dashboard" in rem, "remediation must say how to tell them apart"


# ── The mis-attribution: sk_live_ is not uniquely Stripe ─────────────────────

def test_a_clerk_secret_key_still_matches_the_stripe_detector():
    """Recorded, not fixed, because it cannot be fixed by shape. Clerk issues
    `sk_live_`/`sk_test_` keys that are alphanumeric exactly like Stripe's, so
    no regex separates them. What CAN be fixed is the report sending someone to
    the wrong console, and that is what the remediation now handles.
    """
    clerk = "sk_live_" + rnd(7)(ALNUM, 48)
    assert "Stripe Secret Key" in found(f'CLERK_SECRET_KEY={clerk}')


def test_the_stripe_remediation_names_the_ambiguity_before_telling_anyone_to_rotate():
    """A key rotated at the wrong provider leaves the real one live, and the
    reader walks away believing they have closed the hole."""
    rem = scanner.PATTERN_BY_NAME["Stripe Secret Key"].remediation
    assert "Clerk" in rem
    # It has to come first: advice read top-down must not start with the wrong
    # console and qualify itself afterwards.
    assert rem.index("Clerk") < rem.index("Stripe dashboard")


# ── The measurement that had been skipping ───────────────────────────────────

def test_skipped_tests_are_visible_in_every_run():
    """`-q` alone hides skips. The prefilter soundness check over the external
    corpus skipped in CI for several releases without anyone seeing it — the
    release that rewrote that very rule included. A skip is a test that did not
    run, and that belongs in the summary."""
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "-rs" in cfg["tool"]["pytest"]["ini_options"]["addopts"]


def test_ci_primes_the_external_corpus_before_running_the_suite():
    """Otherwise the clean checkout has no cache and the check silently skips."""
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "Prime the external corpus" in ci
    assert ci.index("Prime the external corpus") < ci.index("Run test suite"), \
        "priming after the suite would prime nothing in time"


def test_ci_fails_when_the_external_corpus_measured_nothing():
    """`bench.external` exits 0 on an unavailable corpus, which is right for a
    developer offline and wrong for CI, where a green step that measured
    nothing looks exactly like one that measured everything."""
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    mk = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "bench-external-strict" in ci
    assert "--require-corpus" in mk


def test_require_corpus_turns_an_unmeasured_run_into_a_failure():
    """The flag itself, exercised rather than assumed."""
    import subprocess
    import sys
    res = subprocess.run(
        [sys.executable, "-m", "bench.external", "--offline", "--require-corpus"],
        cwd=ROOT / "backend", capture_output=True, text=True,
        env={"PATH": "/usr/bin:/bin", "SECRETNODE_API_KEY": "t",
             # --offline keeps this off the network; the bogus cache path is
             # what makes the corpus unavailable, deterministically.
             "EXTERNAL_CORPUS_CACHE": "/nonexistent/no-such-corpus.json"},
    )
    assert res.returncode == 1, res.stdout[-400:]
    assert "not a pass" in res.stdout
