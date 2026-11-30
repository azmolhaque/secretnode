#!/usr/bin/env python3
"""
Full-coverage ground-truth corpus, rendered as a fetchable site.

Relationship to `bench/corpus.py`, which came first and stays: that one is a
flat list of 45 single-line samples covering 22 detectors, scored per sample
through `extract_secrets`. It is the fast regression gate and `make bench`
still runs it.

This module answers two questions that one cannot:

  • Does EVERY detector fire? All 63 are covered here, one specimen each. A
    detector nobody has ever seen fire is a detector nobody knows is broken.
  • Does the PIPELINE find them? The corpus is rendered as a small site —
    inline script, external bundle, vendor bundle, source map, JSON config —
    so a scan has to discover the asset before it can match anything. A secret
    in a bundle the spider never fetched is missed exactly as completely as one
    the regex never matched, and only an end-to-end run can tell them apart.

Every value here is SYNTHETIC. The random portions are drawn from a fixed seed
over each provider's documented alphabet, so a specimen has the right *shape*
and no relationship to any issued credential. Nothing authenticates to
anything. Same seed, same corpus, byte for byte — which is what makes a
benchmark number comparable across releases.

Three ground-truth classes, because "did it fire?" is the wrong question alone:

  secret  — must be detected. A miss is a false negative, the failure that
            matters most: an undetected credential is the product failing.
  public  — must be detected AND classified public-by-design (Stripe
            publishable key, Sentry DSN, PostHog project key). Reporting these
            as CRITICAL is how a scanner burns a client's trust.
  decoy   — must NOT be detected. Git SHAs, UUIDs, SRI hashes, minified
            identifiers, inline base64 images: what a real bundle is actually
            full of, and where precision actually dies.

`build()` self-validates before returning. A specimen that does not match the
detector it claims, or that the placeholder filter or entropy floor would drop
for an unrelated reason, is a broken measuring instrument rather than a finding
about the scanner. It has already earned its place once, catching a specimen
whose declared and embedded values differed because the RNG was called twice.
"""

from __future__ import annotations

import base64
import json
import os
import random
import string
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("SECRETNODE_API_KEY", "corpus-build")

import scanner  # noqa: E402

SEED = 20260814

UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
URLSAFE = ALNUM + "_-"
B64 = ALNUM + "+/"


@dataclass
class Specimen:
    """One planted value with a known expected outcome."""
    pattern: str          # exact name from scanner.SECRET_PATTERNS
    value: str            # the capture-group value the scanner should report
    snippet: str          # the text embedded into a corpus file
    kind: str = "secret"  # "secret" | "public"
    note: str = ""


@dataclass
class Decoy:
    """A value that must NOT be reported. Each is something a real production
    bundle genuinely contains."""
    label: str
    snippet: str
    why: str


@dataclass
class Corpus:
    specimens: list[Specimen] = field(default_factory=list)
    decoys: list[Decoy] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)   # relative path -> content

    def manifest(self) -> dict:
        return {
            "seed": SEED,
            "generator": "backend/bench/groundtruth.py",
            "note": "All values synthetic; random portions seeded. Not credentials.",
            "counts": {
                "secret": sum(1 for s in self.specimens if s.kind == "secret"),
                "public": sum(1 for s in self.specimens if s.kind == "public"),
                "decoy": len(self.decoys),
                "detectors_total": len(scanner.SECRET_PATTERNS),
            },
            "specimens": [
                {"pattern": s.pattern, "value": s.value, "kind": s.kind, "note": s.note}
                for s in self.specimens
            ],
            "decoys": [{"label": d.label, "why": d.why} for d in self.decoys],
        }


def _specimens(rng: random.Random) -> list[Specimen]:
    def r(alphabet: str, n: int) -> str:
        return "".join(rng.choice(alphabet) for _ in range(n))

    def plain(pattern: str, value: str, kind: str = "secret", note: str = "",
              tmpl: str = 'const K_{i} = "{v}";') -> Specimen:
        return Specimen(pattern=pattern, value=value, kind=kind, note=note,
                        snippet=tmpl.format(v=value, i=abs(hash(pattern)) % 9973))

    out: list[Specimen] = []
    add = out.append

    # ── Cloud / infrastructure ───────────────────────────────────────────────
    add(plain("AWS Access Key", "AKIA" + r(UPPER + DIGITS, 16)))
    add(plain("AWS Bedrock API Key", "ABSK" + r(B64, 140)))
    v = r(ALNUM + "/+", 40)
    add(Specimen("AWS Secret Access Key", v, f'const awsSecretAccessKey = "{v}";'))
    add(plain("Google Cloud API Key", "AIza" + r(ALNUM + "-_", 35)))
    v = r(HEX, 40)
    add(Specimen("GCP Service Account Key (JSON)", v,
                 f'{{"type":"service_account","private_key_id": "{v}"}}'))
    v = r(B64, 88)
    add(Specimen("Azure Storage Account Key", v,
                 f'DefaultEndpointsProtocol=https;AccountKey={v};'))
    add(plain("DigitalOcean PAT", "dop_v1_" + r(HEX, 64)))
    add(plain("HashiCorp Vault Token", "hvs." + r(URLSAFE, 28)))
    add(plain("Terraform Cloud Token",
              r(LOWER + DIGITS, 14) + ".atlasv1." + r(URLSAFE, 61) + r(ALNUM, 1)))
    add(plain("Cloudflare API Token", "cfat_" + r(URLSAFE, 36)))
    add(plain("Cloudflare Origin CA Key",
              "v1.0-" + r(HEX, 24) + "-" + r(HEX, 146)))
    add(plain("Heroku API Key (pre-2024 UUID)",
              f"{r(HEX, 8)}-{r(HEX, 4)}-{r(HEX, 4)}-{r(HEX, 4)}-{r(HEX, 12)}",
              tmpl='const herokuApiKey = "{v}";'))

    # ── Source control / package registries ──────────────────────────────────
    add(plain("GitHub Personal Access Token", "ghp_" + r(ALNUM, 36)))
    add(plain("GitHub OAuth Token", "gho_" + r(ALNUM, 36)))
    add(plain("GitHub Fine-Grained PAT", "github_pat_" + r(ALNUM + "_", 82)))
    add(plain("GitHub Server/Refresh Token", "ghs_" + r(ALNUM, 36)))
    add(plain("GitLab Personal Access Token",
              "glpat-" + r(ALNUM + "_-", 19) + r(ALNUM, 1)))
    add(plain("GitLab Token (non-PAT)",
              "glrt-" + r(ALNUM + "_-", 19) + r(ALNUM, 1)))
    add(plain("npm Access Token", "npm_" + r(ALNUM, 36)))
    add(plain("PyPI Upload Token", "pypi-AgEIcHlwaS" + r(URLSAFE, 56)))

    v = r(ALNUM + "-_", 40)
    add(Specimen("OAuth Client Secret", v,
                 f'{{"client_id":"app-1234","client_secret":"{v}"}}'))

    # ── AI / ML providers ────────────────────────────────────────────────────
    add(plain("OpenAI API Key", "sk-" + r(URLSAFE, 20) + "T3BlbkFJ" + r(URLSAFE, 20)))
    add(plain("OpenAI Service Account Key", "sk-svcacct-" + r(URLSAFE, 28)))
    add(plain("Anthropic API Key", "sk-ant-" + r(URLSAFE, 40)))
    add(plain("Groq API Key", "gsk_" + r(ALNUM, 52)))
    add(plain("Hugging Face Access Token", "hf_" + r(ALNUM, 36)))
    add(plain("Hugging Face Organization Token",
              "api_org_" + r(string.ascii_letters, 34)))
    add(plain("Replicate API Token", "r8_" + r(ALNUM, 40)))
    add(plain("Perplexity API Key", "pplx-" + r(ALNUM, 40)))
    add(plain("xAI API Key", "xai-" + r(ALNUM, 72)))
    add(plain("OpenRouter API Key", "sk-or-v1-" + r(HEX, 64)))
    add(plain("ElevenLabs API Key", "sk_" + r(HEX, 48)))
    add(plain("LangSmith API Key", "lsv2_pt_" + r(HEX, 32) + "_" + r(HEX, 10)))
    add(plain("Pinecone API Key", "pcsk_" + r(ALNUM + "_", 60)))

    # ── SaaS / comms / payments ──────────────────────────────────────────────
    add(plain("Slack Webhook",
              f"https://hooks.slack.com/services/T{r(ALNUM, 10)}/B{r(ALNUM, 10)}/{r(ALNUM, 24)}"))
    add(plain("Slack Token", "xoxb-" + r(DIGITS, 13) + "-" + r(ALNUM, 24)))
    add(plain("Slack App-Level Token",
              "xapp-1-" + r(UPPER + DIGITS, 11) + "-" + r(DIGITS, 13) + "-" + r(HEX, 40)))
    add(plain("Discord Bot Token",
              "M" + r(URLSAFE, 23) + "." + r(URLSAFE, 6) + "." + r(URLSAFE, 30)))
    add(plain("Telegram Bot Token", r(DIGITS, 10) + ":" + r(URLSAFE, 35)))
    add(plain("SendGrid API Key", "SG." + r(URLSAFE, 22) + "." + r(URLSAFE, 43)))
    add(plain("Mailgun API Key", "key-" + r(ALNUM, 32)))
    add(plain("Stripe Secret Key", "sk_live_" + r(ALNUM, 28)))
    add(plain("Square Access Token", "EAAA" + r(URLSAFE, 60)))
    add(plain("Shopify Access Token", "shpat_" + r(ALNUM, 32)))
    v = r(HEX, 32)
    add(Specimen("Twilio Auth Token", v, f'const twilioAuthToken = "{v}";'))
    add(plain("Linear API Key", "lin_api_" + r(ALNUM, 40)))
    add(plain("Notion Integration Token", "ntn_" + r(ALNUM, 46)))
    add(plain("Figma Personal Access Token", "figd_" + r(URLSAFE, 42)))
    add(plain("Postman API Key", "PMAK-" + r(HEX, 24) + "-" + r(HEX, 34)))
    add(plain("Doppler Token", "dp.pt." + r(ALNUM, 42)))
    add(plain("Supabase Access Token", "sbp_" + r(HEX, 40)))
    add(plain("Supabase Secret Key", "sb_secret_" + r(URLSAFE, 28)))
    add(plain("Databricks Token", "dapi" + r(HEX, 32)))
    add(plain("Grafana Service Account Token", "glsa_" + r(ALNUM, 32) + "_" + r(HEX, 8)))
    add(plain("Grafana Cloud Access Token", "glc_" + r(B64, 48)))
    add(plain("Grafana Legacy API Key", "eyJrIjoi" + r(B64, 80)))
    add(plain("New Relic API Key", "NRAK-" + r(UPPER + DIGITS, 27)))
    v = r(HEX, 32)
    add(Specimen("Datadog API Key", v, f'datadog: {{ apiKey: "{v}" }},'))
    add(plain("Google OAuth Client Secret", "GOCSPX-" + r(URLSAFE, 28)))
    add(plain("Firebase Cloud Messaging Key",
              "AAAA" + r(URLSAFE, 7) + ":" + r(URLSAFE, 140)))

    # ── Credentials in URIs / headers / key blocks ───────────────────────────
    add(plain("Database Connection URI",
              f"postgresql://svc_reporting:{r(ALNUM, 22)}@db.internal.acme.test:5432/analytics"))
    add(plain("Basic-Auth URL Credentials",
              f"https://deploy:{r(ALNUM, 18)}@artifacts.acme.test/release/latest.tar.gz"))
    v = "Bearer " + r(URLSAFE + ".", 44)
    add(Specimen("Bearer Token", v.split(" ", 1)[1],
                 f'headers: {{ Authorization: "{v}" }},'))
    add(plain("JWT Token",
              "eyJ" + r(URLSAFE, 30) + "." + r(URLSAFE, 60) + "." + r(URLSAFE, 43)))
    add(Specimen("Private Key Block", "-----BEGIN RSA PRIVATE KEY-----",
                 "-----BEGIN RSA PRIVATE KEY-----\n"
                 + "\n".join(r(B64, 64) for _ in range(4))
                 + "\n-----END RSA PRIVATE KEY-----"))
    add(Specimen("PGP Private Key Block", "-----BEGIN PGP PRIVATE KEY BLOCK-----",
                 "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
                 + "\n".join(r(B64, 64) for _ in range(3))
                 + "\n-----END PGP PRIVATE KEY BLOCK-----"))
    v = r(ALNUM, 36)
    add(Specimen("Generic High-Entropy Secret", v, f'const sessionSecret = "{v}";'))

    # ── Public-by-design: detected, but must not be reported as CRITICAL ─────
    add(plain("Stripe Test Key", "sk_test_" + r(ALNUM, 32)))
    add(plain("Stripe Publishable Key", "pk_live_" + r(ALNUM, 28), kind="public",
              note="Publishable key: designed to ship in the browser."))
    v = f"https://{r(HEX, 32)}@o4504.ingest.sentry.io/4506"
    add(Specimen("Sentry DSN", v, f'Sentry.init({{ dsn: "{v}" }});', kind="public",
                 note="DSN is a public write-only endpoint; allows event injection only."))
    add(plain("PostHog Project API Key", "phc_" + r(ALNUM, 43), kind="public",
              note="Project key is published to every browser by design."))

    # Appended LAST on purpose. Every specimen draws from one shared RNG, so
    # inserting one mid-list shifts every value after it — which is how adding a
    # detector once pushed the Terraform sample onto a trailing `-` its own \b
    # excludes, and broke a corpus that had nothing to do with the change.
    #
    # Not `plain()`: the value is nothing on its own. The name is the entire
    # signal, so the specimen has to carry the assignment that a build inlines.
    v = r(ALNUM, 30)
    add(Specimen("Framework Public Env Secret", v,
                 f'NEXT_PUBLIC_APP_CLIENT_SECRET="{v}"'))
    # Also appended last, same RNG reason. Deliberately NOT 50 characters — the
    # one observed key was 50, and the detector is bounded 30-200 precisely so it
    # does not encode a length nobody has specified.
    add(plain("Google AI Studio API Key", "AQ." + r(URLSAFE, 44)))

    # v2.15.0 providers, transcribed from gitleaks' published regexes. Appended
    # last for the same shared-RNG reason as everything above.
    add(plain("Adobe Client Secret", "p8e-" + r(ALNUM, 32)))
    add(plain("Alibaba Access Key ID", "LTAI" + r(ALNUM, 20)))
    add(plain("Artifactory API Key", "AKCp" + r(ALNUM, 69)))
    add(plain("Atlassian API Token", "ATATT3xFfGF0" + r(ALNUM, 120)))
    add(plain("Defined Networking API Token",
              "dnkey-" + r(ALNUM, 26) + "-" + r(ALNUM, 52)))
    add(plain("Dynatrace API Token",
              "dt0c01." + r(ALNUM, 24) + "." + r(ALNUM, 64)))
    add(plain("Intra42 Client Secret", "s-s4t2ud-" + r(HEX, 64)))
    add(plain("PlanetScale API Token", "pscale_tkn_" + r(ALNUM, 40)))
    add(plain("PlanetScale OAuth Token", "pscale_oauth_" + r(ALNUM, 40)))
    add(plain("PlanetScale Password", "pscale_pw_" + r(ALNUM, 40)))
    add(plain("RubyGems API Token", "rubygems_" + r(HEX, 48)))
    add(plain("Brevo (Sendinblue) API Token",
              "xkeysib-" + r(HEX, 64) + "-" + r(ALNUM, 16)))

    # v2.16.0 providers. Appended last, same shared-RNG reason as every block
    # above: a specimen inserted higher up shifts every value after it.
    # Module-level UPPER is letters only; 1Password's groups are alphanumeric.
    UPPER_NUM = UPPER + DIGITS
    BECH32 = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"

    # Structure-anchored: the prefix is the whole discriminator.
    add(plain("Artifactory Reference Token", "cmVmd" + r(ALNUM, 59)))
    add(plain("age Secret Key", "AGE-SECRET-KEY-1" + r(BECH32, 58)))
    add(plain("1Password Service Account Token", "ops_eyJ" + r(B64, 260)))
    add(plain("1Password Secret Key",
              # The whitepaper's grouping: A3-<6>-<11>-<5>-<5>-<5>. The other
              # accepted form splits the 11 into <6>-<5>; both are the same key.
              "A3-" + r(UPPER_NUM, 6) + "-" + r(UPPER_NUM, 11) + "-"
              + r(UPPER_NUM, 5) + "-" + r(UPPER_NUM, 5) + "-" + r(UPPER_NUM, 5)))
    add(plain("Airtable Personal Access Token",
              "pat" + r(ALNUM, 14) + "." + r(HEX, 64)))
    add(plain("Sourcegraph Access Token", "sgp_" + r(HEX, 16) + "_" + r(HEX, 40)))
    # Mapbox tokens are JWTs, and the payload encodes the account name — so its
    # length varies with the account and a fixed width is a snapshot, not a
    # format. The v2.16.0 specimen was 60 random characters because the DETECTOR
    # said 60, and both scored 1.000 while matching no real token. Built from the
    # documented structure now: `pk.` + base64url of a claims object + signature.
    def _mapbox(prefix: str, account: str) -> str:
        claims = base64.urlsafe_b64encode(
            json.dumps({"u": account, "a": r(LOWER + DIGITS, 25)}).encode()
        ).decode().rstrip("=")
        return f"{prefix}.{claims}.{r(URLSAFE, 22)}"

    # Public by design: a pk. token has to reach the browser for a map to draw.
    add(plain("Mapbox Public Token", _mapbox("pk", "acme-maps"), kind="public",
              note="Mapbox client-side token; restrict by URL rather than hide."))
    # The half that must never leave a server: it can revoke the others.
    add(plain("Mapbox Secret Token", _mapbox("sk", "acme-maps")))

    # A cookie, not a token — it carries its own `name=` and cannot be `plain()`.
    add(Specimen("GitLab Session Cookie", "_gitlab_session=" + (gl := r(HEX, 32)),
                 f'document.cookie = "_gitlab_session={gl}; path=/";'))
    # A marker rather than a value: the finding is the document it announces.
    add(Specimen("GCP Service Account JSON", '"type": "service_account"',
                 '{"type": "service_account", "project_id": "acme-prod-1421"}'))

    # Keyword-anchored. The value has no shape of its own, so each specimen has
    # to carry the provider name that makes it findable — which is exactly the
    # property being measured.
    def ctx(pattern: str, keyword: str, value: str, kind: str = "secret",
            note: str = "") -> None:
        add(Specimen(pattern, value, f'{keyword}: "{value}",', kind=kind, note=note))

    # Spelled `<provider>Secret`, not `<provider>ClientSecret`. The registry has
    # carried a generic `OAuth Client Secret` detector since long before these,
    # anchored on the literal `client_secret`, and it claims that spelling first.
    # Both names are correct for the same value, so the overlap is harmless — but
    # a specimen another detector answers measures that detector, not this one.
    # What these three genuinely add is the provider-named spelling, which the
    # `client_secret` anchor does not see at all.
    ctx("Discord Client Secret", "discordSecret", r(URLSAFE, 32))
    ctx("Discord Client ID", "discordClientId", r(DIGITS, 18), kind="public",
        note="OAuth client IDs ship in every authorization URL by design.")
    ctx("Asana Client Secret", "asanaSecret", r(ALNUM, 32))
    ctx("Asana Client ID", "asanaClientId", r(DIGITS, 16), kind="public",
        note="OAuth client IDs ship in every authorization URL by design.")
    ctx("LinkedIn Client Secret", "linkedInSecret", r(ALNUM, 16))
    ctx("LinkedIn Client ID", "linkedInClientId", r(ALNUM, 14), kind="public",
        note="OAuth client IDs ship in every authorization URL by design.")
    ctx("Cohere API Token", "cohereApiKey", r(ALNUM, 40))
    ctx("Confluent Secret Key", "confluentSecret", r(ALNUM, 64))
    ctx("Confluent Access Token", "confluentAccessToken", r(ALNUM, 16))
    ctx("KuCoin Secret Key", "kucoinSecret",
        r(HEX, 8) + "-" + r(HEX, 4) + "-" + r(HEX, 4) + "-" + r(HEX, 4) + "-" + r(HEX, 12))
    ctx("KuCoin Access Token", "kucoinAccessToken", r(HEX, 24))
    ctx("Airtable API Key", "airtableApiKey", r(ALNUM, 17))
    ctx("Sourcegraph Access Token (legacy)", "sourcegraphToken", r(HEX, 40))

    # v2.17.0: the unprefixed Cloudflare forms. The vendor-shape corpus reported
    # a plain 40-character Cloudflare token reaching nothing but the generic
    # catch-all, because the only Cloudflare detector demanded a prefix.
    ctx("Cloudflare API Token (unprefixed)", "cloudflareApiToken", r(ALNUM + "_", 40))
    ctx("Cloudflare Global API Key", "cloudflareGlobalKey", r(HEX, 37))
    add(plain("Twilio API Key SID", "SK" + r(HEX, 32)))

    # v2.24.0: two credentials that leak in exactly the asset class this scanner
    # reads, and that nothing in the registry could see. Appended LAST, same
    # shared-RNG reason as every block above.
    #
    # Cloudinary's whole credential travels as one copy-pasteable string,
    # because that is how Cloudinary tells you to configure the SDK — which is
    # why it reaches bundled frontend builds intact.
    add(Specimen(
        "Cloudinary URL",
        v := f"cloudinary://{r(DIGITS, 15)}:{r(ALNUM, 27)}@acme-media",
        f'cloudinary.config({{ url: "{v}" }});'))
    # Keyword-anchored: 32 hex characters are every MD5 in the bundle, so the
    # provider name is the entire discriminator.
    ctx("Algolia API Key", "algoliaApiKey", r(HEX, 32))

    # The Heroku token Heroku actually issues now. Appended last, same shared-RNG
    # reason. 60 is Heroku's stated 65 minus the prefix; the detector accepts a
    # range because gitleaks says 58 and the prefix is what discriminates.
    add(plain("Heroku API Key", "HRKU-" + r(URLSAFE, 60)))
    return out


def _decoys(rng: random.Random) -> list[Decoy]:
    def r(alphabet: str, n: int) -> str:
        return "".join(rng.choice(alphabet) for _ in range(n))

    return [
        Decoy("aws-doc-example", 'const k = "AKIAIOSFODNN7EXAMPLE";',
              "AWS's own documentation key; shape-valid, must be allowlisted"),
        Decoy("placeholder-token", 'const t = "YOUR_API_KEY_HERE";',
              "Literal placeholder"),
        # Assembled at runtime rather than written as a literal. Spelled out in
        # full, GitHub's own push protection blocks the commit — its Stripe
        # detector matches sk_live_ + 24 characters even when all 24 are "x".
        # A corpus that cannot be committed is not a corpus, and the decoy is
        # identical once built.
        Decoy("masked-secret", 'api_key = "sk_' + 'live_' + 'x' * 24 + '"',
              "Masked in docs; the x-run filter must catch it"),
        Decoy("git-sha", f'const COMMIT = "{r(HEX, 40)}";',
              "40-hex git SHA — same shape as an AWS secret, in every build"),
        Decoy("uuid-v4", f'requestId: "{r(HEX,8)}-{r(HEX,4)}-4{r(HEX,3)}-a{r(HEX,3)}-{r(HEX,12)}"',
              "UUID, high entropy, ubiquitous, never a credential"),
        Decoy("sri-hash", f'<script src="/v.js" integrity="sha384-{r(B64, 64)}"></script>',
              "Subresource Integrity hash — base64, high entropy, public by definition"),
        Decoy("inline-png", f'background:url(data:image/png;base64,{r(B64, 300)}==)',
              "Inline image; long base64 blob that decodes to binary"),
        Decoy("webpack-chunkmap",
              't={179:"a3f9c2b1",204:"7e1d8f04",561:"c02b9ee7"},'
              'n.u=e=>"static/js/"+e+"."+t[e]+".chunk.js"',
              "Webpack chunk manifest — hex-ish tokens the entropy filter may like"),
        Decoy("npm-integrity", f'"integrity": "sha512-{r(B64, 86)}=="',
              "Lockfile integrity field"),
        Decoy("ga-measurement-id", 'gtag("config", "G-4XZ8QW2LMN");',
              "Public analytics identifier"),
        Decoy("public-pem",
              "-----BEGIN PUBLIC KEY-----\n" + r(B64, 64) + "\n-----END PUBLIC KEY-----",
              "PUBLIC key block must not trip the PRIVATE key detector"),
        Decoy("minified-identifiers",
              "function a(e,t,n,r,i,o,s,c){return e+t+n+r+i+o+s+c}"
              "var Kj9dPqLm2XvRt=1,Nb7wYcHs4TgFu=2,Zx3mVkQr8JpWd=3;",
              "Minified symbol soup — long, mixed-case, no real randomness source"),
        Decoy("css-content-hash", 'href="/static/css/main.a3f9c2b1e4d07f56.css"',
              "Content-addressed asset filename"),
        Decoy("base64-json-config",
              'const cfg = JSON.parse(atob("eyJlbnYiOiJwcm9kIiwicmVnaW9uIjoiZXUtd2VzdC0xIn0="));',
              "Base64 config the decoder will open — contains no credential"),
        Decoy("lorem-high-entropy", f'const nonce = "{r(ALNUM, 32)}";',
              "A genuine high-entropy value that is not a secret: a CSP nonce"),
        # Appended last: decoys draw from the same RNG as the specimens, so an
        # insertion higher up shifts every value after it.
        #
        # The Basic-Auth URL detector used to match ACROSS a string boundary,
        # because its character classes excluded only `/` and whitespace. This
        # is the shape of every package.json, and it produced a fabricated HIGH
        # finding: `https://acme.com","author":"dev@acme.com`. It survived
        # because the false positive needs a base URL with NO path — which is
        # exactly the form a config object holds.
        # A JWT whose header segment happens to end in `AQ`, so the payload
        # separator produces the literal `AQ.` followed by base64url. The `\b`
        # in the AI Studio pattern is the only thing standing between this and a
        # CRITICAL false positive on a token type that is in nearly every bundle.
        Decoy("jwt-segment-ending-aq",
              'const t="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCAQ.'
              'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0";',
              "JWT boundary yields a literal AQ. — must not read as an AI Studio key"),
        Decoy("url-then-email",
              '{"homepage":"https://acme.com","author":"dev@acme.com",'
              '"apiBase":"https://api.acme.com","support":"help@acme.com"}',
              "Path-less base URLs beside emails — must not read as basic-auth credentials"),
    ]


def build() -> Corpus:
    """Generate the corpus and prove it is a valid measuring instrument."""
    rng = random.Random(SEED)
    corpus = Corpus(specimens=_specimens(rng), decoys=_decoys(rng))
    _self_validate(corpus)
    corpus.files = _render_files(corpus)
    return corpus


def _self_validate(corpus: Corpus) -> None:
    known = {p.name for p in scanner.SECRET_PATTERNS}
    problems: list[str] = []
    seen: set[str] = set()

    for s in corpus.specimens:
        if s.pattern not in known:
            problems.append(f"{s.pattern}: not a registered detector")
            continue
        if s.pattern in seen:
            problems.append(f"{s.pattern}: duplicated specimen")
        seen.add(s.pattern)

        pat = scanner.PATTERN_BY_NAME[s.pattern]
        m = pat.regex.search(s.snippet)
        if not m:
            problems.append(f"{s.pattern}: snippet does not match its own detector")
            continue
        got = m.group(1) if m.lastindex else m.group(0)
        if got != s.value:
            problems.append(
                f"{s.pattern}: declared value != captured value ({s.value!r} vs {got!r})")
        if scanner.is_benign_placeholder(s.value):
            problems.append(f"{s.pattern}: value would be dropped as a placeholder")
        # The same two questions the scanner asks, asked the same way. This used
        # a single absolute floor for both classes, which meant the corpus could
        # certify a specimen the scanner would then drop — or, worse, fail to
        # warn about one it would.
        if pat.entropy_gated:
            ent = scanner.shannon_entropy(s.value)
            if ent < scanner.MIN_ENTROPY_THRESHOLD:
                problems.append(
                    f"{s.pattern}: entropy {ent:.2f} below floor "
                    f"{scanner.MIN_ENTROPY_THRESHOLD}")
        elif scanner.looks_degenerate(s.value):
            problems.append(f"{s.pattern}: value would be dropped as degenerate filler")

    missing = known - seen
    if missing:
        problems.append(f"detectors with no specimen: {sorted(missing)}")

    for d in corpus.decoys:
        if not d.snippet.strip():
            problems.append(f"decoy {d.label}: empty")

    if problems:
        raise AssertionError(
            "Corpus is not a valid measuring instrument:\n  - " + "\n  - ".join(problems))


def _render_files(corpus: Corpus) -> dict[str, str]:
    """Spread the corpus across the asset shapes a real scan has to find, so the
    HTTP mode measures discovery and not just regexes."""
    secrets = [s for s in corpus.specimens if s.kind == "secret"]
    publics = [s for s in corpus.specimens if s.kind == "public"]

    third = max(1, len(secrets) // 3)
    in_app, in_vendor, in_map = secrets[:third], secrets[third:2 * third], secrets[2 * third:]

    def block(items: list[Specimen]) -> str:
        return "\n".join(s.snippet for s in items)

    app_js = ("/* corpus: application bundle */\n(function(){\n"
              f"{block(in_app)}\n{block(publics)}\n}})();\n"
              "//# sourceMappingURL=app.js.map\n")

    vendor_js = ("/* corpus: vendor bundle — decoys live here */\n"
                 + "\n".join(d.snippet for d in corpus.decoys) + "\n"
                 + block(in_vendor) + "\n")

    source_map = json.dumps({
        "version": 3,
        "file": "app.js",
        "sources": ["src/config.ts"],
        "sourcesContent": ["// original source\n" + block(in_map)],
        "mappings": "AAAA",
    })

    config_json = json.dumps({
        "env": "production",
        "notes": "corpus config asset",
        "values": [s.value for s in in_app[:3]],
    }, indent=2)

    index_html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>SecretNode benchmark corpus</title>\n"
        "<script src='/app.js'></script>\n"
        "<script src='/vendor.js'></script>\n"
        "<link rel='preload' href='/fonts/x.woff2' as='font' type='font/woff2' crossorigin>\n"
        "</head><body><h1>Benchmark corpus</h1>\n<script>\n"
        "window.__INITIAL_STATE__ = "
        + json.dumps({"session": {"token": secrets[0].value}}) + ";\n"
        "</script>\n<a href='/config.json'>config</a>\n</body></html>\n"
    )

    return {
        "index.html": index_html,
        "app.js": app_js,
        "vendor.js": vendor_js,
        "app.js.map": source_map,
        "config.json": config_json,
    }


def write(dest: Path) -> Corpus:
    corpus = build()
    dest.mkdir(parents=True, exist_ok=True)
    for rel, content in corpus.files.items():
        (dest / rel).write_text(content, encoding="utf-8")
    (dest / "manifest.json").write_text(
        json.dumps(corpus.manifest(), indent=2), encoding="utf-8")
    return corpus


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("bench-corpus")
    c = write(out)
    m = c.manifest()["counts"]
    print(f"Corpus written to {out}/")
    print(f"  {m['secret']} secret + {m['public']} public specimens "
          f"covering {m['secret'] + m['public']}/{m['detectors_total']} detectors")
    print(f"  {m['decoy']} decoys across {len(c.files)} files")
