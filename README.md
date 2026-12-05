# XSS scanner

Async reflected/stored XSS scanner (httpx + BeautifulSoup + Playwright
confirmation). Crawls a target, enumerates parameters, probes reflection
contexts, fires context-tailored exploits with WAF-evasion variants, and
also tests stored XSS, reflected POST params, header injection, DOM XSS
and blind XSS. Findings are reported to Telegram and written to a JSON
report file.

## Authorisation warning

Only test sites you own or have written permission to test. Scanning a
site without authorisation may be illegal. The scanner sends real
payloads at real targets; make sure every target in `targets.txt` is
in scope before you run it.

## Keylogger payload

The exploit payload is a keylogger: when it executes it sets
`window.__hk` (the confirmation marker) and exfiltrates keystrokes,
form submissions, cookies, storage and clipboard content to the
configured Telegram bot. It must only ever fire on in-scope targets.
Never point it at a site you are not authorised to test, and treat any
captured credentials as sensitive data.

## Setup

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m playwright install chromium
cp env.example .env   # then fill in your Telegram bot token + chat id
```

Python 3.9+ (the code stays 3.9-compatible). Tests run from this
directory.

## Commands

```sh
# scan the targets in targets.txt (default), write a JSON report
.venv/bin/python main.py

# scan a different target file, choose the report path
.venv/bin/python main.py my-targets.txt --output results.json

# see what would be probed, without sending anything
.venv/bin/python main.py --dry-run

# route traffic through a proxy (e.g. Burp)
.venv/bin/python main.py --proxy http://127.0.0.1:8080

# run the test suite (local echo server on 127.0.0.1 only;
# no real website is touched)
.venv/bin/python -m unittest test_scanner -v
```

Findings go to Telegram (if configured) and to
`xss-results-<timestamp>.json` in the working directory. Findings
marked `probe-only` mean the probe string reflected but no exploit
variant did — reflection intel, not a confirmed vulnerability.
Blind findings are marked `sent` and are never auto-confirmed: check
your collaborator inbox for the token.

`targets.txt` holds one URL per line.

## Features

### Probe pipeline (per GET parameter)

For each parameter the scanner detects the reflection context
(`html`, `attr_dq`, `attr_sq`, `js_string`, `js_string_sq`,
`js_block`, `href`, `src`) and tries variants in order until one
reflects: raw exploit, evasion variants, per-context mutations,
JS-obfuscated loaders, community payloads, then a split-across-two-
params attempt when another reflective param is available. A raw
JS-string reflection only counts when its breakout actually
terminates the string (checked with `_breakout_executes` — a payload
sitting in a comment, a JSON data island or an escaped string is
not a hit). The same breakout check now applies to every candidate
in a JS string context, not just the raw and mutated ones.

### Per-context payload mutation (`mutate.py`)

After the evasion variants, the scanner tries mutated templates:
the same confirmation core (`{{EXFIL}}` loader) with a different
breakout, wrapper or terminator for the detected context —
terminator variants for JS strings (`\n//`, `/*x*/`, bare `\n`,
`//x`, `void 0;//`), whitespace and script-close breakouts,
tag variants for HTML (svg-onload, details-toggle, body-onload,
input/select-focus, video-source, iframe-srcdoc, math-script, img
quote/slash/tab variants), attribute breakouts, JS-block case and
comment variants, and href case/tab/newline/entity/data-URI
variants. Mutations are deterministic (fixed order, no randomness),
deduped against the base template and each other, and capped at
`MAX_MUTATIONS_PER_PARAM` (default 8) per parameter. When a CSP
analysis is available, mutations the policy provably blocks are
skipped (the `javascript:` href mutations when inline scripts are
blocked, the `data:` mutation when `data:` URIs are blocked).

### CSP analysis (`_analyse_csp`)

The target's Content-Security-Policy (header and `<meta>` tags) is
parsed into a structured analysis instead of a single boolean: the
raw directives, the effective `script-src`, and derived flags —
`allows_inline`, `allows_eval`, `allows_data`, any `nonce-` /
`sha256|384|512-` values, and `restrictive`. Directive fallback
follows the spec (`script-src-elem` / `script-src-attr` fall back
to `script-src`, which falls back to `default-src`). The analysis
is attached to every finding (field `csp`) so the JSON report
explains why a payload could or could not run, and the Telegram
message shows the effective `script-src` when the target has one.

### Browser confirmation (refined)

Findings are confirmed by loading the exploit URL in the shared
headless Chromium and checking `window.__hk`. Pages load with
`wait_until="load"` (falling back to `domcontentloaded` when load
times out on slow third-party resources), and confirmation waits
for `window.__hk` with `wait_for_function` (up to
`BROWSER_SETTLE_SECS`) instead of sleeping a fixed time — slow
pages get the time they need and fast pages return at once.
Browser launch flags and timeouts are configurable
(`BROWSER_TIMEOUT`, `BROWSER_SETTLE_SECS`, `BROWSER_ARGS`).
Web security is deliberately NOT disabled in the test browser:
that would let payloads execute that a real browser blocks, so
confirmations would be false.

### DOM XSS with source-to-sink tracking (`taint.js`)

DOM probing instruments the page in the browser: a JS shim
(injected with `page.add_init_script` before load) hooks DOM
sources (`location.hash`, `location.search`, `document.URL`,
`document.referrer`, `document.cookie`, `window.name`,
`localStorage`/`sessionStorage` `getItem`, `postMessage` data)
and dangerous sinks (`innerHTML`/`outerHTML`, `document.write`/
`writeln`, `insertAdjacentHTML`, `eval`, `Function`,
`setTimeout`/`setInterval` with a string argument, `location.href`/
`assign`/`replace`, script `src`). A finding is recorded only
when a source read AND a sink call carry the same probe token
(a real source -> sink flow, recorded as `dom_source` /
`dom_sink` on the finding). A probe that merely appears in the
DOM (for example through `textContent`) with no sink event is
NOT a finding. The `window.__hk` execution check is kept: if
the marker actually executes, that is still a confirmed finding.
When a flow reaches a code sink (`eval`, `Function`,
`setTimeout`, `setInterval`) without the markup marker firing,
the page is re-probed with a bare JS marker (`window.__hk=1`)
matched to the sink, via the same channel the flow came from
(fragment or query) — a firing re-probe is a confirmed finding
(`evasion: "dom-code"`).

Known limits: correlation is by probe token + timing per page
load (no propagation tracking — if page JS transforms the value
before the sink, the flow is missed); `location.href` / `assign` /
`replace` sinks cannot be hooked in Chromium
(non-configurable / non-writable); wrapping `eval` turns direct
eval into indirect eval; storage property access
(`localStorage.foo`) and `window.onmessage` are not hooked, only
`getItem()` and `addEventListener("message", …)`.

### Browser crawl (JS-rendered content)

After the static crawl, the scan re-crawls up to
`MAX_BROWSER_CRAWL_PAGES` discovered URLs in the shared Playwright
browser (base first, then pages with params/forms), waiting for
`networkidle` (falling back to `domcontentloaded` on timeout) and
extracting links and forms from the live DOM with one
`page.evaluate` call. This finds SPAs and lazy-loaded forms the
static crawl cannot see. The step is skipped with a logged warning
when no browser is available, and the browser does not carry
`AUTH_COOKIE`/`AUTH_HEADER`.

### Stored-input render tracing

A stored probe is no longer checked only on the form's page and the
action URL. The submit response itself is checked first, then the
form page, the action URL, and up to `MAX_STORED_RENDER_PAGES` other
crawled URLs, preferring pages that share the form's path prefix
(profile pages, admin panels, comment lists). The page the probe
actually shows up on is recorded as the listing page, with the
context found there. One settle delay is used per form, not per page.

### JSON/API endpoint probing

A param whose response parses as JSON (tried regardless of
content-type when the body starts with `{` or `[`) is checked for
the probe inside any string value. A hit uses the `js_string`
exploit template as the breakout and is recorded as
`json_reflection` with context `json_string`. It goes through the
same browser confirmation as a reflected finding; if it does not
fire it is reported as reflected/unconfirmed (probe-only), never as
confirmed. JSON POST bodies are probed the same way for forms/API
endpoints whose POST field reflects into a JSON response. Linked
JSON endpoints are kept as probeable URLs by the crawler even
though they are not HTML pages.

### JS obfuscation

The loader can be obfuscated before it is sent, as an extra variant
family tried after the raw and evasion variants (turn off with
`OBFUSCATE_JS=false`). Modes, in `injector.py`:

- `hex` — string literals are rewritten with `\xNN` escapes
- `template` — quoted strings become backtick template literals
  where safe
- `charcode` — string literals become
  `String.fromCharCode(...)` expressions
- `split` — long strings are cut into chunks joined with `+`

`split_payload(payload)` (also in `injector.py`) delivers the loader
in two halves across two reflective params on the same URL, with a
small deferred combiner that concatenates and `eval`s them. It is
tried when a second reflective param is available and the earlier
variants did not reflect. Obfuscation only changes encoding — the
marker (`window.__hk`), the exfil and the keylogger behaviour are
unchanged.

### Community payloads

`community-payloads.txt` (loaded by `load_community_payloads` in
`payloads.py`) holds extra generic vectors, tried after the built-in
exploit, evasion, mutation and obfuscated variants — up to
`MAX_COMMUNITY_PER_PARAM` (default 16) per param, filtered to the
detected context. A hit is recorded as `reflected_param` with evasion
`community:<name-or-index>` and goes through the same browser
confirmation as other reflected findings. If the file is missing the
list is skipped silently with a log note. For a JS string context,
only payloads whose breakout quote matches the context's quote are
tried — a single-quote breakout reflected inside a double-quoted
string is inert text, not a hit.

The file holds 29 vectors, including MIME-type and unicode
normalisation vectors: a bare `<script>` tag (fires when a
`text/plain` response is sniffed as HTML), an SVG `<a
xlink:href="javascript:…">`, a MathML `annotation-xml` script, a
bare-JS `window.__hk=1;` (for `text/javascript` reflections, where
the value is already inside a script context), and fullwidth
`＜svg` / `＜img` plus a fullwidth-colon `javascript：` URL and a
hex-entity `<svg>`. Payloads containing non-ASCII characters also
yield an extra `:nfkc` candidate whose match is the
NFKC-normalised form, for servers that normalise before reflecting.

File format — one payload per line:

```
# comment lines and blank lines are ignored
<img src=x onerror=window.__hk=1> # ctx: html # name: img-onerror
<svg onload=window.__hk=1><!--{TOKEN}--> # ctx: html
"><svg onload=window.__hk=1> # name: dq-svg
```

- A trailing `# ctx: <context>` comment tags the payload for one
  context (`html`, `attr_dq`, `attr_sq`, `js_string`, `js_block`,
  `href`, `src`); untagged payloads are tried for every context.
- A trailing `# name: <name>` gives the payload a label used in the
  `community:<name>` evasion string; without one the index is used.
- `{TOKEN}` in a payload is replaced per-request with a fresh probe
  token; the reflection check then looks for the token together
  with the payload text around it (a token alone would also match
  an escaped reflection, which is a false positive). Payloads
  without the placeholder are checked by their first 40 characters
  appearing in the response.

## Configuration

All settings live in `config.py` and are overridden with
environment variables (or `.env`):

| Variable | Default | What it does |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | — | Telegram bot token (reporting + payload exfil) |
| `TELEGRAM_CHAT_ID` | — | Telegram chat id for reports |
| `PROXY` | — | HTTP proxy for all traffic (e.g. Burp) |
| `AUTH_COOKIE` | — | Cookie sent with static-crawl requests |
| `AUTH_HEADER` | — | Extra header sent with static-crawl requests |
| `BLIND_CALLBACK_URL` | — | Collaborator URL for blind XSS payloads |
| `SCAN_TYPES` | stored,dom | Probe stages to run: `stored`, `dom`, `reflected` (comma-separated; reflected adds GET/POST/JSON/header/blind) |
| `REQUEST_DELAY` | 0.1 | Base per-host delay between requests (s) |
| `MAX_CRAWL_DEPTH` | 3 | Crawl depth |
| `EXCLUDE_PATHS` | logout,signout | URL path fragments never crawled |
| `MAX_DOM_URLS` | 10 | URLs DOM-probed per target |
| `MAX_BROWSER_CRAWL_PAGES` | 10 | Pages re-crawled in the browser |
| `MAX_STORED_RENDER_PAGES` | 15 | Pages checked for stored renders |
| `OBFUSCATE_JS` | true | Try obfuscated loader variants |
| `COMMUNITY_PAYLOADS` | community-payloads.txt | Community payload file |
| `MAX_COMMUNITY_PER_PARAM` | 16 | Community payloads tried per param |
| `MAX_MUTATIONS_PER_PARAM` | 8 | Mutation templates tried per param |
| `BROWSER_TIMEOUT` | 30000 | Page-load timeout in the browser (ms) |
| `BROWSER_SETTLE_SECS` | 5 | How long confirmation waits for `window.__hk` (s) |
| `BROWSER_ARGS` | --no-sandbox --disable-dev-shm-usage | Extra Chromium flags |

Fixed (not env-configurable): `CONCURRENCY` 8,
`PER_HOST_CONCURRENCY` 2, `REQUEST_TIMEOUT` 15 s,
`MAX_PARAMS_PER_URL` 40, `MAX_CRAWL_PAGES` 25,
`STORED_SETTLE_SECS` 3 s.

## Tests

```sh
.venv/bin/python -m unittest test_scanner -v
```

64 tests, covering context detection, breakout verification, CSP
analysis, mutations (including CSP gating), evasion, obfuscation,
community payloads (including NFKC matching and quote filtering),
stored-input tracing, JSON reflection, DOM source-to-sink flows
(including the code-sink re-probe and the `textContent` negative),
probe scope (stored + DOM default, reflected re-enable, blind
gating), and browser confirmation. Browser tests are skipped when
Playwright/Chromium is unavailable. Tests run against a local echo
server on 127.0.0.1 only; no real website is touched.

## Files

- `scanner.py` — crawl, context detection, probing, DOM tracking, confirmation, reporting
- `injector.py` — the exploit loader, keylogger payload, obfuscation, split delivery
- `mutate.py` — per-context payload mutation tables
- `evasion.py` — WAF-evasion variant families
- `payloads.py` — exploit templates + community payload loader
- `taint.js` — DOM source/sink instrumentation shim
- `community-payloads.txt` — community vectors
- `config.py` — settings (env-overridable)
- `telegram.py` — Telegram reporting
- `main.py` — CLI entry point
- `test_scanner.py` — test suite + local echo server
- `targets.txt` — target list (one URL per line)
- `env.example` — environment template (copy to `.env`)
- `CHANGELOG.md` — change history (in the review copy, not in the scan dir)


### Community payloads + keylogger binding (v6)

Every line in `community-payloads.txt` carries an `{{EXFIL}}` slot.
The scanner substitutes that slot with the full keylogger loader from
`injector.build_keylogger()` (Telegram exfil, keydown/form/clipboard/
cookie capture, `window.__hk=1` confirmation marker). Community
vectors therefore execute the same payload as the context-aware
`EXPLOIT` table — not a bare marker.

Added vectors: SVG animate/set/foreignObject, details slash-sep,
object onerror, polyglot locator, Function/constructor wrappers,
fullwidth + entity forms, stored-oriented and DOM-oriented tags.
`mutate.py` HTML/attr tables expanded to match.

HTTP/2 is preferred when the optional `h2` package is installed;
otherwise the client falls back to HTTP/1.1 so a missing
`httpx[http2]` extra does not abort the scan.

DOM discovery still uses a minimal `window.__hk=1` marker for source
→ sink correlation (URL length + taint). Weaponisation of a confirmed
DOM hit re-uses any `{{EXFIL}}` template (community or EXPLOIT).
