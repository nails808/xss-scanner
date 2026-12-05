"""Tests for the XSS scanner. Stdlib only.

Runs against a local echo server on 127.0.0.1 (started in a thread);
no real website is touched. Playwright-dependent tests are skipped
when Playwright (or its Chromium) is unavailable.
"""
import asyncio
import html as html_mod
import json as json_mod
import os
import random
import re
import sys
import tempfile
import threading
import unicodedata
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import evasion
import mutate
import scanner
from injector import build_loader, obfuscate_js, split_payload
from payloads import load_community_payloads, EXPLOIT
from scanner import _analyse_csp, _breakout_executes, _community_candidates, \
    _confirm_with_browser, _crawl, _client, _detect_context, _fetch, \
    _finding_message, _goto_robust, _has_restrictive_csp, \
    _mutation_candidates, _obfuscation_candidates, _probe_param, \
    _probe_json, _probe_post_form, _probe_stored, _browser_crawl, \
    _classify_taint_flows, _probe_dom, _select_community, _taint_script, \
    scan_target


class _Handler(BaseHTTPRequestHandler):
    stored = []  # comments posted to /submit

    def _page(self, body, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())

    def _json(self, obj, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json_mod.dumps(obj).encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/echo":
            val = qs.get("x", [""])[0]
            self._page(f"<html><body><p>{val}</p></body></html>")
        elif parsed.path == "/safe":
            val = qs.get("x", [""])[0]
            self._page(f"<html><body><p>{html_mod.escape(val)}</p></body></html>")
        elif parsed.path == "/api/echo":
            val = qs.get("q", [""])[0]
            self._json({"q": val})
        elif parsed.path == "/jsq":
            # value reflected inside a SINGLE-quoted JS string
            val = qs.get("x", [""])[0]
            self._page(f"<html><script>var q = '{val}';</script></html>")
        elif parsed.path == "/jsd":
            # value reflected inside a DOUBLE-quoted JS string
            val = qs.get("x", [""])[0]
            self._page(f'<html><script>var q = "{val}";</script></html>')
        elif parsed.path == "/jsd-waf":
            # WAF-style filter on a double-quoted JS string: breaks
            # the base breakout (";try{ — the loader's first token is
            # try{, so this only touches payloads that open with the
            # base breakout) and the single-quote fallback (';try{),
            # strips backslashes (unicode escapes) and breaks entity
            # references (&# -> #). The script-close mutation starts
            # with < and carries none of those, so it gets through.
            val = qs.get("x", [""])[0]
            val = val.replace('";try{', "try{").replace("';try{", "try{")
            val = val.replace("\\", "").replace("&#", "#")
            self._page(f'<html><script>var q = "{val}";</script></html>')
        elif parsed.path == "/comments":
            items = "".join(f"<li>{c}</li>" for c in _Handler.stored)
            self._page(f"<html><body><ul>{items}</ul></body></html>")
        elif parsed.path == "/post-comment":
            self._page("<html><body><p>post a comment</p></body></html>")
        elif parsed.path == "/spa":
            # JS-rendered page: the link and form only exist after the
            # inline script runs, so the static crawl cannot see them.
            self._page(
                '<html><body><div id="app"></div><script>'
                'document.getElementById("app").innerHTML = '
                '\'<a href="/echo?x=dynamic">dyn</a>\' + '
                '\'<form action="/submit" method="post">\' + '
                '\'<input name="dynfield">\' + '
                '\'<input type="hidden" name="csrf" value="tok123">\' + '
                '\'<input type="submit" value="go"></form>\';'
                '</script></body></html>')
        elif parsed.path == "/dom-sink":
            # DOM XSS source -> sink flow: reads the probe from the
            # fragment (decoded) or the ?x= query value and assigns
            # it to innerHTML. The fragment marker executes here
            # (img onerror sets window.__hk); the query probe flows
            # without executing.
            self._page(
                '<html><body><div id="out"></div><script>'
                'var v="";'
                'try{v=decodeURIComponent(location.hash.slice(1));}catch(e){}'
                'if(!v){try{v=new URLSearchParams(location.search).get("x")||"";}catch(e){}}'
                'document.getElementById("out").innerHTML=v;'
                '</script></body></html>')
        elif parsed.path == "/dom-text":
            # same read, but into textContent: the probe is reflected
            # in the DOM yet never reaches a dangerous sink, so this
            # is NOT a finding under source-to-sink tracking
            self._page(
                '<html><body><div id="out"></div><script>'
                'var v="";'
                'try{v=decodeURIComponent(location.hash.slice(1));}catch(e){}'
                'if(!v){try{v=new URLSearchParams(location.search).get("x")||"";}catch(e){}}'
                'document.getElementById("out").textContent=v;'
                '</script></body></html>')
        elif parsed.path == "/dom-code":
            # code sink: the probe value (fragment or ?x=) is eval'd.
            # The markup marker cannot fire here (eval of HTML is a
            # syntax error), but a bare JS marker executes.
            self._page(
                '<html><body><script>'
                'var v="";'
                'try{v=decodeURIComponent(location.hash.slice(1));}catch(e){}'
                'if(!v){try{v=new URLSearchParams(location.search).get("x")||"";}catch(e){}}'
                'try{eval(v);}catch(e){}'
                '</script></body></html>')
        elif parsed.path == "/jsd-short":
            # double-quoted JS string, value truncated to 60 chars:
            # the ~3KB loader never survives, so only the short
            # community payloads can reflect — and only the
            # double-quote one can actually break out of the string.
            val = qs.get("x", [""])[0][:60]
            self._page(f'<html><script>var q = "{val}";</script></html>')
        elif parsed.path == "/echo-nfkc":
            # simulates a server that NFKC-normalises before
            # reflecting: fullwidth < > come back as ASCII.
            val = qs.get("x", [""])[0]
            self._page(f"<html><body><p>{unicodedata.normalize('NFKC', val)}</p></body></html>")
        elif parsed.path == "/confirm-ok":
            self._page('<html><body><script>window.__hk=1;</script></body></html>')
        elif parsed.path == "/confirm-no":
            self._page('<html><body><p>nothing here</p></body></html>')
        elif parsed.path == "/page2":
            self._page(
                '<html><body><a href="/">home</a>'
                '<form action="/submit" method="post">'
                '<input name="comment">'
                '<input type="hidden" name="csrf" value="tok123">'
                '<input type="submit" value="go"></form></body></html>')
        elif parsed.path == "/page3":
            # Form whose stored comments render on /comments, NOT on
            # this page, the submit response, or the action URL.
            self._page(
                '<html><body><a href="/">home</a>'
                '<form action="/post-comment" method="post">'
                '<input name="comment">'
                '<input type="hidden" name="csrf" value="tok123">'
                '<input type="submit" value="go"></form></body></html>')
        elif parsed.path == "/submit":
            items = "".join(f"<li>{c}</li>" for c in _Handler.stored)
            self._page(f"<html><body><ul>{items}</ul></body></html>")
        else:  # "/"
            self._page(
                '<html><body>'
                '<a href="/echo?x=hello">echo</a> '
                '<a href="/page2">page2</a> '
                '<a href="/safe?x=hi">safe</a>'
                '<form action="/echo" method="get">'
                '<input name="x"></form>'
                '<form action="/submit" method="post">'
                '<input name="comment">'
                '<input type="hidden" name="csrf" value="tok123">'
                '<input type="submit" value="go"></form>'
                '</body></html>')

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        fields = parse_qs(self.rfile.read(length).decode())
        if parsed.path == "/submit":
            comment = fields.get("comment", [""])[0]
            _Handler.stored.append(comment)
            # immediate response also reflects the posted value (raw)
            self._page(f"<html><body><p>{comment}</p></body></html>")
        elif parsed.path == "/post-comment":
            # stores the comment but the thanks page does NOT show it;
            # it only renders on /comments
            comment = fields.get("comment", [""])[0]
            _Handler.stored.append(comment)
            self._page("<html><body><p>thanks!</p></body></html>")
        elif parsed.path == "/api/echo":
            val = fields.get("q", [""])[0]
            self._json({"q": val})
        else:
            self._page("<html><body>ok</body></html>")

    def log_message(self, *args):
        pass


class ScannerTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.stored = []

    def test_detect_context_html(self):
        self.assertEqual(
            _detect_context("<html><body><p>xSsabc12345</p></body></html>",
                            "xSsabc12345"),
            "html")

    def test_detect_context_js_string(self):
        self.assertEqual(
            _detect_context('<html><script>var q = "xSsabc12345";</script></html>',
                            "xSsabc12345"),
            "js_string")

    def test_detect_context_js_block(self):
        self.assertEqual(
            _detect_context("<html><script>var q = xSsabc12345;</script></html>",
                            "xSsabc12345"),
            "js_block")

    def test_detect_context_attr_dq(self):
        self.assertEqual(
            _detect_context('<html><input value="xSsabc12345"></html>',
                            "xSsabc12345"),
            "attr_dq")

    # --- Round 3: single-quote JS strings, JSON data islands, breakout
    # verification ---

    def test_detect_context_js_string_sq(self):
        self.assertEqual(
            _detect_context("<html><script>var q = 'xSsabc12345';</script></html>",
                            "xSsabc12345"),
            "js_string_sq")

    def test_detect_context_json_script_skipped(self):
        # a probe inside <script type="application/json"> is data, not
        # code: the browser never runs it, so it is not a JS context
        self.assertIsNone(
            _detect_context(
                '<html><script type="application/json">'
                '{"q": "xSsabc12345"}</script></html>',
                "xSsabc12345"))

    def test_detect_context_json_ld_skipped(self):
        self.assertIsNone(
            _detect_context(
                '<html><script type="application/ld+json">'
                '{"name": "xSsabc12345"}</script></html>',
                "xSsabc12345"))

    def test_detect_context_json_script_then_real_script(self):
        # the JSON island is skipped but a later executable script
        # still counts
        self.assertEqual(
            _detect_context(
                '<html><script type="application/json">'
                '{"q": "xSsabc12345"}</script>'
                '<script>var q = "xSsabc12345";</script></html>',
                "xSsabc12345"),
            "js_string")

    def test_breakout_executes(self):
        payload = '";window.__hk=1;//'
        # inside an executable script, quote unescaped: executes
        self.assertTrue(_breakout_executes(
            f'<html><script>var q = "{payload}";</script></html>',
            payload, "js_string"))
        # backslash-escaped quote: the string never terminates
        self.assertFalse(_breakout_executes(
            f'<html><script>var q = "\\{payload}";</script></html>',
            payload, "js_string"))
        # inside a JSON data island: inert
        self.assertFalse(_breakout_executes(
            '<html><script type="application/json">{"q": "'
            + payload + '"}</script></html>',
            payload, "js_string"))
        # single-quote breakout in a single-quoted string
        sq = "';window.__hk=1;//"
        self.assertTrue(_breakout_executes(
            f"<html><script>var q = '{sq}';</script></html>",
            sq, "js_string_sq"))

    def test_csp_header_default_src(self):
        class Resp:
            headers = {"content-security-policy": "default-src 'self'"}
            text = "<html></html>"
        self.assertTrue(_has_restrictive_csp(Resp()))

    def test_csp_unsafe_inline_not_restrictive(self):
        class Resp:
            headers = {"content-security-policy":
                       "script-src 'self' 'unsafe-inline'"}
            text = "<html></html>"
        self.assertFalse(_has_restrictive_csp(Resp()))

    def test_csp_meta_tag(self):
        class Resp:
            headers = {}
            text = ('<html><head><meta http-equiv="Content-Security-Policy" '
                    'content="default-src \'self\'"></head></html>')
        self.assertTrue(_has_restrictive_csp(Resp()))

    def test_analyse_csp(self):
        class Resp:
            def __init__(self, csp):
                self.headers = {"content-security-policy": csp} if csp \
                    else {}
                self.text = "<html></html>"
        # no policy: nothing restricted, everything allowed
        info = _analyse_csp(Resp(""))
        self.assertFalse(info["restrictive"])
        self.assertTrue(info["allows_inline"])
        self.assertTrue(info["allows_eval"])
        self.assertTrue(info["allows_data"])
        # script-src 'self': inline and data: both blocked
        info = _analyse_csp(Resp("script-src 'self'"))
        self.assertTrue(info["restrictive"])
        self.assertFalse(info["allows_inline"])
        self.assertFalse(info["allows_data"])
        self.assertEqual(info["script_src"], "'self'")
        # unsafe-inline lifts the restriction
        info = _analyse_csp(Resp("script-src 'self' 'unsafe-inline'"))
        self.assertFalse(info["restrictive"])
        self.assertTrue(info["allows_inline"])
        # data:, unsafe-eval, nonce and hash are recorded
        info = _analyse_csp(Resp(
            "script-src 'self' data: 'unsafe-eval' 'nonce-abc123' "
            "'sha256-xyz=='"))
        self.assertTrue(info["allows_data"])
        self.assertTrue(info["allows_eval"])
        self.assertEqual(info["nonces"], ["abc123"])
        self.assertEqual(info["hashes"], ["sha256-xyz=="])
        # default-src is the fallback for script-src
        info = _analyse_csp(Resp("default-src 'self' data:"))
        self.assertEqual(info["script_src"], "'self' data:")
        self.assertTrue(info["allows_data"])
        # script-src-elem alone can make the policy restrictive
        info = _analyse_csp(Resp("script-src-elem 'self'"))
        self.assertTrue(info["restrictive"])

    def test_case_mutate_preserves_js(self):
        payload = ('<img src=x onerror="try{setTimeout(function(){'
                   'eval(atob("QUJD"))},0)}catch(e){}">')
        mutated = evasion._case_mutate(payload)
        # the JS (incl. keywords and the base64 blob) must survive intact
        self.assertIn('try{setTimeout(function(){eval(atob("QUJD"))},0)}'
                      'catch(e){}', mutated)
        # ... while tag/attr names are still recognisable as markup
        import re
        self.assertRegex(mutated, r"<[iI][mM][gG]\s")

    def test_variants_triples_and_context(self):
        payload = '<img src=x onerror="window.__hk=1">'
        html_variants = evasion.variants(payload, "html")
        for name, encoded, match in html_variants:
            self.assertIsInstance((name, encoded, match), tuple)
            self.assertEqual(len((name, encoded, match)), 3)
        self.assertNotIn("unicode_esc",
                         [n for n, _, _ in html_variants])
        js_variants = evasion.variants(payload, "js_string")
        self.assertIn("unicode_esc", [n for n, _, _ in js_variants])
        # entity variants match on the decoded (raw) payload
        for name, encoded, match in html_variants:
            if name in ("html_entity_dec", "html_entity_hex"):
                self.assertEqual(match, payload)

    async def test_probe_param_reflected(self):
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_param(
                client, f"{self.base}/echo?x=hello", "x", csp=False)
        self.assertEqual(ctx, "html")
        self.assertEqual(evasion_used, "raw")
        self.assertIsNone(blind)

    async def test_probe_param_safe_page_is_probe_only(self):
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_param(
                client, f"{self.base}/safe?x=hi", "x", csp=False)
        self.assertEqual(ctx, "html")
        # probe reflects as plain text; no exploit variant reflects
        self.assertEqual(evasion_used, "probe-only")
        self.assertIsNone(blind)

    async def test_probe_param_js_string_sq(self):
        # value lands in a single-quoted JS string: the scanner must
        # use the single-quote breakout, not the double-quote one
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_param(
                client, f"{self.base}/jsq?x=hello", "x", csp=False)
        self.assertEqual(ctx, "js_string_sq")
        self.assertEqual(evasion_used, "raw")
        sent = parse_qs(urlparse(url).query)["x"][0]
        self.assertTrue(sent.startswith("';"))
        self.assertIsNone(blind)

    async def test_probe_param_js_string_dq(self):
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_param(
                client, f"{self.base}/jsd?x=hello", "x", csp=False)
        self.assertEqual(ctx, "js_string")
        self.assertEqual(evasion_used, "raw")
        sent = parse_qs(urlparse(url).query)["x"][0]
        self.assertTrue(sent.startswith('";'))
        self.assertIsNone(blind)

    # --- Round 4: per-context payload mutation ---

    def test_mutate_templates_all_contexts(self):
        for ctx, base in EXPLOIT.items():
            with self.subTest(ctx=ctx):
                got = mutate.mutate_templates(base, ctx)
                self.assertTrue(got, "no mutations for %s" % ctx)
                for name, template in got:
                    self.assertIn("{{EXFIL}}", template)
                    self.assertNotEqual(template, base)
                # deterministic: same input, same output, same order
                self.assertEqual(
                    got, mutate.mutate_templates(base, ctx))

    def test_mutate_templates_limit(self):
        got = mutate.mutate_templates(EXPLOIT["html"], "html", limit=2)
        self.assertEqual(len(got), 2)
        got0 = mutate.mutate_templates(EXPLOIT["html"], "html", limit=0)
        self.assertEqual(got0, [])

    def test_mutate_templates_unknown_ctx(self):
        self.assertEqual(mutate.mutate_templates("x", "nope"), [])

    def test_mutate_templates_csp_gating(self):
        base = EXPLOIT["href"]
        # no policy info: all href mutations present
        plain = [n for n, _ in mutate.mutate_templates(base, "href")]
        self.assertIn("data-uri", plain)
        self.assertIn("case", plain)
        # CSP blocks inline scripts: the javascript: mutations go,
        # the data: one stays
        blocked = [n for n, _ in mutate.mutate_templates(
            base, "href", csp_info={"allows_inline": False,
                                    "allows_data": True})]
        self.assertNotIn("case", blocked)
        self.assertIn("data-uri", blocked)
        # CSP blocks data: URIs: data-uri goes, javascript: stays
        nodata = [n for n, _ in mutate.mutate_templates(
            base, "href", csp_info={"allows_inline": True,
                                    "allows_data": False})]
        self.assertNotIn("data-uri", nodata)
        self.assertIn("case", nodata)
        # both blocked: no href mutations at all
        both = mutate.mutate_templates(
            base, "href", csp_info={"allows_inline": False,
                                    "allows_data": False})
        self.assertEqual(both, [])

    def test_community_candidates_nfkc(self):
        cands = _community_candidates(
            [{"payload": "＜svg onload=window.__hk=1＞", "ctx": "html",
              "name": "fullwidth-svg"}])
        self.assertEqual(len(cands), 2)
        self.assertEqual(cands[0][0], "community:fullwidth-svg")
        self.assertEqual(cands[1][0], "community:fullwidth-svg:nfkc")
        self.assertEqual(cands[1][2], "<svg onload=window.__hk=1>")
        # an ASCII payload yields no extra candidate
        ascii_cands = _community_candidates(
            [{"payload": "<svg onload=window.__hk=1>", "ctx": "html",
              "name": "svg-onload"}])
        self.assertEqual(len(ascii_cands), 1)

    def test_select_community_quote_filter(self):
        community = [
            {"payload": "';window.__hk=1;//", "ctx": "js_string",
             "name": "js-string-sq"},
            {"payload": '";window.__hk=1;//', "ctx": "js_string",
             "name": "js-string-dq"},
            {"payload": "<img src=x onerror=window.__hk=1>",
             "ctx": "html", "name": "img-onerror"},
        ]
        # double-quoted context: the single-quote breakout is inert
        # text there, so it is not selected
        dq = _select_community(community, "js_string")
        self.assertEqual([c["name"] for c in dq], ["js-string-dq"])
        # single-quoted context: the mirror image
        sq = _select_community(community, "js_string_sq")
        self.assertEqual([c["name"] for c in sq], ["js-string-sq"])
        # html context: no quote filtering, everything for the context
        html = _select_community(community, "html")
        self.assertEqual([c["name"] for c in html], ["img-onerror"])

    def test_mutation_and_obfuscation_candidates(self):
        muts = _mutation_candidates("html", False, None)
        self.assertTrue(muts)
        self.assertTrue(all(n.startswith("mut-") for n, _, _ in muts))
        self.assertTrue(all("{{EXFIL}}" not in p for _, p, _ in muts))
        obfs = _obfuscation_candidates("html", False)
        self.assertTrue(obfs)
        self.assertTrue(all(n.startswith("obf-") for n, _, _ in obfs))

    def test_finding_message(self):
        f = {"target": "http://x/", "type": "reflected_param",
             "context": "html", "param": "q",
             "url": "http://x/?q=<img>", "evasion": "raw",
             "confirmed": True,
             "csp": {"script_src": "default-src 'self'"}}
        msg = _finding_message(f)
        self.assertIn("✅ CONFIRMED", msg)
        self.assertIn("Param: <code>q</code>", msg)
        self.assertIn("CSP script-src", msg)
        # a probe-only finding gets the unconfirmed status
        f2 = dict(f, evasion="probe-only", confirmed=None)
        self.assertIn("🔍 probe reflected", _finding_message(f2))

    async def test_probe_param_jsd_short(self):
        # the loader is truncated to 60 chars, so the raw, evasion,
        # mutation and obfuscated stages all fail; only the short
        # community payloads reflect. The single-quote breakout is
        # inert inside a double-quoted string, so the double-quote
        # community payload must be the one that wins.
        community = load_community_payloads("community-payloads.txt")
        async with _client() as client:
            res = await _probe_param(
                client, f"{self.base}/jsd-short?x=hello", "x",
                False, community=community)
        self.assertIsNotNone(res)
        ctx, url, evasion_used, blind = res
        self.assertEqual(ctx, "js_string")
        self.assertEqual(evasion_used, "community:js-string-dq")

    def test_mutated_payload_keeps_marker(self):
        # the {{EXFIL}} placeholder survives in every mutation,
        # exactly once, and only the wrapper around it changed —
        # the loader core is never rewritten. (The rendered loader
        # is base64-encoded, so the marker is checked against a
        # stand-in loader render, not the real one.)
        for ctx in ("html", "js_string", "js_string_sq", "attr_dq"):
            base = EXPLOIT[ctx]
            for name, template in mutate.mutate_templates(base, ctx):
                with self.subTest(ctx=ctx, mutation=name):
                    self.assertEqual(template.count("{{EXFIL}}"), 1)
                    self.assertNotEqual(
                        template.replace("{{EXFIL}}", ""),
                        base.replace("{{EXFIL}}", ""))
                    rendered = template.replace(
                        "{{EXFIL}}", "window.__hk=1")
                    self.assertIn("__hk", rendered)

    def test_mutated_breakout_executes(self):
        # script-close mutation breaks out of the block entirely:
        # it starts at the block's own </script>
        payload = "</script><script>window.__hk=1</script>"
        self.assertTrue(_breakout_executes(
            f'<html><script>var q = "{payload}";</script></html>',
            payload, "js_string"))
        # term-nl mutation: quote unescaped, inside executable block
        payload2 = '";window.__hk=1;\n//'
        self.assertTrue(_breakout_executes(
            f'<html><script>var q = "{payload2}";</script></html>',
            payload2, "js_string"))
        # same, but the breakout quote is backslash-escaped
        self.assertFalse(_breakout_executes(
            f'<html><script>var q = "\\{payload2}";</script></html>',
            payload2, "js_string"))

    async def test_probe_param_mutation_beats_waf(self):
        # the WAF filter kills the raw breakout and every evasion
        # variant, but a mutation gets through (here the whitespace
        # variant — the filter only blocks the exact base breakout,
        # and "; try{" is a different shape that still executes)
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_param(
                client, f"{self.base}/jsd-waf?x=hello", "x", csp=False)
        self.assertEqual(ctx, "js_string")
        self.assertTrue(evasion_used.startswith("mut-"), evasion_used)
        sent = parse_qs(urlparse(url).query)["x"][0]
        self.assertFalse(sent.startswith('";try{'))
        self.assertIsNone(blind)

    # --- Round 5: DOM source-to-sink tracking ---

    def test_taint_script_substitutes_token(self):
        script = _taint_script("xSsabc12345")
        self.assertIsNotNone(script)
        # the substitution site (the quoted placeholder in the TOKEN
        # assignment) is replaced; the header comment still names the
        # placeholder, which is documentation, not a live token
        self.assertNotIn('"__TAINT_TOKEN__"', script)
        self.assertIn('var TOKEN = "xSsabc12345";', script)
        self.assertIn("__taint_flows", script)

    def test_classify_taint_flow(self):
        events = [{"kind": "source", "name": "location.hash",
                   "value": "xSsabc12345"},
                  {"kind": "sink", "name": "innerHTML",
                   "value": "xSsabc12345"}]
        res = _classify_taint_flows(events, "xSsabc12345")
        self.assertTrue(res["flow"])
        self.assertEqual(res["sources"], ["location.hash"])
        self.assertEqual(res["sinks"], ["innerHTML"])
        self.assertFalse(res["sink_only"])

    def test_classify_taint_no_sink(self):
        # source read only, nothing reached a sink: no flow, and it
        # is not sink-only either
        events = [{"kind": "source", "name": "location.hash",
                   "value": "xSsabc12345"}]
        res = _classify_taint_flows(events, "xSsabc12345")
        self.assertFalse(res["flow"])
        self.assertFalse(res["sink_only"])

    def test_classify_taint_sink_only(self):
        # sink event with no prior source read: sink-only, not a flow
        events = [{"kind": "sink", "name": "innerHTML",
                   "value": "xSsabc12345"}]
        res = _classify_taint_flows(events, "xSsabc12345")
        self.assertFalse(res["flow"])
        self.assertTrue(res["sink_only"])

    def test_classify_taint_sink_before_source(self):
        # a sink that fires before any source read is not a flow,
        # even when a source read happens later
        events = [{"kind": "sink", "name": "innerHTML",
                   "value": "xSsabc12345"},
                  {"kind": "source", "name": "location.hash",
                   "value": "xSsabc12345"}]
        res = _classify_taint_flows(events, "xSsabc12345")
        self.assertFalse(res["flow"])
        self.assertTrue(res["sink_only"])

    def test_classify_taint_token_mismatch(self):
        # source and sink carrying a different token do not correlate
        events = [{"kind": "source", "name": "location.hash",
                   "value": "xSsother12"},
                  {"kind": "sink", "name": "innerHTML",
                   "value": "xSsother12"}]
        res = _classify_taint_flows(events, "xSsabc12345")
        self.assertFalse(res["flow"])
        self.assertFalse(res["sink_only"])

    def test_classify_taint_encoded_value(self):
        # a percent-encoded source value (e.g. location.hash as the
        # browser returns it) still correlates with the token
        import urllib.parse as up
        token = '<img src=x onerror="window.__hk=1">'
        events = [{"kind": "source", "name": "location.hash",
                   "value": "#" + up.quote(token, safe="")},
                  {"kind": "sink", "name": "innerHTML", "value": token}]
        res = _classify_taint_flows(events, token)
        self.assertTrue(res["flow"])
        self.assertEqual(res["sources"], ["location.hash"])
        self.assertEqual(res["sinks"], ["innerHTML"])

    def test_classify_taint_dedupes_names(self):
        events = [{"kind": "source", "name": "location.hash",
                   "value": "xSsabc12345"},
                  {"kind": "source", "name": "location.hash",
                   "value": "xSsabc12345"},
                  {"kind": "sink", "name": "innerHTML",
                   "value": "xSsabc12345"},
                  {"kind": "sink", "name": "innerHTML",
                   "value": "xSsabc12345"}]
        res = _classify_taint_flows(events, "xSsabc12345")
        self.assertTrue(res["flow"])
        self.assertEqual(res["sources"], ["location.hash"])
        self.assertEqual(res["sinks"], ["innerHTML"])

    async def test_probe_dom_source_to_sink(self):
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self.skipTest("playwright not installed")
        try:
            pw = await async_playwright().start()
            browser = await pw.chromium.launch(headless=True,
                                               args=["--no-sandbox"])
        except Exception as e:
            self.skipTest(f"chromium unavailable: {e}")
        try:
            sink_url = f"{self.base}/dom-sink"
            findings = await _probe_dom(browser, self.base, {sink_url})
            by_url = [f for f in findings
                      if f["url"].split("#")[0].split("?")[0] == sink_url]
            self.assertTrue(by_url, findings)
            # every finding on this page carries the flow fields
            for f in by_url:
                self.assertIn("innerHTML", f.get("dom_sink", []), f)
            # the fragment probe: marker flows hash -> innerHTML and
            # executes (img onerror)
            frag = [f for f in by_url if "#" in f["url"]]
            self.assertTrue(frag, findings)
            self.assertTrue(frag[0]["confirmed"])
            self.assertIn("location.hash", frag[0].get("dom_source", []))
            # the query probe: probe flows search -> innerHTML without
            # executing, so it is a flow finding, confirmed None
            qry = [f for f in by_url if "?" in f["url"]]
            self.assertTrue(qry, findings)
            self.assertIsNone(qry[0]["confirmed"])
            self.assertIn("location.search", qry[0].get("dom_source", []))
            # textContent page: the probe is reflected in the DOM yet
            # never reaches a sink, so there is NO finding at all
            text_url = f"{self.base}/dom-text"
            findings2 = await _probe_dom(browser, self.base, {text_url})
            self.assertEqual(findings2, [])
        finally:
            await browser.close()
            await pw.stop()

    async def test_probe_dom_code_sink(self):
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self.skipTest("playwright not installed")
        try:
            pw = await async_playwright().start()
            browser = await pw.chromium.launch(headless=True,
                                               args=["--no-sandbox"])
        except Exception as e:
            self.skipTest(f"chromium unavailable: {e}")
        try:
            code_url = f"{self.base}/dom-code"
            findings = await _probe_dom(browser, self.base, {code_url})
            by_url = [f for f in findings
                      if f["url"].split("#")[0].split("?")[0] == code_url]
            self.assertTrue(by_url, findings)
            # a flow into eval is recorded (the markup marker cannot
            # fire there, so it is unconfirmed at this point)
            self.assertTrue(any("eval" in f.get("dom_sink", [])
                                for f in by_url), findings)
            # ...and the sink-matched re-probe confirms execution
            confirmed = [f for f in by_url
                         if f.get("confirmed") is True]
            self.assertTrue(confirmed, findings)
            self.assertEqual(confirmed[0].get("evasion"), "dom-code")
            self.assertIn("eval", confirmed[0].get("dom_sink", []))
        finally:
            await browser.close()
            await pw.stop()

    async def test_confirm_with_browser(self):
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self.skipTest("playwright not installed")
        try:
            pw = await async_playwright().start()
            browser = await pw.chromium.launch(headless=True,
                                               args=["--no-sandbox"])
        except Exception as e:
            self.skipTest(f"chromium unavailable: {e}")
        try:
            # a page that sets __hk on load confirms; one that does
            # not, does not
            self.assertTrue(await _confirm_with_browser(
                browser, f"{self.base}/confirm-ok"))
            self.assertFalse(await _confirm_with_browser(
                browser, f"{self.base}/confirm-no"))
            # the robust loader loads a page either way
            page = await browser.new_page()
            try:
                self.assertTrue(await _goto_robust(
                    page, f"{self.base}/confirm-ok"))
            finally:
                await page.close()
        finally:
            await browser.close()
            await pw.stop()

    async def test_echo_nfkc_normalises(self):
        async with _client() as client:
            r = await _fetch(client, "GET",
                             f"{self.base}/echo-nfkc?x="
                             "%EF%BC%9Csvg%20onload%3Dwindow.__hk%3D1%EF%BC%9E")
        self.assertIn("<svg onload=window.__hk=1>", r.text)

    async def test_crawl_finds_urls_and_forms(self):
        async with _client() as client:
            urls, forms_by_page = await _crawl(client, self.base)
        self.assertIn(self.base, urls)
        self.assertIn(f"{self.base}/echo?x=hello", urls)
        self.assertIn(f"{self.base}/page2", urls)
        home_forms = forms_by_page.get(self.base, [])
        self.assertEqual(len(home_forms), 2)
        post_form = [f for f in home_forms if f["method"] == "post"][0]
        self.assertEqual(post_form["action"], f"{self.base}/submit")
        csrf = [f for f in post_form["fields"] if f["name"] == "csrf"][0]
        self.assertEqual(csrf["type"], "hidden")
        self.assertEqual(csrf["value"], "tok123")

    # --- Round 2: JS obfuscation ---

    def _first_b64_chunk(self, loader):
        m = re.search(r"'([A-Za-z0-9+/=]{20,})'", loader)
        self.assertIsNotNone(m, "no base64 chunk in loader")
        return m.group(1)

    def test_obfuscate_hex_roundtrip(self):
        loader = build_loader()
        chunk = self._first_b64_chunk(loader)
        obf = obfuscate_js(loader, "hex")
        self.assertNotIn(chunk, obf)
        decoded = re.sub(r"\\x([0-9a-fA-F]{2})",
                         lambda m: chr(int(m.group(1), 16)), obf)
        self.assertEqual(decoded, loader)

    def test_obfuscate_charcode_roundtrip(self):
        loader = build_loader()
        chunk = self._first_b64_chunk(loader)
        obf = obfuscate_js(loader, "charcode")
        self.assertNotIn(chunk, obf)

        def _dec(m):
            return "'" + "".join(chr(int(x))
                                for x in m.group(1).split(",")) + "'"
        decoded = re.sub(r"String\.fromCharCode\(([\d,]+)\)", _dec, obf)
        self.assertEqual(decoded, loader)

    def test_obfuscate_template_roundtrip(self):
        loader = build_loader()
        obf = obfuscate_js(loader, "template")
        self.assertIn("`", obf)
        self.assertEqual(obf.replace("`", "'"), loader)

    def test_obfuscate_split(self):
        code = "var s='AAAAAAAAAABBBBBBBBBBCCCCCCCCCC';"
        obf = obfuscate_js(code, "split")
        self.assertNotIn("AAAAAAAAAABBBBBBBBBBCCCCCCCCCC", obf)
        self.assertIn("+", obf)
        pieces = re.findall(r"'((?:[^'\\]|\\.)*)'", obf)
        self.assertEqual("".join(pieces), "AAAAAAAAAABBBBBBBBBBCCCCCCCCCC")

    def test_split_payload_roundtrip(self):
        loader = build_loader()
        part1, part2, combiner = split_payload(loader)

        def _extract(js):
            m = re.search(r"='((?:[^'\\]|\\.)*)';", js)
            self.assertIsNotNone(m, js)
            return m.group(1).replace("\\'", "'").replace("\\\\", "\\")
        self.assertEqual(_extract(part1) + _extract(part2), loader)
        # the combiner references both stored halves and evals them
        for part in (part1, part2):
            var = re.search(r"window\.(_[a-z]+)=", part).group(1)
            self.assertIn("window." + var, combiner)
        self.assertIn("eval(", combiner)

    # --- Round 2: community payloads ---

    def test_community_loader_parsing(self):
        text = (
            "# a comment\n"
            "\n"
            "<img src=x onerror=window.__hk=1> # ctx: html # name: img\n"
            "<svg onload=window.__hk=1><!--{TOKEN}--> # ctx: html\n"
            "\"><svg onload=window.__hk=1> # name: dq-svg\n"
            "plain-payload-no-tags\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                        delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            items = load_community_payloads(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(items), 4)
        self.assertEqual(items[0]["payload"],
                         "<img src=x onerror=window.__hk=1>")
        self.assertEqual(items[0]["ctx"], "html")
        self.assertEqual(items[0]["name"], "img")
        self.assertEqual(items[1]["ctx"], "html")
        self.assertIn("{TOKEN}", items[1]["payload"])
        self.assertEqual(items[2]["payload"], "\"><svg onload=window.__hk=1>")
        self.assertIsNone(items[2]["ctx"])
        self.assertEqual(items[2]["name"], "dq-svg")
        self.assertEqual(items[3]["payload"], "plain-payload-no-tags")
        self.assertIsNone(items[3]["ctx"])
        self.assertIsNone(items[3]["name"])

    def test_community_loader_missing_file(self):
        self.assertEqual(load_community_payloads("/nonexistent/nope.txt"), [])

    def test_community_file_ships(self):
        items = load_community_payloads("community-payloads.txt")
        self.assertGreaterEqual(len(items), 29)
        ctxs = {i["ctx"] for i in items if i["ctx"]}
        self.assertIn("html", ctxs)
        self.assertIn("attr_dq", ctxs)
        self.assertIn("js_string", ctxs)
        for i in items:
            self.assertIn("window.__hk=1", i["payload"])
        # Round 6 vectors are present and tagged
        names = {i["name"]: i for i in items if i["name"]}
        for want in ("bare-script", "fullwidth-svg", "fullwidth-img",
                     "fullwidth-href", "bare-js", "hex-entity-svg",
                     "svg-a-javascript", "math-annotation"):
            self.assertIn(want, names, names.keys())
        self.assertEqual(names["bare-js"]["ctx"], "js_block")
        self.assertEqual(names["fullwidth-href"]["ctx"], "href")

    # --- Round 2: JSON reflection ---

    async def test_probe_json_reflection(self):
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_json(
                client, f"{self.base}/api/echo?q=x", "q", csp=False)
        self.assertEqual(ctx, "json_string")
        self.assertEqual(evasion_used, "raw")
        self.assertIsNone(blind)

    async def test_probe_json_not_json(self):
        async with _client() as client:
            ctx, url, evasion_used, blind = await _probe_json(
                client, f"{self.base}/echo?x=hello", "x", csp=False)
        self.assertIsNone(ctx)

    async def test_probe_post_json_reflection(self):
        forms = {self.base: [{"action": f"{self.base}/api/echo",
                              "method": "post",
                              "fields": [{"name": "q", "type": "text",
                                          "value": ""}]}]}
        async with _client() as client:
            findings = await _probe_post_form(client, self.base, forms,
                                              csp=False)
        hits = [f for f in findings if f["type"] == "json_reflection"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["param"], "q")
        self.assertEqual(hits[0]["context"], "json_string")
        self.assertEqual(hits[0]["evasion"], "raw")

    # --- Round 2: stored render tracing ---

    async def test_stored_render_tracing(self):
        forms = {f"{self.base}/page3": [
            {"action": f"{self.base}/post-comment", "method": "post",
             "fields": [{"name": "comment", "type": "text", "value": ""},
                        {"name": "csrf", "type": "hidden",
                         "value": "tok123"}]}]}
        urls = {self.base, f"{self.base}/page3",
                f"{self.base}/post-comment", f"{self.base}/comments",
                f"{self.base}/submit"}
        async with _client() as client:
            hits = await _probe_stored(client, forms, urls, csp=False)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["field"], "comment")
        # the comment renders only on /comments, not on the form page,
        # the submit response or the action URL
        self.assertEqual(hits[0]["page"], f"{self.base}/comments")

    async def test_stored_get_form_records_exploit_url(self):
        # GET forms keep the value in the URL, not on the server: the
        # hit must carry the URL with the exploit in it, so the
        # browser confirmation can load it instead of the bare page
        forms = {self.base: [
            {"action": f"{self.base}/echo", "method": "get",
             "fields": [{"name": "x", "type": "text", "value": ""}]}]}
        urls = {self.base, f"{self.base}/echo"}
        async with _client() as client:
            hits = await _probe_stored(client, forms, urls, csp=False)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["method"], "get")
        self.assertIsNotNone(hits[0]["exploit_url"])
        self.assertTrue(hits[0]["exploit_url"].startswith(
            f"{self.base}/echo?"))
        sent = parse_qs(urlparse(hits[0]["exploit_url"]).query)["x"][0]
        self.assertIn("<img", sent)

    # --- Round 2: browser crawl ---

    async def test_browser_crawl_no_browser(self):
        urls = {self.base}
        forms = {}
        await _browser_crawl(None, self.base, urls, forms)
        self.assertEqual(urls, {self.base})
        self.assertEqual(forms, {})

    async def test_browser_crawl_finds_dynamic_content(self):
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self.skipTest("playwright not installed")
        try:
            pw = await async_playwright().start()
            browser = await pw.chromium.launch(headless=True,
                                               args=["--no-sandbox"])
        except Exception as e:
            self.skipTest(f"chromium unavailable: {e}")
        try:
            urls = {self.base, f"{self.base}/spa"}
            forms = {}
            await _browser_crawl(browser, self.base, urls, forms)
            self.assertIn(f"{self.base}/echo?x=dynamic", urls)
            spa_forms = forms.get(f"{self.base}/spa", [])
            self.assertTrue(
                any(f["action"] == f"{self.base}/submit" for f in spa_forms),
                spa_forms)
            dyn = [f for f in spa_forms
                   if f["action"] == f"{self.base}/submit"][0]
            self.assertIn("dynfield", [x["name"] for x in dyn["fields"]])
        finally:
            await browser.close()
            await pw.stop()

    def test_browser_confirmation(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright not installed")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True,
                                            args=["--no-sandbox"])
                try:
                    page = browser.new_page()
                    page.goto("data:text/html,<script>window.__hk=1</script>")
                    page.wait_for_timeout(500)
                    self.assertTrue(page.evaluate("() => !!window.__hk"))
                    page.close()
                finally:
                    browser.close()
        except Exception as e:
            self.skipTest(f"chromium unavailable: {e}")

    # --- Round 8: stored + DOM scope ---

    def test_scan_types_default(self):
        import config
        self.assertEqual(config.SCAN_TYPES, {"stored", "dom"})

    async def test_scan_target_default_scope_stored_only(self):
        # Full pipeline against the test server, default scope:
        # reflected stages never run, so the only findings are stored.
        sent = []

        async def _capture(text, parse_mode="HTML"):
            sent.append(text)

        with mock.patch("telegram.send", new=_capture):
            findings = await scan_target(
                self.base, asyncio.Semaphore(8), {})
        types = {f["type"] for f in findings}
        self.assertEqual(types, {"stored"})
        # 3 stored hits: the /echo GET form (the value lives in the
        # URL, so the submit response itself is the listing page)
        # plus the /submit POST form on the home page and on /page2
        self.assertEqual(len(findings), 3)
        get_hits = [f for f in findings if f["method"] == "get"]
        post_hits = [f for f in findings if f["method"] == "post"]
        self.assertEqual(len(get_hits), 1)
        self.assertEqual(get_hits[0]["field"], "x")
        self.assertIsNotNone(get_hits[0]["exploit_url"])
        self.assertEqual(len(post_hits), 2)
        self.assertTrue(all(f["field"] == "comment" for f in post_hits))
        # every finding was reported, and nothing reflected was
        self.assertEqual(len(sent), len(findings))

    async def test_scan_target_reflected_scope_reenabled(self):
        # SCAN_TYPES with "reflected" restores the old behaviour:
        # the /echo reflection is found again, stored still works.
        old = scanner.SCAN_TYPES
        scanner.SCAN_TYPES = {"stored", "dom", "reflected"}
        try:
            sent = []

            async def _capture(text, parse_mode="HTML"):
                sent.append(text)

            with mock.patch("telegram.send", new=_capture):
                findings = await scan_target(
                    self.base, asyncio.Semaphore(8), {})
        finally:
            scanner.SCAN_TYPES = old
        types = {f["type"] for f in findings}
        self.assertEqual(
            types, {"reflected_param", "reflected_post", "stored"})
        self.assertTrue(any(f["type"] == "reflected_param" and
                            f["evasion"] == "raw" for f in findings))
        self.assertEqual(len(sent), len(findings))

    async def test_probe_param_blind_gated_by_scope(self):
        # The blind fallback is a reflected-stage send: under the
        # default scope it must not fire even with a callback URL set.
        old_types = scanner.SCAN_TYPES
        old_cb = scanner.BLIND_CALLBACK_URL
        try:
            scanner.BLIND_CALLBACK_URL = "https://callback.example/x"
            async with _client() as client:
                ctx, url, evasion, blind = await _probe_param(
                    client, f"{self.base}/safe?x=hi", "x", csp=False)
            self.assertIsNone(blind)
            # with reflected re-enabled, the same probe sends the blind
            scanner.SCAN_TYPES = {"stored", "dom", "reflected"}
            async with _client() as client:
                ctx, url, evasion, blind = await _probe_param(
                    client, f"{self.base}/safe?x=hi", "x", csp=False)
            self.assertIsNotNone(blind)
            self.assertIn("token", blind)
            self.assertIn("url", blind)
        finally:
            scanner.SCAN_TYPES = old_types
            scanner.BLIND_CALLBACK_URL = old_cb


if __name__ == "__main__":
    unittest.main()
