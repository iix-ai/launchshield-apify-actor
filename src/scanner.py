# -*- coding: utf-8 -*-
"""LaunchShield deterministic URL compliance, security, EAA accessibility & GEO audit engine.

Zero LLM tokens per scan, 100% deterministic Python stdlib, SSRF-hardened for cloud hosting.
Covers 24 checks across 5 revenue-critical pillars (total = 100 points):
  1. Security & Vibe-Code Leak Hygiene (25 pts)
  2. Payment & Store Approval Readiness: Creem / Stripe / Paddle / Google Merchant (25 pts)
  3. EAA / WCAG 2.1 Accessibility Basics (15 pts)
  4. AI Search / GEO Visibility: llms.txt, AI crawlers, JSON-LD, OpenGraph (20 pts)
  5. Core SEO & Speed Basics (15 pts)
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

USER_AGENT = "LaunchShieldBot/1.0 (+https://audit.ii-x.com; deterministic-site-auditor)"
MAX_HTML_BYTES = 450_000
MAX_AUX_BYTES = 80_000

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Creem live API key", re.compile(r"\bcreem_live_[A-Za-z0-9_\-]{12,}\b")),
    ("OpenAI secret key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{24,}\b")),
    ("GitHub personal token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Supabase service_role JWT", re.compile(r"service_role[\"'\s:=]+eyJhbGci", re.I)),
    ("Private PEM key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


class SSRFBlockedError(ValueError):
    """Raised when a target URL resolves to private, loopback, or metadata IP ranges."""


def normalize_and_validate_url(raw_url: str, allow_private: bool = False) -> Tuple[str, str]:
    """Normalize target URL and block SSRF targets (loopback, RFC1918, metadata IPs)."""
    s = (raw_url or "").strip()
    if not s:
        raise SSRFBlockedError("Please enter a website URL (e.g. https://example.com).")
    if not re.match(r"^https?://", s, re.I):
        s = "https://" + s
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme.lower() not in ("http", "https"):
        raise SSRFBlockedError("Only http:// and https:// URLs are supported.")
    host = (parsed.hostname or "").strip().lower()
    if not host or "." not in host and host != "localhost":
        if not allow_private:
            raise SSRFBlockedError("Please enter a valid public domain name.")
    if not allow_private and host in ("localhost", "metadata.google.internal", "metadata"):
        raise SSRFBlockedError("Private or internal hostnames are blocked.")
    if parsed.port and parsed.port not in (80, 443) and not allow_private:
        raise SSRFBlockedError("Only standard web ports (80 / 443) are allowed.")

    # Resolve DNS and validate all returned IPs
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Could not resolve hostname '{host}': {exc}") from None

    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if not allow_private and (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise SSRFBlockedError(f"Target resolves to non-public IP ({ip_str}); blocked for security.")

    clean_path = parsed.path or "/"
    norm = urllib.parse.urlunparse((parsed.scheme.lower(), parsed.netloc, clean_path, "", parsed.query, ""))
    return norm, host


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private: bool = False) -> None:
        super().__init__()
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        joined = urllib.parse.urljoin(req.full_url, newurl)
        normalize_and_validate_url(joined, allow_private=self.allow_private)
        return super().redirect_request(req, fp, code, msg, headers, joined)


def _fetch_url(
    url: str,
    timeout: float = 10.0,
    max_bytes: int = MAX_HTML_BYTES,
    allow_private: bool = False,
) -> Dict[str, Any]:
    normalize_and_validate_url(url, allow_private=allow_private)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _SafeRedirectHandler(allow_private=allow_private),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
            "Accept-Encoding": "gzip",
        },
    )
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if hdrs.get("content-encoding", "").lower() == "gzip":
                import gzip
                try:
                    raw = gzip.decompress(raw)
                except Exception:
                    pass
            return {
                "ok": True,
                "status": int(resp.status),
                "final_url": resp.geturl(),
                "headers": hdrs,
                "ms": round((time.perf_counter() - t0) * 1000, 1),
                "body": raw.decode("utf-8", "replace"),
                "error": "",
            }
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = ""
        try:
            body = exc.read(min(max_bytes, 16_000)).decode("utf-8", "replace")
        except Exception:
            pass
        return {
            "ok": False,
            "status": int(exc.code),
            "final_url": exc.geturl(),
            "headers": hdrs,
            "ms": round((time.perf_counter() - t0) * 1000, 1),
            "body": body,
            "error": f"HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": -1,
            "final_url": url,
            "headers": {},
            "ms": round((time.perf_counter() - t0) * 1000, 1),
            "body": "",
            "error": str(exc)[:180],
        }


class _PageInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang = ""
        self.title = ""
        self._in_title = False
        self.metas: List[Dict[str, str]] = []
        self.links: List[Dict[str, str]] = []
        self.anchors: List[Tuple[str, str]] = []
        self._cur_href: Optional[str] = None
        self._cur_a_txt: List[str] = []
        self.h1_count = 0
        self.img_total = 0
        self.img_with_alt = 0
        self.jsonld_count = 0
        self.inputs_total = 0
        self.inputs_labeled = 0
        self.label_fors: set[str] = set()
        self.input_ids: List[Tuple[str, bool]] = []
        self.mailto_found = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "html" and not self.html_lang:
            self.html_lang = amap.get("lang", "").strip()
        elif t == "title":
            self._in_title = True
        elif t == "meta":
            self.metas.append(amap)
        elif t == "link":
            self.links.append(amap)
        elif t == "a":
            href = amap.get("href", "").strip()
            if href.lower().startswith("mailto:"):
                self.mailto_found = True
            self._cur_href = href
            self._cur_a_txt = [amap.get("aria-label", ""), amap.get("title", "")]
        elif t == "h1":
            self.h1_count += 1
        elif t == "img":
            self.img_total += 1
            if amap.get("alt", "").strip():
                self.img_with_alt += 1
        elif t == "script":
            if "ld+json" in amap.get("type", "").lower():
                self.jsonld_count += 1
        elif t == "label":
            if amap.get("for"):
                self.label_fors.add(amap["for"])
        elif t == "input":
            itype = amap.get("type", "text").lower()
            if itype not in ("hidden", "submit", "button", "reset"):
                self.inputs_total += 1
                has_inline = bool(amap.get("aria-label") or amap.get("aria-labelledby") or amap.get("placeholder"))
                self.input_ids.append((amap.get("id", ""), has_inline))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "a" and self._cur_href is not None:
            self.anchors.append((self._cur_href, " ".join(self._cur_a_txt).strip()))
            self._cur_href = None
            self._cur_a_txt = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._cur_href is not None:
            self._cur_a_txt.append(data)

    def finalize(self) -> None:
        self.title = re.sub(r"\s+", " ", self.title).strip()
        for iid, has_inline in self.input_ids:
            if has_inline or (iid and iid in self.label_fors):
                self.inputs_labeled += 1


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def run_audit(raw_url: str, allow_private: bool = False) -> Dict[str, Any]:
    """Run all 24 deterministic checks on a live URL and return structured scored report."""
    norm_url, host = normalize_and_validate_url(raw_url, allow_private=allow_private)
    main_res = _fetch_url(norm_url, timeout=12.0, max_bytes=MAX_HTML_BYTES, allow_private=allow_private)
    if main_res["status"] == -1:
        raise ValueError(f"Unable to reach {norm_url}: {main_res['error']}")

    final_url = main_res["final_url"]
    parsed_final = urllib.parse.urlparse(final_url)
    origin = f"{parsed_final.scheme}://{parsed_final.netloc}"
    hdrs = main_res["headers"]
    html_body = main_res["body"]
    low_body = html_body.lower()

    ins = _PageInspector()
    try:
        ins.feed(html_body)
    except Exception:
        pass
    ins.finalize()

    # Auxiliary probes (5x parallel, tight timeouts, SSRF-safe for Product Hunt traffic spikes)
    aux_specs = {
        "robots": (origin + "/robots.txt", 4.5, MAX_AUX_BYTES),
        "llms": (origin + "/llms.txt", 4.5, MAX_AUX_BYTES),
        "sitemap": (origin + "/sitemap.xml", 4.5, MAX_AUX_BYTES),
        "env": (origin + "/.env", 4.0, 4_000),
        "git": (origin + "/.git/HEAD", 4.0, 4_000),
    }
    aux_results: Dict[str, Dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futs = {
            pool.submit(_fetch_url, u, timeout=to, max_bytes=mb, allow_private=allow_private): k
            for k, (u, to, mb) in aux_specs.items()
        }
        for fut in concurrent.futures.as_completed(futs):
            k = futs[fut]
            try:
                aux_results[k] = fut.result()
            except Exception as exc:
                aux_results[k] = {"ok": False, "status": -1, "final_url": aux_specs[k][0], "headers": {}, "ms": 0.0, "body": "", "error": str(exc)}
    robots_res = aux_results["robots"]
    llms_res = aux_results["llms"]
    sitemap_res = aux_results["sitemap"]
    env_res = aux_results["env"]
    git_res = aux_results["git"]

    checks: List[Dict[str, Any]] = []

    def add(cid: str, pillar: str, weight: int, passed: bool, severity_if_fail: str,
            title: str, detail: str, fix_snippet: str) -> None:
        checks.append({
            "id": cid,
            "pillar": pillar,
            "weight": weight,
            "earned": weight if passed else 0,
            "status": "PASS" if passed else severity_if_fail,
            "title": title,
            "detail": detail,
            "fix_snippet": fix_snippet if not passed else "",
        })

    # --- PILLAR 1: Security & Vibe-Code Leak Hygiene (25 pts) ---
    is_https = parsed_final.scheme == "https"
    add(
        "SEC-HTTPS", "security", 5, is_https, "CRITICAL",
        "HTTPS / TLS Enforced",
        f"Final URL uses {parsed_final.scheme.upper()}." if is_https else "Site loaded over insecure HTTP without HTTPS redirect.",
        "server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
    )

    hsts = hdrs.get("strict-transport-security", "")
    add(
        "SEC-HSTS", "security", 3, bool(hsts), "WARN",
        "Strict-Transport-Security (HSTS) Header",
        f"HSTS present: {hsts[:64]}" if hsts else "Missing Strict-Transport-Security header (browsers may allow downgrade attacks).",
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
    )

    csp = hdrs.get("content-security-policy", "")
    add(
        "SEC-CSP", "security", 4, bool(csp), "WARN",
        "Content-Security-Policy (CSP) Header",
        "CSP header configured." if csp else "No Content-Security-Policy header found (raises XSS / script-injection exposure).",
        'add_header Content-Security-Policy "default-src \'self\'; img-src \'self\' data: https:; style-src \'self\' \'unsafe-inline\';" always;',
    )

    nosniff = "nosniff" in hdrs.get("x-content-type-options", "").lower()
    add(
        "SEC-NOSNIFF", "security", 2, nosniff, "WARN",
        "X-Content-Type-Options: nosniff",
        "MIME sniffing protection enabled." if nosniff else "Missing X-Content-Type-Options: nosniff header.",
        'add_header X-Content-Type-Options "nosniff" always;',
    )

    frame_ok = bool(hdrs.get("x-frame-options")) or ("frame-ancestors" in csp.lower())
    add(
        "SEC-FRAME", "security", 2, frame_ok, "WARN",
        "Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        "Clickjacking header present." if frame_ok else "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
        'add_header X-Frame-Options "DENY" always;',
    )

    env_exposed = env_res["status"] == 200 and bool(re.search(r"^[A-Z0-9_]{3,}=.+", env_res["body"], re.M))
    git_exposed = git_res["status"] == 200 and "ref: refs/" in git_res["body"]
    add(
        "SEC-DOTFILES", "security", 5, not (env_exposed or git_exposed), "CRITICAL",
        "No Exposed /.env or /.git/HEAD",
        "Sensitive dotfiles properly blocked." if not (env_exposed or git_exposed)
        else f"CRITICAL LEAK: exposed {'/.env ' if env_exposed else ''}{'/.git/HEAD' if git_exposed else ''}!",
        "location ~ /\\.(env|git|ht) {\n  deny all;\n  return 404;\n}",
    )

    leaked = [label for label, pat in SECRET_PATTERNS if pat.search(html_body)]
    add(
        "SEC-SECRETS", "security", 4, not leaked, "CRITICAL",
        "Zero Hardcoded API Secrets in HTML",
        "No known secret key patterns found in page source." if not leaked
        else f"Detected potential secret pattern(s) in HTML: {', '.join(leaked)}.",
        "# Rotate exposed keys immediately and move secret calls to a server-side endpoint / Cloudflare Worker.\n# Never embed live secret keys or service_role tokens in client HTML/JS.",
    )

    # --- PILLAR 2: Payment & Store Approval Readiness (25 pts) ---
    anchor_blob = " ".join(f"{h} {t}" for h, t in ins.anchors).lower()
    has_privacy = bool(re.search(r"(privacy|datenschutz|confidentialit)", anchor_blob))
    add(
        "PAY-PRIVACY", "payment", 6, has_privacy, "CRITICAL",
        "Privacy Policy Link Present (Creem / Stripe / GDPR Required)",
        "Privacy policy link detected in page navigation/footer." if has_privacy
        else "No Privacy Policy link found — payment processors (Creem, Stripe, Paddle) reject stores without one.",
        '<a href="/privacy">Privacy Policy</a>\n<!-- Host a dedicated /privacy page detailing data retention, billing processor, and support contact. -->',
    )

    has_terms = bool(re.search(r"(terms|tos|agb|conditions|legal)", anchor_blob))
    add(
        "PAY-TERMS", "payment", 5, has_terms, "CRITICAL",
        "Terms of Service Link Present",
        "Terms/Legal link detected." if has_terms
        else "No Terms of Service link detected — required for SaaS MoR approval and chargeback defense.",
        '<a href="/terms">Terms of Service</a>\n<!-- Include scope of service, subscription renewal rules, acceptable use, and governing disclaimer. -->',
    )

    has_refund = bool(re.search(r"(refund|cancellation|return|widerruf|remboursement|pricing|billing)", anchor_blob))
    has_refund_explicit = bool(re.search(r"(refund|cancellation|return policy|widerruf|remboursement)", anchor_blob + " " + low_body))
    add(
        "PAY-REFUND", "payment", 5, has_refund_explicit, "WARN",
        "Refund / Cancellation Policy Disclosure",
        "Refund/cancellation disclosure detected." if has_refund_explicit
        else "No explicit refund or cancellation policy wording found — strongly recommended for Creem/Stripe approval & EU 14-day digital rules.",
        '<a href="/refund">Refund Policy</a>\n<!-- Clearly state your refund window (e.g., 14-day satisfaction guarantee or digital delivery waiver) and support email. -->',
    )

    has_contact = ins.mailto_found or bool(re.search(r"(contact|support|help|impressum)", anchor_blob)) or bool(re.search(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", low_body))
    add(
        "PAY-CONTACT", "payment", 5, has_contact, "CRITICAL",
        "Clear Support / Contact Channel Visible",
        "Support email or contact route found." if has_contact
        else "No contact email or support link found on the landing page — frequent cause of payment onboarding rejections.",
        '<a href="mailto:support@yourdomain.com">Support: support@yourdomain.com</a>',
    )

    has_pricing = bool(re.search(r"(pricing|plans|tarifs|preise|\$\d+|€\d+|/mo|one-time)", anchor_blob + " " + low_body))
    add(
        "PAY-PRICING", "payment", 4, has_pricing, "WARN",
        "Transparent Public Pricing Signal",
        "Pricing / plan indicators detected on landing page." if has_pricing
        else "No clear pricing or plan details detected — payment reviewers verify what customers pay before approving live checkout.",
        '<section id="pricing">\n  <h2>Simple Transparent Pricing</h2>\n  <p>Starter: $19 one-time &middot; Pro: $29/mo — cancel anytime.</p>\n</section>',
    )

    # --- PILLAR 3: EAA / WCAG 2.1 Accessibility Basics (15 pts) ---
    add(
        "A11Y-LANG", "accessibility", 4, bool(ins.html_lang), "WARN",
        "HTML lang Attribute Declared (WCAG 3.1.1)",
        f'<html lang="{ins.html_lang}"> declared.' if ins.html_lang else "Missing lang attribute on <html> (breaks screen readers and EU EAA checks).",
        '<!doctype html>\n<html lang="en">',
    )

    vp_meta = next((m.get("content", "") for m in ins.metas if m.get("name", "").lower() == "viewport"), "")
    vp_ok = bool(vp_meta) and ("user-scalable=no" not in vp_meta.lower()) and ("maximum-scale=1" not in vp_meta.lower())
    add(
        "A11Y-VIEWPORT", "accessibility", 3, vp_ok, "WARN",
        "Accessible Mobile Viewport (Zoom Permitted)",
        "Viewport meta tag allows user zoom." if vp_ok else "Viewport meta missing or disables pinch-to-zoom (fails WCAG 1.4.4).",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
    )

    alt_ok = (ins.img_total == 0) or (ins.img_with_alt / max(1, ins.img_total) >= 0.85)
    add(
        "A11Y-IMG-ALT", "accessibility", 4, alt_ok, "WARN",
        "Image Alt-Text Coverage (>= 85%)",
        f"{ins.img_with_alt}/{ins.img_total} images have alt text." if ins.img_total else "No <img> tags missing alt attributes.",
        '<img src="/hero.png" alt="Concise description of the product screenshot">',
    )

    h1_ok = ins.h1_count == 1
    add(
        "A11Y-H1", "accessibility", 4, h1_ok, "WARN",
        "Single Primary <h1> Heading",
        f"Found exactly 1 <h1> heading." if h1_ok else f"Found {ins.h1_count} <h1> tags (use exactly 1 clear primary heading for accessibility & SEO).",
        "<h1>Clear Value Proposition in One Line</h1>",
    )

    # --- PILLAR 4: AI Search / GEO Visibility (20 pts) ---
    llms_ok = llms_res["status"] == 200 and len(llms_res["body"].strip()) >= 80 and "<html" not in llms_res["body"][:200].lower()
    add(
        "GEO-LLMS", "geo", 6, llms_ok, "WARN",
        "/llms.txt AI Discovery Manifest Present",
        f"/llms.txt live ({len(llms_res['body'])} bytes)." if llms_ok
        else "No valid /llms.txt found — adding one helps ChatGPT, Perplexity, and Claude cite your product & pricing accurately.",
        "# YourBrand — One-Line Product Summary\n\n> Concise factual summary of what your product does, who it serves, and exact pricing.\n\n## Key Links\n- App: https://yourdomain.com/\n- Pricing: https://yourdomain.com/#pricing\n- Docs: https://yourdomain.com/docs\n",
    )

    robots_ok = robots_res["status"] == 200 and len(robots_res["body"].strip()) > 0
    ai_blocked = robots_ok and bool(re.search(r"user-agent:\s*(gptbot|perplexitybot|claudebot|oai-searchbot)[\s\S]{0,80}disallow:\s*/\s*$", robots_res["body"], re.I | re.M))
    add(
        "GEO-ROBOTS", "geo", 4, robots_ok and not ai_blocked, "WARN",
        "/robots.txt Present & AI Search Bots Permitted",
        "robots.txt reachable and does not blanket-block AI search bots." if (robots_ok and not ai_blocked)
        else ("robots.txt appears to block AI search crawlers (GPTBot/PerplexityBot/ClaudeBot)." if ai_blocked else "No /robots.txt found."),
        "User-agent: *\nAllow: /\nSitemap: https://yourdomain.com/sitemap.xml",
    )

    add(
        "GEO-JSONLD", "geo", 4, ins.jsonld_count >= 1, "WARN",
        "Structured Data (JSON-LD Schema)",
        f"Detected {ins.jsonld_count} JSON-LD block(s)." if ins.jsonld_count else "No JSON-LD structured data found (SoftwareApplication / FAQPage boosts Google & AI citations).",
        '<script type="application/ld+json">\n{"@context":"https://schema.org","@type":"SoftwareApplication","name":"YourApp","applicationCategory":"BusinessApplication","url":"https://yourdomain.com"}\n</script>',
    )

    og_props = {m.get("property", "").lower(): m.get("content", "") for m in ins.metas if m.get("property")}
    og_ok = bool(og_props.get("og:title") and og_props.get("og:description"))
    add(
        "GEO-OG", "geo", 3, og_ok, "WARN",
        "OpenGraph Social & Link Preview Tags",
        "og:title and og:description present." if og_ok else "Missing og:title or og:description (links shared on X, Slack, Reddit, and HN look bare).",
        '<meta property="og:title" content="YourApp — Fast Product Tagline">\n<meta property="og:description" content="One sentence explaining the exact problem you solve.">\n<meta property="og:image" content="https://yourdomain.com/og-card.png">',
    )

    has_canonical = any("canonical" in (lk.get("rel", "").lower()) and lk.get("href") for lk in ins.links)
    add(
        "GEO-CANONICAL", "geo", 3, has_canonical, "WARN",
        "Canonical URL Tag Declared",
        "Canonical link tag found." if has_canonical else "Missing <link rel='canonical'> tag (prevents duplicate URL dilution).",
        f'<link rel="canonical" href="{final_url}">',
    )

    # --- PILLAR 5: Core SEO & Speed Basics (15 pts) ---
    tlen = len(ins.title)
    title_ok = 12 <= tlen <= 70
    add(
        "SEO-TITLE", "seo", 4, title_ok, "WARN",
        "Page <title> Length Optimal (12–70 chars)",
        f"Title ({tlen} chars): '{ins.title[:65]}'" if title_ok else f"Title length is {tlen} chars (aim for 12–70 chars with your primary keyword).",
        "<title>YourProduct — Primary Keyword &amp; Benefit</title>",
    )

    meta_desc = next((m.get("content", "").strip() for m in ins.metas if m.get("name", "").lower() == "description"), "")
    dlen = len(meta_desc)
    desc_ok = 45 <= dlen <= 170
    add(
        "SEO-DESC", "seo", 4, desc_ok, "WARN",
        "Meta Description Optimal (45–170 chars)",
        f"Meta description length is {dlen} chars." if desc_ok else f"Meta description is {dlen} chars (missing or suboptimal; aim for 45–170 chars).",
        '<meta name="description" content="Clear 120-155 character summary explaining what your tool does, who it helps, and its free tier.">',
    )

    smap_ok = sitemap_res["status"] == 200 and ("<urlset" in sitemap_res["body"].lower() or "<sitemapindex" in sitemap_res["body"].lower())
    add(
        "SEO-SITEMAP", "seo", 4, smap_ok, "WARN",
        "XML Sitemap Available (/sitemap.xml)",
        "Valid XML sitemap detected." if smap_ok else "No valid /sitemap.xml detected (slows search discovery of landing pages).",
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>https://yourdomain.com/</loc></url>\n</urlset>',
    )

    fast_ok = main_res["ms"] <= 1800
    add(
        "SEO-SPEED", "seo", 3, fast_ok, "WARN",
        "Fast Initial Server Response (<= 1,800 ms)",
        f"Response fetched in {main_res['ms']} ms (HTTP {main_res['status']}).",
        "# Enable Cloudflare proxying / edge caching and gzip/brotli compression on your origin Nginx/CDN.",
    )

    # Aggregate scores per pillar
    pillars: Dict[str, Dict[str, int]] = {}
    for c in checks:
        p = c["pillar"]
        if p not in pillars:
            pillars[p] = {"earned": 0, "possible": 0, "passed": 0, "failed": 0}
        pillars[p]["earned"] += c["earned"]
        pillars[p]["possible"] += c["weight"]
        if c["status"] == "PASS":
            pillars[p]["passed"] += 1
        else:
            pillars[p]["failed"] += 1

    total_score = sum(c["earned"] for c in checks)
    crit_count = sum(1 for c in checks if c["status"] == "CRITICAL")
    warn_count = sum(1 for c in checks if c["status"] == "WARN")
    pass_count = sum(1 for c in checks if c["status"] == "PASS")

    return {
        "target_url": norm_url,
        "final_url": final_url,
        "host": host,
        "http_status": main_res["status"],
        "response_ms": main_res["ms"],
        "score": total_score,
        "grade": _grade(total_score),
        "summary": {
            "total_checks": len(checks),
            "passed": pass_count,
            "critical": crit_count,
            "warnings": warn_count,
        },
        "pillars": pillars,
        "checks": checks,
        "llm_tokens_used": 0,
    }
