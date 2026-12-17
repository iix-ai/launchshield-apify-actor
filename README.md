# LaunchShield 25-Point Pre-Launch & AI GEO Website Auditor

Audit **1 to 100 websites per run** across **25 deterministic, zero-LLM checks** covering the exact blockers that delay launches, trigger payment-processor rejections, or leak credentials:

1. **Vibe-Code Security & Leak Detection**: exposed `/.env`, `/.git/HEAD`, leaked client-side API keys, Content-Security-Policy (CSP), HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`
2. **Stripe / Creem / Merchant-of-Record Approval**: `/privacy`, `/terms`, `/refund` policies, visible support email, HTTPS enforcement
3. **EU EAA / WCAG Accessibility**: `<html lang>`, single `<h1>`, image `alt` coverage, viewport zoom, semantic landmarks
4. **AI Search (GEO) & SEO**: `/llms.txt`, `/robots.txt`, `/sitemap.xml`, canonical tags, OpenGraph metadata, JSON-LD structured data

## Ideal For

- **Web & SEO Agencies** batch-auditing prospect lists and generating client readiness reports
- **AI Coding / SaaS Studios** running pre-release security & compliance sweeps across client portfolios
- **Lead-Generation & Outbound Teams** scoring prospect websites for missing CSP, `/llms.txt`, or accessibility compliance

## Sample Output

```json
{
  "url": "https://example.com",
  "httpStatus": 200,
  "score": 84,
  "grade": "B",
  "passCount": 21,
  "warnCount": 2,
  "failCount": 2,
  "failedChecks": ["SEC-CSP", "GEO-LLMS"],
  "interactiveReport": "https://audit.ii-x.com/?url=https://example.com"
}
```

## Also Available

- **Web Scanner & Fix Packs**: [https://audit.ii-x.com](https://audit.ii-x.com)
- **GitHub Action (CI/CD)**: `uses: iix-ai/launchshield-action@v1`
- **MCP Server (Claude / Cursor)**: [iix-ai/launchshield-mcp](https://github.com/iix-ai/launchshield-mcp)
