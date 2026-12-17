"""LaunchShield 25-Point Batch Website Auditor — Apify Store Actor (Pay-Per-Event ready)."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

# Support both containerized Apify build (./src) and local workspace dry-run (../src)
HERE = Path(__file__).resolve().parent
if (HERE / "src").exists():
    sys.path.insert(0, str(HERE))
else:
    sys.path.insert(0, str(HERE.parent))

from src.scanner import run_audit  # noqa: E402


def _audit_single(url: str) -> dict[str, Any]:
    try:
        res = run_audit(url)
        checks = res.get("checks") or []
        return {
            "url": url,
            "finalUrl": res.get("final_url", url),
            "httpStatus": res.get("http_status"),
            "responseMs": res.get("response_ms"),
            "score": res.get("score"),
            "grade": res.get("grade"),
            "passCount": sum(1 for c in checks if c.get("status") == "PASS"),
            "warnCount": sum(1 for c in checks if c.get("status") == "WARN"),
            "failCount": sum(1 for c in checks if c.get("status") == "FAIL"),
            "failedChecks": [c.get("id") for c in checks if c.get("status") == "FAIL"],
            "warnedChecks": [c.get("id") for c in checks if c.get("status") == "WARN"],
            "checks": checks,
            "interactiveReport": f"https://audit.ii-x.com/?url={url}",
            "error": None,
        }
    except Exception as exc:
        return {
            "url": url,
            "score": 0,
            "grade": "F",
            "passCount": 0,
            "warnCount": 0,
            "failCount": 0,
            "failedChecks": [],
            "warnedChecks": [],
            "checks": [],
            "error": str(exc)[:300],
        }


async def run_apify() -> None:
    from apify import Actor  # type: ignore

    async with Actor:
        inp = await Actor.get_input() or {}
        urls = [str(u).strip() for u in (inp.get("urls") or []) if str(u).strip()][:100]
        concurrency = max(1, min(10, int(inp.get("maxConcurrency") or 5)))
        if not urls:
            Actor.log.warning("No URLs provided in input.")
            return

        loop = asyncio.get_running_loop()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            tasks = [loop.run_in_executor(pool, _audit_single, u) for u in urls]
            for fut in asyncio.as_completed(tasks):
                item = await fut
                await Actor.push_data(item)
                if hasattr(Actor, "charge"):
                    try:
                        await Actor.charge(event_name="site-audited", count=1)
                    except Exception:
                        pass


def run_local_dry_run() -> int:
    raw = os.environ.get("LS_LOCAL_URLS", "https://audit.ii-x.com")
    urls = [u.strip() for u in raw.split(",") if u.strip()]
    results = [_audit_single(u) for u in urls]
    print(json.dumps(results, indent=2))
    return 0 if all(r.get("error") is None for r in results) else 1


if __name__ == "__main__":
    if os.environ.get("LS_LOCAL_DRY_RUN") == "1":
        raise SystemExit(run_local_dry_run())
    asyncio.run(run_apify())
