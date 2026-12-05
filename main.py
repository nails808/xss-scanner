"""
Entry point. Reads targets.txt, runs the scan pool, prints a summary
and writes a JSON report.
"""
import argparse
import asyncio
import json
import logging
import os
import sys
import time
import urllib.parse as up
from pathlib import Path

# Imports must work from any cwd: the project dir is this file's dir.
sys.path.insert(0, str(Path(__file__).resolve().parent))

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
# httpx logs every request at INFO; keep the scanner's own logs readable.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
log = logging.getLogger(__name__)


def _parse_args():
    p = argparse.ArgumentParser(
        description="Async reflected/stored XSS scanner "
                    "(authorised targets only).")
    p.add_argument("target_file", nargs="?", default=None,
                   help="file with one target per line "
                        "(default: targets.txt next to this script)")
    p.add_argument("--output", default=None,
                   help="JSON report path "
                        "(default: xss-results-<timestamp>.json)")
    p.add_argument("--dry-run", action="store_true",
                   help="crawl and list what would be probed; send nothing")
    p.add_argument("--proxy", default=None,
                   help="proxy URL, overrides PROXY from the environment")
    return p.parse_args()


async def _dry_run_target(target):
    """Crawl one target and print what would be probed. Sends nothing."""
    from scanner import _crawl, _client, _normalise_base
    base = _normalise_base(target)
    async with _client() as client:
        urls, forms_by_page = await _crawl(client, base)
        urls.add(base)
        print(f"\n== {base} ==")
        print(f"  {len(urls)} URL(s) discovered")
        for u in sorted(urls):
            params = list(up.parse_qs(up.urlparse(u).query,
                                      keep_blank_values=True).keys())
            print(f"    {u}" + (f"  params: {', '.join(params)}" if params else ""))
        total = sum(len(v) for v in forms_by_page.values())
        print(f"  {total} form(s) on {len(forms_by_page)} page(s)")
        for page, forms in forms_by_page.items():
            for f in forms:
                fields = ", ".join(x["name"] for x in f["fields"])
                print(f"    {f['method'].upper()} {f['action']} fields: {fields}")


def main():
    args = _parse_args()
    # --proxy must win over the env value, so set it before config is
    # imported (config reads the environment at import time).
    if args.proxy:
        os.environ["PROXY"] = args.proxy

    import config
    from scanner import scan_target
    import telegram

    config.validate()

    script_dir = Path(__file__).resolve().parent
    tf = args.target_file or str(script_dir / "targets.txt")
    output = args.output or f"xss-results-{time.strftime('%Y%m%d-%H%M%S')}.json"

    async def run():
        targets = [l.strip() for l in Path(tf).read_text().splitlines()
                   if l.strip() and not l.startswith("#")]
        if not targets:
            print("No targets in file.")
            return

        if args.dry_run:
            print(f"DRY RUN - {len(targets)} target(s), "
                  "nothing will be sent or probed")
            for t in targets:
                await _dry_run_target(t)
            return

        await telegram.send(f"🚀 <b>XSS scan started</b>\n{len(targets)} target(s)")
        sem = asyncio.Semaphore(config.CONCURRENCY)
        host_sems: dict = {}
        start = time.time()

        results = await asyncio.gather(
            *(scan_target(t, sem, host_sems) for t in targets),
            return_exceptions=True,
        )

        all_findings = []
        for t, r in zip(targets, results):
            if isinstance(r, Exception):
                log.exception("scan failed for %s", t)
                continue
            if isinstance(r, list):
                all_findings.extend(r)

        elapsed = time.time() - start
        report = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                  "targets": targets,
                  "findings": all_findings}
        Path(output).write_text(json.dumps(report, indent=2))
        print(f"Report written to {output}")
        summary = (f"🏁 <b>Scan complete</b>\n{len(targets)} targets, "
                   f"{len(all_findings)} finding(s), {elapsed:.1f}s")
        print(summary)
        await telegram.send(summary)

    asyncio.run(run())


if __name__ == "__main__":
    main()
