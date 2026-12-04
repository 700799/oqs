"""Command line entry point: python -m scanner example.com [more hosts...]"""

import argparse
import json
import os
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import __version__
from .scan import parse_target, scan, target_key


def _split(text):
    return [t for t in re.split(r"[\s,;]+", text or "") if t]


def _read_targets_file(path):
    targets = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            targets += _split(line.split("#", 1)[0])
    return targets


def _load_previous(source):
    """Load an earlier results.json from a path or URL; missing is not an error."""
    if not source:
        return []
    try:
        if re.match(r"^https?://", source):
            with urllib.request.urlopen(source, timeout=20) as resp:
                data = json.load(resp)
        else:
            with open(source, encoding="utf-8") as handle:
                data = json.load(handle)
        return [r for r in data.get("results", []) if isinstance(r, dict) and r.get("target")]
    except Exception as exc:
        print("note: no previous results loaded from %s (%s)" % (source, exc), file=sys.stderr)
        return []


def _normalise(raw_targets):
    seen, out = set(), []
    for raw in raw_targets:
        try:
            host, port = parse_target(raw)
        except ValueError as exc:
            print("skipping %s" % exc, file=sys.stderr)
            continue
        key = target_key(host, port)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _line(result):
    if result["status"] != "ok":
        return "%-32s ERROR  %s" % (result["target"], result["error"])
    a = result["assessment"]
    protos = "/".join(p["id"].split(" ")[1] for p in result["protocols"] if p["supported"])
    return "%-32s %-2s  %-26s kex=%-20s tls=%s" % (
        result["target"], a["grade"], a["verdict"], a["default_group"] or "-", protos)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pq-scan", description="Post-quantum TLS readiness scanner")
    parser.add_argument("targets", nargs="*", help="host, host:port or URL (also comma/space separated)")
    parser.add_argument("-f", "--targets-file", help="file with one target per line (# comments allowed)")
    parser.add_argument("-o", "--output", help="write JSON report here (default: stdout summary only)")
    parser.add_argument("--previous", help="path or URL of an earlier report; its hosts are rescanned and kept")
    parser.add_argument("--forget", default="", help="targets to drop from the report")
    parser.add_argument("--only-new", action="store_true",
                        help="reuse previous results as-is; scan only targets named on the command line or missing")
    parser.add_argument("--project-url", default=os.environ.get("CI_PROJECT_URL", ""),
                        help="GitLab project URL, used by the site for its 'scan a site' link")
    parser.add_argument("--ref", default=os.environ.get("CI_DEFAULT_BRANCH", "main"))
    parser.add_argument("-j", "--jobs", type=int, default=4, help="hosts scanned in parallel")
    parser.add_argument("-t", "--timeout", type=float, default=8.0, help="per-connection timeout in seconds")
    parser.add_argument("--max-targets", type=int, default=150)
    parser.add_argument("--json", action="store_true", help="print the full JSON report to stdout")
    args = parser.parse_args(argv)

    requested = []
    for item in args.targets:
        requested += _split(item)
    explicit = set(_normalise(requested))
    if args.targets_file:
        requested += _read_targets_file(args.targets_file)
    requested = _normalise(requested)
    forget = set(_normalise(_split(args.forget)))

    previous = {r["target"]: r for r in _load_previous(args.previous)}
    targets = [t for t in requested + [t for t in previous if t not in requested] if t not in forget]
    if len(targets) > args.max_targets:
        print("too many targets (%d); keeping the first %d" % (len(targets), args.max_targets), file=sys.stderr)
        targets = targets[:args.max_targets]
    if not targets:
        parser.error("no targets given")

    to_scan = [t for t in targets
               if not (args.only_new and t not in explicit and previous.get(t, {}).get("status") == "ok")]
    results = {t: previous[t] for t in targets if t not in to_scan}
    with ThreadPoolExecutor(max(1, args.jobs)) as pool:
        for result in pool.map(lambda t: scan(t, timeout=args.timeout), to_scan):
            results[result["target"]] = result
            if not args.json:
                print(_line(result), flush=True)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanner_version": __version__,
        "project_url": args.project_url,
        "ref": args.ref,
        "results": [results[t] for t in sorted(results)],
    }
    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=1)
        print("wrote %s (%d targets)" % (args.output, len(results)), file=sys.stderr)
    if args.json:
        json.dump(report, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
