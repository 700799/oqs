"""Command line entry point: qguard example.com [more hosts...]"""

import argparse
import json
import os
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import __version__
from . import scan as scan_module
from .cbom import cbom
from .scan import denied, family, parse_target, port_allowed, scan, target_key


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


def _age_minutes(result):
    try:
        then = datetime.fromisoformat(result["scanned_at"])
        return (datetime.now(timezone.utc) - then).total_seconds() / 60
    except (TypeError, KeyError, ValueError):
        return float("inf")


def _normalise(raw_targets, policy=None):
    seen, out = set(), []
    for raw in raw_targets:
        try:
            proto, host, port = parse_target(raw)
        except ValueError as exc:
            print("skipping %s" % exc, file=sys.stderr)
            if policy:
                policy["refused"] += 1
            continue
        key = target_key(proto, host, port)
        if policy:
            if denied(host, policy["denylist"]):
                print("refused %s: on the deny list" % key, file=sys.stderr)
                policy["refused"] += 1
                continue
            if family(proto) not in policy["protocols"]:
                print("refused %s: %s scanning is not enabled; add --protocols %s"
                      % (key, family(proto), ",".join(sorted(policy["protocols"] | {family(proto)}))), file=sys.stderr)
                policy["refused"] += 1
                continue
            if not policy["any_port"] and not port_allowed(proto, port):
                print("refused %s: port %d is not a standard %s port (see --any-port)" % (key, port, proto),
                      file=sys.stderr)
                policy["refused"] += 1
                continue
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _line(result):
    if result["status"] != "ok":
        return "%-34s ERROR  %s" % (result["target"], result["error"])
    a = result["assessment"]
    extra = ""
    if "protocols" in result:
        extra = "tls=" + "/".join(p["id"].split(" ")[1] for p in result["protocols"] if p["supported"])
    return "%-34s %-2s  %-28s kex=%-24s %s" % (
        result["target"], a["grade"], a["answer"]["text"], a["default_group"] or "-", extra)


def _why(result):
    """The lines under a result that needs attention: the reason, the problems found and the settings that fix it."""
    a = result.get("assessment")
    if not a:
        return []
    out = [] if a["answer"]["value"] == "yes" else ["Why: " + a["summary"]]
    out += ["- " + f["title"] for f in a["findings"] if f["severity"] in ("bad", "warn")]
    if a["answer"]["value"] == "unknown":            # the other problems are those of whatever answered
        out = [out[0], '- %s: certificate issued by "%s"' % (a["findings"][0]["title"], result["certificate"]["interception"]["issuer"]),
               "Try: scan from another network, or add --own-ca if the site is meant to use its own certificate authority."]
    if a["advice"]:
        out.append("Fix: " + a["advice"]["text"])
        for s in a["advice"]["settings"]:
            out.append("  %s, %s (needs %s):" % (s["software"], s["where"], s["needs"]))
            out += ["    " + line for line in s["setting"].splitlines()]
    return ["    " + line for line in out]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="qguard", description="Post-quantum readiness scanner for TLS, STARTTLS, SSH and IKEv2",
                                     epilog="Exit code: 0 when every target was scanned, 1 when at least one could not be, "
                                            "2 when there was nothing to scan or an option is wrong.")
    parser.add_argument("targets", nargs="*",
                        help="host, host:port, or URL such as ssh://host, ike://host, smtp://host:587")
    parser.add_argument("-f", "--targets-file", help="file with one target per line (# comments allowed)")
    parser.add_argument("-o", "--output", help="write JSON report here (default: stdout summary only)")
    parser.add_argument("--cbom", metavar="FILE",
                        help="also write a cryptographic bill of materials here (CycloneDX 1.6 JSON)")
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
    parser.add_argument("--max-adhoc", type=int, default=0,
                        help="at most this many command-line targets per run (0 = unlimited)")
    parser.add_argument("--cooldown", type=int, default=0,
                        help="do not rescan a command-line target scanned less than this many minutes ago")
    parser.add_argument("--protocols", default="tls,starttls",
                        help="protocol families that may be scanned: tls, starttls, ssh, ike "
                             "(default: tls,starttls)")
    parser.add_argument("--denylist", help="file of hosts never to scan (subdomains included)")
    parser.add_argument("--any-port", action="store_true", help="allow ports outside the usual TLS set")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow loopback/private/internal addresses (off by default)")
    parser.add_argument("--own-ca", action="store_true",
                        help="the targets use a certificate authority of their own, so do not take a certificate "
                             "missing from the public logs for an intercepted connection")
    parser.add_argument("--brief", action="store_true", help="one line per target, without reasons and fixes")
    parser.add_argument("--ignore-errors", action="store_true",
                        help="exit with 0 even when a target could not be scanned")
    parser.add_argument("--contact", default=os.environ.get("CI_PROJECT_URL", ""),
                        help="URL added to the User-Agent so site operators can reach you")
    parser.add_argument("--json", action="store_true", help="print the full JSON report to stdout")
    args = parser.parse_intermixed_args(argv)

    denylist = []
    if args.denylist and os.path.exists(args.denylist):
        denylist = [parse_target(t).host for t in _read_targets_file(args.denylist)]
    protocols = set(_split(args.protocols.lower()))
    unknown = protocols - {"tls", "starttls", "ssh", "ike"}
    if unknown:
        parser.error("unknown protocol(s): %s" % ", ".join(sorted(unknown)))
    policy = {"denylist": denylist, "any_port": args.any_port, "protocols": protocols, "refused": 0}
    if re.match(r"^https://[\w./~-]+$", args.contact or ""):
        scan_module.USER_AGENT = "qguard/%s (TLS configuration check; +%s)" % (__version__, args.contact)

    adhoc = []
    for item in args.targets:
        adhoc += _split(item)
    adhoc = _normalise(adhoc, policy)
    if args.max_adhoc and len(adhoc) > args.max_adhoc:
        print("refused: %d targets requested, limit is %d per run" % (len(adhoc), args.max_adhoc), file=sys.stderr)
        return 2
    requested = list(adhoc)
    if args.targets_file:
        requested += _read_targets_file(args.targets_file)
    requested = _normalise(requested, policy)
    missed = policy["refused"]
    forget = set(_normalise(_split(args.forget)))

    previous = {r["target"]: r for r in _load_previous(args.previous)}
    previous = {t: r for t, r in previous.items() if t in _normalise([t], policy)}
    explicit = set()
    for target in adhoc:
        if args.cooldown and _age_minutes(previous.get(target)) < args.cooldown:
            print("skipping %s: scanned less than %d minutes ago" % (target, args.cooldown), file=sys.stderr)
        else:
            explicit.add(target)
    targets = [t for t in requested + [t for t in previous if t not in requested] if t not in forget]
    if len(targets) > args.max_targets:
        print("too many targets (%d); keeping the first %d" % (len(targets), args.max_targets), file=sys.stderr)
        missed += len(targets) - args.max_targets
        targets = targets[:args.max_targets]
    if not targets:
        print("no targets to scan" + ("" if requested or missed else "; try: qguard example.com"), file=sys.stderr)
        return 2

    to_scan = [t for t in targets
               if not (args.only_new and t not in explicit and previous.get(t, {}).get("status") == "ok")]
    results = {t: previous[t] for t in targets if t not in to_scan}
    with ThreadPoolExecutor(max(1, args.jobs)) as pool:
        for result in pool.map(lambda t: scan(t, timeout=args.timeout, allow_private=args.allow_private,
                                              own_ca=args.own_ca), to_scan):
            if result["status"] != "ok" or result["assessment"]["answer"]["value"] == "unknown":
                missed += 1
            if result.get("refused"):
                print("%s: %s" % (result["target"], result["error"]), file=sys.stderr)
                results.pop(result["target"], None)
                continue
            results[result["target"]] = result
            if not args.json:
                print("\n".join([_line(result)] + ([] if args.brief else _why(result))), flush=True)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanner_version": __version__,
        "project_url": args.project_url,
        "ref": args.ref,
        "results": [results[t] for t in sorted(results)],
    }
    for path, make in ((args.output, lambda r: r), (args.cbom, cbom)):
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(make(report), handle, indent=1)
            print("wrote %s (%d targets)" % (path, len(results)), file=sys.stderr)
    if args.json:
        json.dump(report, sys.stdout, indent=1)
    return 1 if missed and not args.ignore_errors else 0


if __name__ == "__main__":
    sys.exit(main())
