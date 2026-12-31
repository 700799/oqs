"""Checks the scanner against real public servers, with OpenSSL and OpenSSH as independent judges.

    python3 tools/public_sites.py [targets file]

Scans every target with both implementations, then connects to the same address with
`openssl s_client` (3.5 or later) or `ssh` (OpenSSH 10 or later), whose default settings ask for
ML-KEM the way current browsers and SSH clients do. Exits with 1 when an implementation names another
key exchange than the judge, when the two disagree with each other, or when a connection looks
intercepted. A server that cannot be reached is reported, not counted as a fault.
Run it from a network that does not inspect traffic; .github/workflows/public-sites.yml does.
"""

import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "tools" / "public_sites.txt")
OPTIONS = ["-f", TARGETS, "--protocols", "tls,starttls,ssh", "--contact", "https://github.com/700799/oqs", "--json",
           "--ignore-errors"]
# The same method under two names.
SAME = {"sntrup761x25519-sha512": "sntrup761x25519-sha512@openssh.com", "X25519": "x25519", "prime256v1": "secp256r1"}


def scan(command, **env):
    out = subprocess.run(command + OPTIONS, capture_output=True, text=True, cwd=ROOT, env={**os.environ, **env}, timeout=900)
    if out.returncode:
        sys.exit("scanner failed: " + out.stderr)
    return {r["target"]: r for r in json.loads(out.stdout)["results"]}


def judge(result):
    """The key exchange OpenSSL or OpenSSH agrees on with the address that was scanned."""
    host, port, address = result["host"], str(result["port"]), result["address"]
    if result["protocol"] == "ssh":
        command = ["ssh", "-v", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                   "-o", "ConnectTimeout=10", "-o", "PreferredAuthentications=none", "-p", port, "qguard@" + address]
        pattern = r"kex: algorithm: (\S+)"
    else:
        command = ["openssl", "s_client", "-connect", ("[%s]:%s" if ":" in address else "%s:%s") % (address, port),
                   "-servername", host]
        if result["protocol"] == "starttls":
            command += ["-starttls", result["target"].split(":")[0]]
        pattern = r"Negotiated TLS1.3 group: (\S+)|(?:Peer|Server) Temp Key: (?:ECDH, )?([^,\n]+)"
    for _ in range(2):
        try:
            out = subprocess.run(command, input="", capture_output=True, text=True, errors="replace", timeout=30)
        except subprocess.TimeoutExpired:
            continue
        found = re.search(pattern, out.stdout + out.stderr)
        if found and "Protocol  : TLSv1.2" in out.stdout:
            return "TLS 1.2"
        if found:
            name = next(g for g in found.groups() if g)
            return SAME.get(name, name)
    return None


def got(result):
    """The key exchange the scanner says a current client gets."""
    if result["protocol"] == "ssh":
        name = (result.get("ssh") or {}).get("modern_client_kex")
        return SAME.get(name, name)
    client = result.get("modern_client") or {}
    return client.get("group") or client.get("version")


def main():
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(scan, [sys.executable, "-m", "qguard"], PYTHONPATH=str(ROOT / "python"))
        python = first.result()              # one after the other: a server should see one scan at a time
        javascript = pool.submit(scan, ["node", "bin/qguard.mjs"]).result()
    reached = [t for t in python if python[t]["status"] == "ok" and javascript[t]["status"] == "ok"]
    with ThreadPoolExecutor(8) as pool:
        judged = dict(zip(reached, pool.map(lambda t: judge(python[t]), reached)))

    faults, rows = [], []
    for target in python:
        p, j = python[target], javascript[target]
        if target not in reached:
            rows.append((target, "", "not reached: " + (p["error"] or j["error"]), "", "", ""))
            continue
        a, b, truth = p["assessment"], j["assessment"], judged[target]
        problems = []
        for name, result in (("Python", p), ("JavaScript", j)):
            said = got(result)
            if truth and said != truth:
                problems.append("%s says %s" % (name, said))
            if (result.get("certificate") or {}).get("interception"):
                problems.append("%s takes it for intercepted (%s)" % (name, result["certificate"]["interception"]["issuer"]))
        if (a["grade"], a["answer"]) != (b["grade"], b["answer"]):
            problems.append("Python %s, JavaScript %s" % (a["grade"], b["grade"]))
        faults += ["%s: %s" % (target, x) for x in problems]
        verified = (p.get("tls13") or p.get("ssh") or {}).get("pq_handshake") or {}
        rows.append((target, a["grade"], a["answer"]["text"], got(p) or "-", "yes" if verified.get("verified") else "-",
                     truth or "no answer", "; ".join(problems) or "ok"))

    lines = ["| Target | Grade | Quantum-safe? | qguard says a current client gets | ML-KEM exchange completed | OpenSSL / OpenSSH gets | |",
             "|---|---|---|---|---|---|---|"] + ["| %s |" % " | ".join(row + ("",) * (7 - len(row))) for row in rows]
    lines += ["", "%d targets, %d reached, %d confirmed by OpenSSL or OpenSSH, %d differences"
              % (len(python), len(reached), sum(bool(v) for v in judged.values()), len(faults))] + ["* " + f for f in faults]
    text = "\n".join(lines)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    for target in python:                    # what decided each result, for the log
        a = (python[target].get("assessment") or {})
        leaf = ((python[target].get("certificate") or {}).get("chain") or [{}])[0]
        print("%s | %s | issuer %s, sct %s | %s" % (target, python[target].get("address"), leaf.get("issuer_cn"), leaf.get("sct"),
              "; ".join(f["title"] for f in a.get("findings", []) if f["severity"] in ("bad", "warn")) or python[target].get("error") or "no warnings"))
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
