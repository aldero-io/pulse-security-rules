#!/usr/bin/env python3
"""Build rules.json for Pulse's Security Check from public lists of known Mac malware.

Sources:
  - Objective-See's public Mac malware list (https://objective-see.org/malware.json)
  - MalwareBazaar Mach-O samples (https://bazaar.abuse.ch), when ABUSECH_AUTH_KEY is set
  - additions.json in this repo, for entries we add ourselves

Writes rules.json only when the rules changed, and refuses to write a file that looks broken
(too few hashes, or less than half of the previous file), so one bad source can't wipe the rules.
Standard library only.
"""
import datetime
import json
import os
import re
import sys
import urllib.parse
import urllib.request

OUT = "rules.json"
MIN_HASHES = 100        # ponytail: Objective-See alone has ~150; tune if a source is dropped
MAX_SHRINK = 0.5        # refuse a build with fewer than half the previous hashes
SHA256 = re.compile(r"\b[0-9a-f]{64}\b")
UA = "pulse-security-rules/1 (+https://trypulse.studio/privacy)"


def fetch(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def objective_see():
    entries = json.loads(fetch("https://objective-see.org/malware.json"))["malware"]
    hashes = {}
    for e in entries:
        m = SHA256.search(e.get("virusTotal", "").lower())
        if m:
            hashes[m.group(0)] = {"name": e.get("name", "").strip(), "type": e.get("type", "").strip(),
                                  "source": "objective-see"}
    return hashes


def malwarebazaar(key):
    body = urllib.parse.urlencode({"query": "get_file_type", "file_type": "macho", "limit": "1000"}).encode()
    data = json.loads(fetch("https://mb-api.abuse.ch/api/v1/", data=body, headers={"Auth-Key": key}))
    if data.get("query_status") != "ok":
        raise RuntimeError(f"MalwareBazaar: {data.get('query_status')}")
    hashes = {}
    for e in data.get("data") or []:
        sha = (e.get("sha256_hash") or "").lower()
        if SHA256.fullmatch(sha):
            hashes[sha] = {"name": e.get("signature") or e.get("file_name") or "Unknown", "type": "",
                           "source": "malwarebazaar"}
    return hashes


def additions():
    with open("additions.json") as f:
        a = json.load(f)
    hashes = {sha.lower(): {"name": v["name"], "type": v.get("type", ""), "source": "pulse"}
              for sha, v in a.get("hashes", {}).items()}
    return hashes, sorted(set(a.get("labels", []))), sorted(set(a.get("bundleIds", [])))


def build(previous):
    hashes = objective_see()
    sources = ["objective-see"]
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if key:
        try:
            # Objective-See's names win on overlap: they are curated.
            hashes = {**malwarebazaar(key), **hashes}
            sources.append("malwarebazaar")
        except Exception as err:  # a failing optional source must not block the others
            print(f"warning: MalwareBazaar skipped: {err}", file=sys.stderr)
    extra, labels, bundle_ids = additions()
    hashes.update(extra)
    sources.append("pulse")

    rules = {
        "format": 1,
        "sources": sources,
        "hashes": dict(sorted(hashes.items())),
        "labels": labels,
        "bundleIds": bundle_ids,
    }
    check(rules, previous)
    return rules


def check(rules, previous):
    n = len(rules["hashes"])
    if n < MIN_HASHES:
        sys.exit(f"refusing to publish: only {n} hashes (minimum {MIN_HASHES})")
    if previous:
        before = len(previous.get("hashes", {}))
        if before and n < before * MAX_SHRINK:
            sys.exit(f"refusing to publish: {n} hashes, down from {before}")
    for sha in rules["hashes"]:
        if not SHA256.fullmatch(sha):
            sys.exit(f"refusing to publish: bad hash {sha!r}")


def content(rules):
    """The rules without their metadata, to decide whether anything really changed."""
    return {k: v for k, v in rules.items() if k not in ("generated", "version")}


def main():
    previous = None
    if os.path.exists(OUT):
        with open(OUT) as f:
            previous = json.load(f)
    rules = build(previous)
    if previous and content(previous) == content(rules):
        print(f"unchanged: {len(rules['hashes'])} hashes")
        return
    now = datetime.datetime.now(datetime.timezone.utc)
    rules = {"format": 1, "version": int(now.strftime("%Y%m%d%H%M")),
             "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), **content(rules)}
    with open(OUT, "w") as f:
        json.dump(rules, f, indent=1, sort_keys=False)
        f.write("\n")
    print(f"wrote {OUT}: {len(rules['hashes'])} hashes from {', '.join(rules['sources'])}")


if __name__ == "__main__":
    main()
