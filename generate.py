#!/usr/bin/env python3
"""Build Aether filter files from EasyList and EasyPrivacy.

Keeps only lines the network filter in components/net/content_filter.rs can
parse: comments, cosmetic rules, and unknown options are dropped. Pure host
rules (||host^ and ||host^$third-party) are split out so a lookup can avoid
scanning the remaining patterns.
"""

import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "lists.lock.json"
DIST = ROOT / "dist"

KNOWN_TYPES = {
    "script",
    "image",
    "stylesheet",
    "css",
    "font",
    "document",
    "doc",
    "subdocument",
    "frame",
    "iframe",
    "object",
    "embed",
    "media",
    "xmlhttprequest",
    "xhr",
    "fetch",
    "websocket",
    "ping",
    "other",
}
PARTY = {"third-party", "3p", "~third-party", "first-party", "1p"}
FLAGS = {"important", "match-case"}
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
REGEX_CHARS = set("\\()[]{}+?|*^$")


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "AetherBrowser-AdsLists"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read().decode("utf-8", errors="replace")


def option_ok(token: str) -> bool:
    token = token.strip()
    if not token or token in FLAGS or token in PARTY:
        return True
    if token.startswith("domain="):
        parts = token[len("domain=") :].split("|")
        return all(part.strip("~") for part in parts)
    if "=" in token:
        return False
    name = token[1:] if token.startswith("~") else token
    return name in KNOWN_TYPES


def supported(line: str) -> bool:
    """True when content_filter::parse_rule would return a rule."""
    if line.startswith("@@"):
        line = line[2:].strip()
    if "$" in line:
        pattern, _, options = line.rpartition("$")
        tokens = [token.strip() for token in options.split(",")]
        shaped = tokens and all(option_ok(token) for token in tokens)
        filter_syntax = pattern.startswith("|") or "*" in pattern
        if shaped and not (
            "://" in pattern and not filter_syntax and "," not in options and "=" not in options
        ):
            line = pattern
    line = line.strip()
    if not line or line in {"*", "^"}:
        return False
    if line.startswith("/") and line.endswith("/") and len(line) > 2:
        inner = line[1:-1]
        return bool(inner) and not any(character in REGEX_CHARS for character in inner)
    if "*" in line:
        body = line.strip("|").strip()
        return bool(body) and not all(character in "*^" for character in body)
    body = line
    if body.startswith("||"):
        body = body[2:]
    elif body.startswith("|") and body.endswith("|"):
        body = body[1:-1]
    elif body.startswith("|"):
        body = body[1:]
    body = body.removesuffix("^").strip()
    return bool(body) and " " not in body


def host_rule(line: str):
    """Return (host, third_party) when the rule is only ||host^ or ||host^$third-party."""
    body = line[2:].strip() if line.startswith("@@") else line
    third_party = False
    if "$" in body:
        pattern, _, options = body.rpartition("$")
        tokens = {token.strip() for token in options.split(",") if token.strip()}
        if tokens - {"third-party", "3p"}:
            return None
        if not tokens:
            return None
        third_party = True
        body = pattern
    if not body.startswith("||") or not body.endswith("^") or "*" in body:
        return None
    host = body[2:-1].lower()
    if not HOST_RE.match(host):
        return None
    return host, third_party


def classify(text: str):
    hosts = {}
    rules = []
    exceptions = []
    seen = set()
    kept = skipped = 0
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if (
            not line
            or line[0] in "!#["
            or "##" in line
            or "#@#" in line
            or "#?#" in line
            or "#$#" in line
        ):
            continue
        if not supported(line):
            skipped += 1
            continue
        kept += 1
        if line.startswith("@@"):
            if line not in seen:
                seen.add(line)
                exceptions.append(line)
            continue
        parsed = host_rule(line)
        if parsed:
            host, third_party = parsed
            # An unconditional rule covers the third-party-only one.
            previous = hosts.get(host)
            if previous is None or previous is True and not third_party:
                hosts[host] = third_party
            continue
        if line not in seen:
            seen.add(line)
            rules.append(line)
    return hosts, rules, exceptions, kept, skipped


def write_lines(path: Path, header: str, lines) -> None:
    path.write_text(header + "".join(f"{line}\n" for line in lines), encoding="utf-8")


def main() -> int:
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    DIST.mkdir(exist_ok=True)
    hosts = {}
    buckets = {"ads": [], "privacy": []}
    exceptions = []
    sources = []
    for source in lock["sources"]:
        print(f"fetch {source['id']}", file=sys.stderr)
        text = fetch(source["url"])
        found, rules, exc, kept, skipped = classify(text)
        for host, third_party in found.items():
            previous = hosts.get(host)
            if previous is None or (previous is True and not third_party):
                hosts[host] = third_party
        buckets[source["role"]].extend(rules)
        exceptions.extend(exc)
        sources.append(
            {
                "id": source["id"],
                "url": source["url"],
                "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "kept": kept,
                "skipped": skipped,
            }
        )
        print(f"  kept {kept} skipped {skipped}", file=sys.stderr)

    host_lines = [
        f"||{host}^{'' if not third else '$third-party'}"
        for host, third in sorted(hosts.items())
    ]
    write_lines(
        DIST / "hosts.txt",
        "! ||host^ and ||host^$third-party extracted from EasyList and EasyPrivacy.\n",
        host_lines,
    )
    write_lines(
        DIST / "ads.txt",
        "! Network rules from EasyList that are not pure host anchors.\n",
        sorted(set(buckets["ads"])),
    )
    write_lines(
        DIST / "privacy.txt",
        "! Network rules from EasyPrivacy that are not pure host anchors.\n",
        sorted(set(buckets["privacy"])),
    )
    write_lines(
        DIST / "exceptions.txt",
        "! @@ exceptions kept from both lists.\n",
        sorted(set(exceptions)),
    )
    manifest = {
        "files": {
            name: {
                "lines": sum(1 for line in (DIST / name).read_text().splitlines() if line and not line.startswith("!")),
                "sha256": hashlib.sha256((DIST / name).read_bytes()).hexdigest(),
            }
            for name in ("hosts.txt", "ads.txt", "privacy.txt", "exceptions.txt")
        },
        "sources": sources,
    }
    (DIST / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest["files"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
