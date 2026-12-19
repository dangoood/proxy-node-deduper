#!/usr/bin/env python3
"""proxy-node-deduper: deduplicate proxy share links in a subscription dump.

Reads lines containing share links (vless://, vmess://, ss://, trojan://,
hysteria2://, hy2://, tuic://), computes a stable identity for each node
from its scheme, host, port and credential material (hashed, never printed),
and emits each unique node once. Display names (#fragment) and harmless
query-parameter ordering do not affect identity, so the same node exported
by two panels collapses into a single entry.

Zero dependencies. Python 3.9+.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from collections import OrderedDict
from urllib.parse import parse_qsl, unquote, urlsplit

SCHEMES = ("vless", "vmess", "ss", "trojan", "hysteria2", "hy2", "tuic")
LINK_RE = re.compile(
    r"(?:%s)://[^\s\"'<>]+" % "|".join(SCHEMES), re.IGNORECASE
)

# Query keys that describe presentation, not the endpoint itself.
COSMETIC_KEYS = {"remarks", "remark", "name", "ps", "label", "group"}


def _b64_decode(text: str) -> bytes:
    padded = text.strip()
    padded += "=" * (-len(padded) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii", "ignore"))


def _vmess_identity(payload: str) -> tuple | None:
    """vmess links carry a base64 JSON blob instead of a normal URL."""
    try:
        data = json.loads(_b64_decode(payload).decode("utf-8", "replace"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    host = str(data.get("add", "")).lower()
    port = str(data.get("port", ""))
    uid = str(data.get("id", ""))
    net = str(data.get("net", "tcp")).lower()
    path = str(data.get("path", ""))
    tls = str(data.get("tls", "")).lower()
    if not host or not port:
        return None
    return ("vmess", host, port, uid, net, path, tls)


def _ss_identity(rest: str) -> tuple | None:
    """Handle both SIP002 (ss://b64(method:pass)@host:port) and legacy
    fully-base64 ss links."""
    hostport = rest
    userinfo = ""
    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        try:
            userinfo = _b64_decode(unquote(userinfo)).decode("utf-8", "replace")
        except Exception:
            userinfo = unquote(userinfo)
    else:
        try:
            decoded = _b64_decode(rest).decode("utf-8", "replace")
        except Exception:
            return None
        if "@" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
    host, _, port = hostport.rpartition(":")
    host = host.strip("[]").lower()
    if not host or not port.isdigit():
        return None
    return ("ss", host, port, userinfo)


def identity(link: str) -> tuple | None:
    """Return a hashable identity tuple for a share link, or None."""
    scheme, _, rest = link.partition("://")
    scheme = scheme.lower()
    rest = rest.split("#", 1)[0]  # display name is not identity
    if scheme == "vmess":
        return _vmess_identity(rest)
    if scheme == "ss":
        return _ss_identity(rest.split("?", 1)[0])
    try:
        parts = urlsplit(link.split("#", 1)[0])
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    try:
        port = str(parts.port or "")
    except ValueError:
        return None
    credential = unquote(parts.username or "")
    if parts.password:
        credential += ":" + unquote(parts.password)
    params = tuple(
        sorted(
            (k.lower(), v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k.lower() not in COSMETIC_KEYS
        )
    )
    canonical_scheme = "hysteria2" if scheme == "hy2" else scheme
    return (canonical_scheme, host, port, credential, params)


def fingerprint(link: str) -> str | None:
    ident = identity(link)
    if ident is None:
        return None
    blob = repr(ident).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:12]


def extract_links(text: str) -> list[str]:
    """Pull share links out of raw text; also try whole-file base64,
    which is how many subscriptions are delivered."""
    links = LINK_RE.findall(text)
    if links:
        return links
    compact = re.sub(r"\s+", "", text)
    try:
        decoded = _b64_decode(compact).decode("utf-8", "replace")
    except Exception:
        return []
    return LINK_RE.findall(decoded)


def dedupe(links: list[str]) -> tuple[list[str], int, int]:
    """Return (unique links in first-seen order, duplicate count, invalid)."""
    seen: OrderedDict[str, str] = OrderedDict()
    duplicates = 0
    invalid = 0
    for link in links:
        fp = fingerprint(link)
        if fp is None:
            invalid += 1
            continue
        if fp in seen:
            duplicates += 1
        else:
            seen[fp] = link
    return list(seen.values()), duplicates, invalid


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deduplicate proxy share links from a file or stdin."
    )
    parser.add_argument("file", nargs="?", help="input file (default: stdin)")
    parser.add_argument(
        "--stats", action="store_true", help="print counts to stderr"
    )
    parser.add_argument(
        "--base64",
        action="store_true",
        help="emit the result as one base64 subscription blob",
    )
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()

    links = extract_links(text)
    unique, duplicates, invalid = dedupe(links)

    output = "\n".join(unique)
    if args.base64 and output:
        output = base64.b64encode(output.encode("utf-8")).decode("ascii")
    if output:
        print(output)
    if args.stats:
        print(
            f"found={len(links)} unique={len(unique)} "
            f"duplicates={duplicates} invalid={invalid}",
            file=sys.stderr,
        )
    return 0 if unique else 1


if __name__ == "__main__":
    raise SystemExit(main())
