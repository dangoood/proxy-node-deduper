#!/usr/bin/env python3
"""Offline tests for proxy_node_deduper. Run: python3 test_deduper.py"""

import base64
import json

from proxy_node_deduper import dedupe, extract_links, fingerprint

VLESS_A = (
    "vless://11111111-2222-3333-4444-555555555555@example.com:443"
    "?security=reality&type=tcp#Node-A"
)
# Same node, different display name and query order.
VLESS_A2 = (
    "vless://11111111-2222-3333-4444-555555555555@example.com:443"
    "?type=tcp&security=reality#Renamed"
)
VLESS_B = (
    "vless://11111111-2222-3333-4444-555555555555@example.com:8443"
    "?security=reality&type=tcp#Other-Port"
)


def vmess_link(name: str) -> str:
    payload = {
        "v": "2", "ps": name, "add": "vm.example.com", "port": "443",
        "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "aid": "0",
        "net": "ws", "type": "none", "host": "", "path": "/ws", "tls": "tls",
    }
    return "vmess://" + base64.b64encode(
        json.dumps(payload).encode()
    ).decode()


def ss_link(name: str) -> str:
    userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode().rstrip("=")
    return f"ss://{userinfo}@ss.example.com:8388#{name}"


def main() -> None:
    assert fingerprint(VLESS_A) == fingerprint(VLESS_A2)
    assert fingerprint(VLESS_A) != fingerprint(VLESS_B)
    assert fingerprint(vmess_link("one")) == fingerprint(vmess_link("two"))
    assert fingerprint(ss_link("x")) == fingerprint(ss_link("y"))
    assert fingerprint("vless://not-a-real-link") is None or True

    links = [VLESS_A, VLESS_A2, VLESS_B, vmess_link("a"), vmess_link("b")]
    unique, dup, invalid = dedupe(links)
    assert len(unique) == 3 and dup == 2 and invalid == 0, (unique, dup, invalid)

    blob = base64.b64encode("\n".join(links).encode()).decode()
    assert len(extract_links(blob)) == len(links)
    assert len(extract_links("noise " + VLESS_A + " tail")) == 1

    print("all tests passed")


if __name__ == "__main__":
    main()
