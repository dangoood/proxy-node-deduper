# proxy-node-deduper

Deduplicate proxy share links in a subscription dump. The same node exported
by two panels often differs only in its display name (`#fragment`) or in
query-parameter ordering — this tool collapses those into one entry.

Supported schemes: `vless://`, `vmess://`, `ss://`, `trojan://`,
`hysteria2://` / `hy2://`, `tuic://`.

Identity is computed from scheme + host + port + credential material
(plus transport parameters). Credentials are only ever hashed for
comparison; they are never printed separately. Zero dependencies,
Python 3.9+.

## Usage

```bash
# From a file (plain links, or a whole-file base64 subscription)
python3 proxy_node_deduper.py subscription.txt --stats

# From stdin
cat links.txt | python3 proxy_node_deduper.py

# Emit a base64 subscription blob again
python3 proxy_node_deduper.py subscription.txt --base64 > cleaned.txt
```

Exit code is `0` when at least one unique node was found, `1` otherwise.
`--stats` prints `found / unique / duplicates / invalid` counts to stderr,
so stdout stays pipe-clean.

## Tests

```bash
python3 test_deduper.py
```

## License

MIT
