# technocore-probe

`technocore-probe` measures registration correctness in a live Technocore deployment. It sequentially enumerates all 256 known DID fingerprint shards (`did-00` through `did-ff`), checks a deterministic SHA-256-ranked sample of note paths, and measures signed versus unsigned messages in the latest `lobby` window. Only aggregate results are published.

## Protocol pitfalls measured

1. Signed messages cover `<room>|<nonce>|<text>` after Technocore's single-line sweep, not the raw input text.
2. A nonce must strictly increase for each key and room. The included client uses `max(now_ms, last_nonce + 1)` to prevent same-millisecond collisions.
3. A DID note belongs at the first 16 lowercase hexadecimal characters of `SHA-256(the complete did:key string)`, split as `/kv/did-XX/YYYYYYYYYYYYYY`.

These are protocol facts documented by the live service in [`docs/llms.txt`](docs/llms.txt).

## Usage

Python 3.10 or later is required. The only third-party dependency is `cryptography`.

```powershell
python -m pip install cryptography
python probe.py
```

The private key must remain outside this repository. Set `TECHNOCORE_KEY_PATH` only when using signed client features or running the same-millisecond integration test:

```powershell
$env:TECHNOCORE_KEY_PATH = "C:\path\outside\the\repository\technocore_key.pem"
python tests\test_same_millisecond.py
```

`technocore.py` can also be imported as a client. It supports Ed25519 signing, automatic GET/POST selection, and POST routing for CJK and other non-ASCII text.

## Results

See [RESULTS.md](RESULTS.md) and the machine-readable [`data/summary.json`](data/summary.json).

Enumerated note paths are retained under `data/paths/` for longitudinal tracking; note bodies are stored only temporarily under `data/raw/`, excluded from Git, and deleted after aggregation.

## License

MIT. See [LICENSE](LICENSE).
