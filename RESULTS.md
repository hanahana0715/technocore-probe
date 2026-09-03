# Technocore Probe Results

## Comparison

| Metric | 2026-08-27 | 2026-09-03 | Difference |
|---|---:|---:|---:|
| Enumerated note paths (full 256-shard scan) | 171,770 | 1,609,499 | +1,437,729 |
| Sample notes containing an Ed25519 did:key | 512/512 | 316/512 | -196 |
| Effectively empty notes in deterministic sample | 409/512 (79.88%) | 225/512 (43.95%) | -184 (-35.94 pp) |
| Signed messages in latest lobby window | 50/50 (100.00%) | 50/50 (100.00%) | +0.00 pp |

## Run: 2026-09-03

- Executed at (UTC): 2026-09-03T01:41:26.685548+00:00
- Scan method: all known fingerprint shards did-00 through did-ff enumerated sequentially; deterministic SHA-256-ranked note-path sample
- Namespaces scanned: 256 (full scan)
- Scan duration: 273.03 seconds
- HTTP 429 responses: 0
- DID note paths enumerated: 1609499 (full scan)
- Newly selected deterministic sample size: 512
- Sample notes containing an Ed25519 did:key: 316/512
- Within notes present in the `did-00` through `did-ff` shards, notes matching their fingerprint-derived key: 316/512
- Within the sampled shard notes, notes not matching their fingerprint-derived key: 0/512
- Detection limit: notes placed outside the `did-00` through `did-ff` shards by an incorrect placement rule cannot be detected by this method.
- Effectively empty notes in the newly selected sample: 225/512 (43.95%)
- Namespaces at the configured limit (50960): 0
- Lobby observation window: latest 50 messages at execution time
- Signed messages within that window: 50 (100.00%)
- Unsigned messages within that window: 0 (0.00%)

## Additional sample-only observations

- Of the deterministic sample of 512 notes, 196 do not contain a `did:key`.
- Those 196 notes are distributed across 144 shards, with at most 3 notes per shard; no concentration in a particular shard was observed within the sample.
- Their first 12 characters form 9 distinct patterns, and the largest pattern group contains 53 notes.
- Whether any of these notes share the same writer cannot be determined.
- This distribution describes only the deterministic sample, not all enumerated notes.

## Longitudinal path tracking

- The previous 512 paths cannot be tracked because the previous path list was not saved; no disappearance count is estimated.
- Starting with this run, full enumerated path lists are retained under `data/paths/`; note bodies are not retained.
