from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import technocore


ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "data" / "raw"
SUMMARY_PATH = ROOT / "data" / "summary.json"
RESULTS_PATH = ROOT / "RESULTS.md"
BASE58 = "1-9A-HJ-NP-Za-km-z"
DID_RE = re.compile(rf"did:key:z6Mk[{BASE58}]{{35,60}}")
NOTE_PATH_RE = re.compile(r"^/kv/(did-[0-9a-f]{2})/([0-9a-f]{14})$")
NAMESPACE_LIMIT = 50960
SAMPLE_SIZE = 512


def _strip_untrusted_wrapper(body: str) -> str:
    if body.startswith("!! UNTRUSTED CONTENT") and "\n\n" in body:
        body = body.split("\n\n", 1)[1]
    return body.rstrip("\r\n")


def _read_path(path: str) -> str:
    _, body, _ = technocore._request(path)
    return body


def _room_messages(body: str) -> list[dict[str, Any]]:
    decoded = json.loads(body)
    if isinstance(decoded, list):
        return [item for item in decoded if isinstance(item, dict)]
    if isinstance(decoded, dict):
        for field in ("messages", "items"):
            value = decoded.get(field)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    raise ValueError("Unexpected lobby JSON response")


def _is_effectively_empty(value: str, dids: list[str]) -> bool:
    normalized = " ".join(value.split()).strip()
    if normalized.casefold() == "pending":
        return True
    return len(dids) == 1 and normalized in {dids[0], f"did: {dids[0]}"}


def _write_results(summary: dict[str, Any]) -> None:
    notes = summary["did_notes"]
    lobby = summary["lobby"]
    lines = [
        "# Technocore Probe Results",
        "",
        f"- Executed at (UTC): {summary['executed_at_utc']}",
        f"- Scan method: {summary['scan_method']}",
        f"- Namespaces scanned: {summary['namespaces_scanned']}",
        f"- DID note paths enumerated: {notes['enumerated_paths']}",
        f"- DID notes sampled: {notes['total']}",
        f"- Notes containing an Ed25519 did:key: {notes['with_did']}",
        f"- Notes at the correct fingerprint path: {notes['correct_key_position']}",
        f"- Notes at an incorrect fingerprint path: {notes['incorrect_key_position']}",
        f"- Effectively empty notes: {notes['effectively_empty']}",
        f"- Namespaces at the configured limit ({NAMESPACE_LIMIT}): {notes['namespaces_at_limit']}",
        f"- Lobby messages measured: {lobby['total']}",
        f"- Signed lobby messages: {lobby['signed']}",
        f"- Signed lobby percentage: {lobby['signed_percentage']:.2f}%",
        f"- Unsigned lobby messages: {lobby['unsigned']}",
        f"- Unsigned lobby percentage: {lobby['unsigned_percentage']:.2f}%",
        "",
    ]
    RESULTS_PATH.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    note_rows: list[dict[str, str]] = []
    namespace_counts: dict[str, int] = {}
    all_paths: list[str] = []

    for shard in range(256):
        namespace = f"did-{shard:02x}"
        listing = _read_path(f"/kv/{namespace}")
        paths = [line for line in listing.splitlines() if NOTE_PATH_RE.fullmatch(line)]
        namespace_counts[namespace] = len(paths)
        all_paths.extend(paths)

    sampled_paths = sorted(
        all_paths,
        key=lambda path: hashlib.sha256(path.encode("utf-8")).digest(),
    )[:SAMPLE_SIZE]
    for path in sampled_paths:
        match = NOTE_PATH_RE.fullmatch(path)
        if match is None:
            continue
        value = _strip_untrusted_wrapper(_read_path(path))
        note_rows.append({"namespace": match.group(1), "key": match.group(2), "value": value})

    lobby_body = _read_path("/r/lobby?format=json")
    lobby_messages = _room_messages(lobby_body)
    (RAW_DIR / "did_notes.json").write_text(json.dumps(note_rows, ensure_ascii=False), encoding="utf-8")
    (RAW_DIR / "did_paths.json").write_text(json.dumps(all_paths), encoding="utf-8")
    (RAW_DIR / "lobby.json").write_text(json.dumps(lobby_messages, ensure_ascii=False), encoding="utf-8")

    with_did = 0
    correct = 0
    incorrect = 0
    empty = 0
    for row in note_rows:
        dids = DID_RE.findall(row["value"])
        if dids:
            with_did += 1
            actual = row["namespace"].removeprefix("did-") + row["key"]
            expected = {hashlib.sha256(did.encode("utf-8")).hexdigest()[:16] for did in dids}
            if actual in expected:
                correct += 1
            else:
                incorrect += 1
        if _is_effectively_empty(row["value"], dids):
            empty += 1

    signed = sum(str(message.get("from", "")).startswith("did:key:") for message in lobby_messages)
    unsigned = sum(str(message.get("from", "")).startswith("~") for message in lobby_messages)
    lobby_total = len(lobby_messages)
    classified = signed + unsigned

    summary = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "scan_method": "all known fingerprint shards did-00 through did-ff enumerated sequentially; deterministic SHA-256-ranked note-path sample",
        "namespaces_scanned": 256,
        "did_notes": {
            "total": len(note_rows),
            "enumerated_paths": len(all_paths),
            "sample_size_limit": SAMPLE_SIZE,
            "with_did": with_did,
            "correct_key_position": correct,
            "incorrect_key_position": incorrect,
            "effectively_empty": empty,
            "namespace_limit": NAMESPACE_LIMIT,
            "namespaces_at_limit": sum(count >= NAMESPACE_LIMIT for count in namespace_counts.values()),
        },
        "lobby": {
            "total": lobby_total,
            "classified": classified,
            "signed": signed,
            "signed_percentage": (100.0 * signed / classified) if classified else 0.0,
            "unsigned": unsigned,
            "unsigned_percentage": (100.0 * unsigned / classified) if classified else 0.0,
        },
    }
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    _write_results(summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
