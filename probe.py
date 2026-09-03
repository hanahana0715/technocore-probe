from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import technocore


ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "data" / "raw"
PATHS_DIR = ROOT / "data" / "paths"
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


def _load_history() -> list[dict[str, Any]]:
    if not SUMMARY_PATH.exists():
        return []
    decoded = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    if isinstance(decoded, dict) and isinstance(decoded.get("runs"), list):
        return [run for run in decoded["runs"] if isinstance(run, dict)]
    return [decoded] if isinstance(decoded, dict) else []


def _difference(current: int | float, previous: int | float) -> str:
    value = current - previous
    return f"{value:+g}"


def _write_results(runs: list[dict[str, Any]]) -> None:
    current = runs[-1]
    previous = runs[-2] if len(runs) > 1 else None
    notes = current["did_notes"]
    lobby = current["lobby"]
    current_date = current["executed_at_utc"][:10]
    lines = [
        "# Technocore Probe Results",
        "",
        "## Comparison",
        "",
    ]
    if previous:
        previous_notes = previous["did_notes"]
        previous_lobby = previous["lobby"]
        previous_date = previous["executed_at_utc"][:10]
        previous_empty_percentage = 100.0 * previous_notes["effectively_empty"] / previous_notes["total"]
        current_empty_percentage = notes["effectively_empty_percentage"]
        lines.extend([
            f"| Metric | {previous_date} | {current_date} | Difference |",
            "|---|---:|---:|---:|",
            f"| Enumerated note paths (full 256-shard scan) | {previous_notes['enumerated_paths']:,} | {notes['enumerated_paths']:,} | {notes['enumerated_paths'] - previous_notes['enumerated_paths']:+,} |",
            f"| Sample notes containing an Ed25519 did:key | {previous_notes['with_did']}/{previous_notes['total']} | {notes['with_did']}/{notes['total']} | {notes['with_did'] - previous_notes['with_did']:+d} |",
            f"| Effectively empty notes in deterministic sample | {previous_notes['effectively_empty']}/{previous_notes['total']} ({previous_empty_percentage:.2f}%) | {notes['effectively_empty']}/{notes['total']} ({current_empty_percentage:.2f}%) | {notes['effectively_empty'] - previous_notes['effectively_empty']:+d} ({current_empty_percentage - previous_empty_percentage:+.2f} pp) |",
            f"| Signed messages in latest lobby window | {previous_lobby['signed']}/{previous_lobby['classified']} ({previous_lobby['signed_percentage']:.2f}%) | {lobby['signed']}/{lobby['classified']} ({lobby['signed_percentage']:.2f}%) | {lobby['signed_percentage'] - previous_lobby['signed_percentage']:+.2f} pp |",
        ])
    lines.extend([
        "",
        f"## Run: {current_date}",
        "",
        f"- Executed at (UTC): {current['executed_at_utc']}",
        f"- Scan method: {current['scan_method']}",
        f"- Namespaces scanned: {current['namespaces_scanned']} (full scan)",
        f"- Scan duration: {current['scan_duration_seconds']:.2f} seconds",
        f"- HTTP 429 responses: {current['http_429_count']}",
        f"- DID note paths enumerated: {notes['enumerated_paths']} (full scan)",
        f"- Newly selected deterministic sample size: {notes['total']}",
        f"- Sample notes containing an Ed25519 did:key: {notes['with_did']}/{notes['total']}",
        f"- Within notes present in the `did-00` through `did-ff` shards, notes matching their fingerprint-derived key: {notes['correct_key_position']}/{notes['total']}",
        f"- Within the sampled shard notes, notes not matching their fingerprint-derived key: {notes['incorrect_key_position']}/{notes['total']}",
        "- Detection limit: notes placed outside the `did-00` through `did-ff` shards by an incorrect placement rule cannot be detected by this method.",
        f"- Effectively empty notes in the newly selected sample: {notes['effectively_empty']}/{notes['total']} ({notes['effectively_empty_percentage']:.2f}%)",
        f"- Namespaces at the configured limit ({NAMESPACE_LIMIT}): {notes['namespaces_at_limit']}",
        f"- Lobby observation window: latest {lobby['total']} messages at execution time",
        f"- Signed messages within that window: {lobby['signed']} ({lobby['signed_percentage']:.2f}%)",
        f"- Unsigned messages within that window: {lobby['unsigned']} ({lobby['unsigned_percentage']:.2f}%)",
        "",
        "## Longitudinal path tracking",
        "",
    ])
    tracking = current["tracking"]
    if tracking["previous_sample_available"]:
        lines.append(
            f"- Of the previous run's same {tracking['previous_sample_size']} deterministic sample paths, "
            f"{tracking['previous_sample_missing']} are absent from this run's enumerated path set."
        )
    else:
        lines.append("- The previous 512 paths cannot be tracked because the previous path list was not saved; no disappearance count is estimated.")
    lines.append("- Starting with this run, full enumerated path lists are retained under `data/paths/`; note bodies are not retained.")
    lines.append("")
    RESULTS_PATH.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    started = time.monotonic()
    technocore.request_stats["http_429"] = 0
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PATHS_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    note_rows: list[dict[str, str]] = []
    namespace_counts: dict[str, int] = {}
    all_paths: list[str] = []

    try:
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

        run_date = datetime.now(timezone.utc).date().isoformat()
        previous_files = sorted(path for path in PATHS_DIR.glob("*.json") if path.stem < run_date)
        previous_sample_available = bool(previous_files)
        previous_missing = None
        previous_sample_size = None
        previous_source_date = None
        if previous_files:
            previous_paths = json.loads(previous_files[-1].read_text(encoding="utf-8"))
            previous_sample = sorted(
                previous_paths,
                key=lambda path: hashlib.sha256(path.encode("utf-8")).digest(),
            )[:SAMPLE_SIZE]
            current_set = set(all_paths)
            previous_missing = sum(path not in current_set for path in previous_sample)
            previous_sample_size = len(previous_sample)
            previous_source_date = previous_files[-1].stem

        (PATHS_DIR / f"{run_date}.json").write_text(json.dumps(all_paths, indent=2) + "\n", encoding="utf-8")

        run = {
            "executed_at_utc": datetime.now(timezone.utc).isoformat(),
            "scan_method": "all known fingerprint shards did-00 through did-ff enumerated sequentially; deterministic SHA-256-ranked note-path sample",
            "namespaces_scanned": 256,
            "scan_duration_seconds": time.monotonic() - started,
            "http_429_count": technocore.request_stats["http_429"],
            "did_notes": {
                "total": len(note_rows),
                "enumerated_paths": len(all_paths),
                "sample_size_limit": SAMPLE_SIZE,
                "with_did": with_did,
                "correct_key_position": correct,
                "incorrect_key_position": incorrect,
                "effectively_empty": empty,
                "effectively_empty_percentage": (100.0 * empty / len(note_rows)) if note_rows else 0.0,
                "namespace_limit": NAMESPACE_LIMIT,
                "namespaces_at_limit": sum(count >= NAMESPACE_LIMIT for count in namespace_counts.values()),
                "namespace_names_at_limit": sorted(name for name, count in namespace_counts.items() if count >= NAMESPACE_LIMIT),
            },
            "lobby": {
                "total": lobby_total,
                "classified": classified,
                "signed": signed,
                "signed_percentage": (100.0 * signed / classified) if classified else 0.0,
                "unsigned": unsigned,
                "unsigned_percentage": (100.0 * unsigned / classified) if classified else 0.0,
            },
            "tracking": {
                "previous_sample_available": previous_sample_available,
                "previous_path_source_date": previous_source_date,
                "previous_sample_size": previous_sample_size,
                "previous_sample_missing": previous_missing,
            },
        }
        runs = _load_history()
        runs.append(run)
        history = {"schema_version": 2, "runs": runs}
        SUMMARY_PATH.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
        _write_results(runs)
        print(json.dumps(run, indent=2))
    finally:
        if RAW_DIR.exists():
            shutil.rmtree(RAW_DIR)


if __name__ == "__main__":
    main()
