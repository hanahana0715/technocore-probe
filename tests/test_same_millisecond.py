from __future__ import annotations

import secrets
import string
import sys
import os
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import technocore


def main() -> None:
    alphabet = string.ascii_lowercase + string.digits
    room = os.environ.get(
        "TECHNOCORE_TEST_ROOM",
        "e-p-" + "".join(secrets.choice(alphabet) for _ in range(16)),
    )
    marker = secrets.token_hex(8)
    expected_did = technocore._did_for_key(technocore._load_key())

    with patch.object(technocore.time, "time", return_value=1_800_000_000.123):
        first = technocore.post_message(room, f"same-ms first {marker}")
        second = technocore.post_message(room, f"same-ms second {marker}")

    messages = technocore.read_room(room)
    own = {
        message.get("text"): message.get("from")
        for message in messages
        if message.get("text") in {f"same-ms first {marker}", f"same-ms second {marker}"}
    }
    first_from = own.get(f"same-ms first {marker}")
    second_from = own.get(f"same-ms second {marker}")

    print(f"first_nonce: {first['nonce']}")
    print(f"second_nonce: {second['nonce']}")
    print(f"first_from: {first_from}")
    print(f"second_from: {second_from}")

    if int(second["nonce"]) != int(first["nonce"]) + 1:
        raise SystemExit("nonce did not increase by one")
    if first_from != expected_did or second_from != expected_did:
        raise SystemExit("signature verification failed")


if __name__ == "__main__":
    main()
