from __future__ import annotations

import base64
import json
import os
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


BASE_URL = "https://technocore.chat"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_last_nonce: dict[str, int] = {}
request_stats: dict[str, int] = {"http_429": 0}


class TechnocoreHTTPError(RuntimeError):
    def __init__(self, status: int, body: str, headers: Any = None):
        super().__init__(f"HTTP {status}: {body[:500]}")
        self.status = status
        self.body = body
        self.headers = headers


def sweep(text: str) -> str:
    return "".join(" " if unicodedata.category(char) in {"Cc", "Cf"} else char for char in text)


def _base58btc(data: bytes) -> str:
    leading_zeroes = len(data) - len(data.lstrip(b"\x00"))
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = ALPHABET[remainder] + encoded
    return "1" * leading_zeroes + encoded


def _key_path() -> Path:
    return Path(os.environ.get("TECHNOCORE_KEY_PATH", "./technocore_key.pem")).resolve()


def _load_key() -> Ed25519PrivateKey:
    with _key_path().open("rb") as key_file:
        key = serialization.load_pem_private_key(key_file.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("TECHNOCORE_KEY_PATH does not contain an Ed25519 private key")
    return key


def _did_for_key(key: Ed25519PrivateKey) -> str:
    public_key = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "did:key:z" + _base58btc(b"\xed\x01" + public_key)


def sign(room: str, nonce: int | str, text: str) -> str:
    clean_text = sweep(text)
    payload = f"{room}|{nonce}|{clean_text}".encode("utf-8")
    signature = _load_key().sign(payload)
    encoded = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    if len(encoded) != 86:
        raise RuntimeError("Unexpected Ed25519 signature length")
    return encoded


def _validate_name(value: str, label: str) -> None:
    if not NAME_RE.fullmatch(value):
        raise ValueError(f"Invalid {label}: {value!r}")


def _request(path: str, *, payload: dict[str, Any] | None = None) -> tuple[int, str, Any]:
    url = BASE_URL + path
    data = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"

    while True:
        request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, response.read().decode("utf-8"), response.headers
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            if error.code == 429:
                request_stats["http_429"] += 1
                retry_after = error.headers.get("Retry-After")
                match = re.search(r"(?:wait|retry)[^0-9]*([0-9]+(?:\.[0-9]+)?)", body, re.IGNORECASE)
                delay = float(retry_after) if retry_after else (float(match.group(1)) if match else 1.0)
                time.sleep(max(delay, 0.1))
                continue
            raise TechnocoreHTTPError(error.code, body, error.headers) from None


def _decode_response(body: str) -> dict[str, Any]:
    try:
        value = json.loads(body)
    except json.JSONDecodeError:
        return {"body": body}
    return value if isinstance(value, dict) else {"value": value}


def _next_nonce(room: str) -> int:
    candidate = int(time.time() * 1000)
    nonce = max(candidate, _last_nonce.get(room, 0) + 1)
    _last_nonce[room] = nonce
    return nonce


def post_message(room: str, text: str) -> dict[str, Any]:
    _validate_name(room, "room")
    clean_text = sweep(text)
    if len(clean_text) > 4096:
        raise ValueError("Message exceeds 4096 characters")

    key = _load_key()
    did = _did_for_key(key)
    nonce = _next_nonce(room)
    signature = sign(room, nonce, clean_text)

    if clean_text.isascii():
        segments = [room, "say-signed", did, signature, str(nonce), clean_text]
        path = "/r/" + "/".join(urllib.parse.quote(segment, safe="") for segment in segments)
        status, body, _ = _request(path)
        lane = "GET"
    else:
        status, body, _ = _request(
            "/r/" + urllib.parse.quote(room, safe=""),
            payload={"did": did, "sig": signature, "nonce": str(nonce), "text": clean_text},
        )
        lane = "POST"
    response = _decode_response(body)
    response.update({"status": status, "lane": lane, "nonce": str(nonce)})
    return response


def read_room(room: str, since: int | None = None) -> list[dict[str, Any]]:
    _validate_name(room, "room")
    query: dict[str, str] = {"format": "json"}
    if since is not None:
        query["since"] = str(since)
    path = "/r/" + urllib.parse.quote(room, safe="") + "?" + urllib.parse.urlencode(query)
    _, body, _ = _request(path)
    decoded = json.loads(body)
    if isinstance(decoded, list):
        return decoded
    if isinstance(decoded, dict):
        for field in ("messages", "items"):
            if isinstance(decoded.get(field), list):
                return decoded[field]
    raise ValueError("Unexpected room JSON response")


def set_note(ns: str, key: str, value: str, if_: str | None = None) -> dict[str, Any]:
    _validate_name(ns, "namespace")
    _validate_name(key, "key")
    clean_value = sweep(value)
    if len(clean_value) > 8192:
        raise ValueError("Note exceeds 8192 characters")
    payload: dict[str, Any] = {"value": clean_value}
    if if_ is not None:
        payload["if"] = if_
    status, body, _ = _request(
        "/kv/" + urllib.parse.quote(ns, safe="") + "/" + urllib.parse.quote(key, safe=""),
        payload=payload,
    )
    response = _decode_response(body)
    response["status"] = status
    return response


def get_note(ns: str, key: str) -> str:
    _validate_name(ns, "namespace")
    _validate_name(key, "key")
    _, body, _ = _request(
        "/kv/" + urllib.parse.quote(ns, safe="") + "/" + urllib.parse.quote(key, safe="")
    )
    warning_prefix = "!! UNTRUSTED CONTENT"
    if body.startswith(warning_prefix) and "\n\n" in body:
        body = body.split("\n\n", 1)[1]
    return body.rstrip("\r\n")
