"""Portable Hologram v1 palette reference policy."""

import json
import re

NAMES = (
    "red", "orange", "yellow", "green",
    "omnitrix", "cyan", "blue", "magenta",
    "purple", "white", "black", "dark"
)

MAX_REVISION = 9007199254740991
MAX_BYTES = 65536


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_KEY")
        result[key] = value
    return result


def normalize(document):
    if not isinstance(document, dict):
        raise ValueError("INVALID_DOCUMENT")

    if set(document) != {
        "version", "id", "revision", "palette"
    }:
        raise ValueError("INVALID_DOCUMENT")

    version = document["version"]
    if type(version) is not int or version != 1:
        raise ValueError("UNSUPPORTED_VERSION")

    identity = document["id"]
    if not isinstance(identity, str) or not re.fullmatch(
        r"[a-z][a-z0-9-]{0,63}", identity
    ):
        raise ValueError("INVALID_ID")

    revision = document["revision"]
    if type(revision) is not int or not (
        0 <= revision <= MAX_REVISION
    ):
        raise ValueError("INVALID_REVISION")

    palette = document["palette"]
    if not isinstance(palette, dict) or set(palette) != set(NAMES):
        raise ValueError("INVALID_PALETTE_KEYS")

    colors = {}

    for name in NAMES:
        value = palette[name]

        if not isinstance(value, str) or not re.fullmatch(
            r"#[0-9a-fA-F]{6}", value
        ):
            raise ValueError("INVALID_COLOR")

        colors[name] = value.upper()

    return {
        "version": 1,
        "id": identity,
        "revision": revision,
        "palette": colors
    }


def load(path):
    with open(path, "rb") as source:
        raw = source.read(MAX_BYTES + 1)

    if len(raw) > MAX_BYTES:
        raise ValueError("FILE_TOO_LARGE")

    return normalize(json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_keys
    ))


def edit_color(document, expected_revision, name, value):
    draft = normalize(document)

    if type(expected_revision) is not int or (
        draft["revision"] != expected_revision
    ):
        raise ValueError("STALE_REVISION")

    if name not in NAMES or not isinstance(value, str):
        raise ValueError("INVALID_EDIT")

    if not re.fullmatch(r"#[0-9a-fA-F]{6}", value):
        raise ValueError("INVALID_EDIT")

    color = value.upper()

    if draft["palette"][name] == color:
        return draft

    if draft["revision"] >= MAX_REVISION:
        raise ValueError("REVISION_EXHAUSTED")

    draft["palette"][name] = color
    draft["revision"] += 1

    return draft
