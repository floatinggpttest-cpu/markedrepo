from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class Policy:
    profile: str
    rename_identifiers: bool
    encrypt_strings: bool
    inject_integrity_manifest: bool
    strip_comments: bool


DEFAULTS = {
    "fast": Policy("fast", True, False, True, True),
    "balanced": Policy("balanced", True, True, True, True),
    "paranoid": Policy("paranoid", True, True, True, True),
}


def _parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_policy_text(text: str) -> dict[str, object]:
    data: dict[str, object] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip(), value.strip()
        if key == "profile":
            data[key] = value
        elif key in {
            "rename_identifiers",
            "encrypt_strings",
            "inject_integrity_manifest",
            "strip_comments",
        }:
            data[key] = _parse_bool(value)
    return data


def load_policy(path: Path | None, profile: str | None = None) -> Policy:
    if path is None:
        return DEFAULTS[profile or "balanced"]

    data = _parse_policy_text(path.read_text(encoding="utf-8"))
    base_profile = str(data.get("profile", profile or "balanced"))
    base = DEFAULTS[base_profile]
    return Policy(
        profile=base_profile,
        rename_identifiers=bool(data.get("rename_identifiers", base.rename_identifiers)),
        encrypt_strings=bool(data.get("encrypt_strings", base.encrypt_strings)),
        inject_integrity_manifest=bool(
            data.get("inject_integrity_manifest", base.inject_integrity_manifest)
        ),
        strip_comments=bool(data.get("strip_comments", base.strip_comments)),
    )


def dump_default(profile: str) -> str:
    p = DEFAULTS[profile]
    return (
        f"profile: {p.profile}\n"
        f"rename_identifiers: {'true' if p.rename_identifiers else 'false'}\n"
        f"encrypt_strings: {'true' if p.encrypt_strings else 'false'}\n"
        f"inject_integrity_manifest: {'true' if p.inject_integrity_manifest else 'false'}\n"
        f"strip_comments: {'true' if p.strip_comments else 'false'}\n"
    )
