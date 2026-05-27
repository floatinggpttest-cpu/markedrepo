from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json

from .policy import Policy
from . import transforms


@dataclass
class ProtectResult:
    output_path: Path
    manifest_path: Path | None
    renamed_count: int
    encrypted_strings_count: int
    integrity_sha256: str


def protect_file(input_path: Path, output_path: Path, policy: Policy) -> ProtectResult:
    code = input_path.read_text(encoding="utf-8")

    if policy.strip_comments:
        code = transforms.strip_comments(code)

    renamed_count = 0
    encrypted_strings_count = 0

    if policy.rename_identifiers:
        code, mapping = transforms.rename_identifiers(code)
        renamed_count = len(mapping)

    if policy.encrypt_strings:
        code, encrypted_strings_count = transforms.encrypt_strings(code)

    sha = transforms.integrity_hash(code)

    if policy.inject_integrity_manifest:
        code = f"-- luashield-integrity: {sha}\n" + code

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(code, encoding="utf-8")

    manifest_path = None
    if policy.inject_integrity_manifest:
        manifest_path = output_path.with_suffix(output_path.suffix + ".manifest.json")
        manifest = {
            "file": output_path.name,
            "profile": policy.profile,
            "sha256": sha,
            "renamed_identifiers": renamed_count,
            "encrypted_strings": encrypted_strings_count,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return ProtectResult(output_path, manifest_path, renamed_count, encrypted_strings_count, sha)


def verify_file(path: Path) -> bool:
    content = path.read_text(encoding="utf-8")
    first = content.splitlines()[0] if content.splitlines() else ""
    prefix = "-- luashield-integrity: "
    if not first.startswith(prefix):
        return False
    expected = first[len(prefix) :].strip()
    actual = transforms.integrity_hash("\n".join(content.splitlines()[1:]))
    return expected == actual
