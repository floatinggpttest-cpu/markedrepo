from pathlib import Path

from luashield.pipeline import protect_file, verify_file
from luashield.policy import DEFAULTS


def test_protect_and_verify(tmp_path: Path) -> None:
    src = tmp_path / "a.lua"
    out = tmp_path / "a.protected.lua"
    src.write_text('local msg = "hello"\nprint(msg)\n', encoding="utf-8")

    result = protect_file(src, out, DEFAULTS["balanced"])

    assert out.exists()
    assert result.encrypted_strings_count >= 1
    assert verify_file(out) is True


def test_verify_fails_on_tamper(tmp_path: Path) -> None:
    src = tmp_path / "a.lua"
    out = tmp_path / "a.protected.lua"
    src.write_text('print("x")\n', encoding="utf-8")

    protect_file(src, out, DEFAULTS["balanced"])
    out.write_text(out.read_text(encoding="utf-8") + "\nprint(1)\n", encoding="utf-8")

    assert verify_file(out) is False
