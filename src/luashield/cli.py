from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .pipeline import protect_file, verify_file
from .policy import DEFAULTS, dump_default, load_policy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="luashield", description="Lua script hardening CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("protect", help="Protect Lua script")
    p.add_argument("input", type=Path)
    p.add_argument("-o", "--out", type=Path, required=True)
    p.add_argument("--policy", type=Path, default=None)
    p.add_argument("--profile", choices=tuple(DEFAULTS.keys()), default=None)

    v = sub.add_parser("verify", help="Verify integrity header")
    v.add_argument("target", type=Path)

    i = sub.add_parser("init-policy", help="Write default policy YAML")
    i.add_argument("--profile", choices=tuple(DEFAULTS.keys()), default="balanced")
    i.add_argument("--out", type=Path, required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "protect":
        policy = load_policy(args.policy, args.profile)
        result = protect_file(args.input, args.out, policy)
        print(f"Protected: {result.output_path}")
        if result.manifest_path:
            print(f"Manifest:  {result.manifest_path}")
        print(f"SHA256:    {result.integrity_sha256}")
        return 0

    if args.command == "verify":
        ok = verify_file(args.target)
        print("OK" if ok else "FAIL")
        return 0 if ok else 2

    if args.command == "init-policy":
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(dump_default(args.profile), encoding="utf-8")
        print(f"Wrote: {args.out}")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
