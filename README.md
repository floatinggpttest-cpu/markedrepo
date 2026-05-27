# LuaShield CLI

LuaShield is a practical hardening pipeline for Lua scripts. It **does not claim perfect protection**, but combines layered controls to raise reverse-engineering cost.

## Features (MVP)

- Pipeline stages: normalize -> obfuscate -> compile -> package -> verify
- Policy-driven profiles: `fast`, `balanced`, `paranoid`
- String literal encryption transform (runtime decoder stub)
- Identifier mangling for local-like names
- Integrity manifest generation
- CLI commands:
  - `protect`
  - `verify`
  - `init-policy`

## Install

```bash
python -m pip install -e .
```

## Usage

```bash
luashield init-policy --profile balanced --out policy.yml
luashield protect examples/input.lua -o dist/protected.lua --policy policy.yml
luashield verify dist/protected.lua
```

## Security note

If code executes on an untrusted client, total secrecy is impossible. LuaShield focuses on defense-in-depth and operational controls.
