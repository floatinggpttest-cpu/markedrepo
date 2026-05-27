from __future__ import annotations

import base64
import hashlib
import random
import re
import string

LOCAL_ID_RE = re.compile(r"\b(local\s+)([A-Za-z_][A-Za-z0-9_]*)")
STRING_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
COMMENT_LINE_RE = re.compile(r"--.*$")


def strip_comments(lua_code: str) -> str:
    return "\n".join(COMMENT_LINE_RE.sub("", line) for line in lua_code.splitlines())


def rename_identifiers(lua_code: str) -> tuple[str, dict[str, str]]:
    mapping: dict[str, str] = {}

    def replacement(match: re.Match[str]) -> str:
        prefix, original = match.group(1), match.group(2)
        if original not in mapping:
            token = "_" + "".join(random.choices(string.ascii_letters + string.digits, k=10))
            mapping[original] = token
        return prefix + mapping[original]

    transformed = LOCAL_ID_RE.sub(replacement, lua_code)
    for old, new in mapping.items():
        transformed = re.sub(rf"\b{re.escape(old)}\b", new, transformed)
    return transformed, mapping


def encrypt_strings(lua_code: str) -> tuple[str, int]:
    count = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(1)
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        count += 1
        return f'__ls_dec("{encoded}")'

    out = STRING_RE.sub(repl, lua_code)
    if count:
        stub = (
            "local __ls_b='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'\n"
            "local function __ls_dec(data)\n"
            "  data=string.gsub(data,'[^'..__ls_b..'=]','')\n"
            "  return (data:gsub('.', function(x)\n"
            "    if x=='=' then return '' end\n"
            "    local r,f='',(__ls_b:find(x)-1)\n"
            "    for i=6,1,-1 do r=r..(f%2^i-f%2^(i-1)>0 and '1' or '0') end\n"
            "    return r\n"
            "  end):gsub('%d%d%d?%d?%d?%d?%d?%d?', function(x)\n"
            "    if #x ~= 8 then return '' end\n"
            "    local c=0\n"
            "    for i=1,8 do c=c+(x:sub(i,i)=='1' and 2^(8-i) or 0) end\n"
            "    return string.char(c)\n"
            "  end))\n"
            "end\n"
        )
        out = stub + out
    return out, count


def integrity_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
