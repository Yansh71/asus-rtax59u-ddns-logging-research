#!/usr/bin/env python3
# verify_harness.py - self-contained checks for the research package.
# Author: Muhammad YasiN
# Copyright (c) 2026 Muhammad YasiN
# SPDX-License-Identifier: MIT
# Offline only. Does not access or test any third-party system.
import hashlib, hmac, json, os, sys, tempfile, time
from pathlib import Path

SAMPLE = b"monograph-phase2-canonical-sample-v1\n"
SAMPLE_SHA256 = "3ffb3d57027850754f03e4d1b1fbdabe7c4deee6f9798ee7c291485acc4ac179"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def frame(*parts):
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


class AuthTokenValidator:
    def __init__(self, key, max_skew=30):
        self.key, self.max_skew, self.revoked = key, max_skew, set()

    def sign(self, sub, iat, exp, jti):
        msg = frame(sub.encode(), str(iat).encode(), str(exp).encode(), jti.encode())
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()

    def revoke(self, jti):
        self.revoked.add(jti)

    def validate(self, token, now=None):
        now = time.time() if now is None else now
        if not isinstance(token, dict):
            return 403
        try:
            sub, iat, exp, jti, sig = (token["sub"], token["iat"], token["exp"], token["jti"], token["sig"])
        except KeyError:
            return 403
        if type(iat) is not int or type(exp) is not int:
            return 403
        if not all(isinstance(x, str) for x in (sub, jti, sig)):
            return 403
        if not hmac.compare_digest(sig, self.sign(sub, iat, exp, jti)):
            return 403
        if iat > now + self.max_skew or now >= exp:
            return 401
        if jti in self.revoked:
            return 401
        return 200


class TTLCache:
    def __init__(self, max_entries=1024, clock=time.monotonic):
        self.max, self.clock, self.d = max_entries, clock, {}

    def set(self, k, v, ttl):
        now = self.clock()
        if len(self.d) >= self.max and k not in self.d:
            for kk in [x for x, (_, e) in self.d.items() if e <= now]:
                del self.d[kk]
            if len(self.d) >= self.max:
                del self.d[min(self.d, key=lambda x: self.d[x][1])]
        self.d[k] = (v, now + ttl)

    def get(self, k):
        item = self.d.get(k)
        if item is None or item[1] <= self.clock():
            self.d.pop(k, None)
            return None
        return item[0]


class PathCanonicalizationGuard:
    def __init__(self, base):
        self.base = Path(base).resolve()

    def allowed(self, raw):
        if "\x00" in raw or os.path.isabs(raw):
            return False
        try:
            p = (self.base / raw).resolve(strict=False)
            p.relative_to(self.base)
        except ValueError:
            return False
        return p != self.base


def run_suite():
    r = {}
    r["sha256_sample"] = hashlib.sha256(SAMPLE).hexdigest() == SAMPLE_SHA256
    v = AuthTokenValidator(b"k" * 32)
    now = 1000
    good = {"sub": "a", "iat": 990, "exp": 2000, "jti": "j1"}
    good["sig"] = v.sign("a", 990, 2000, "j1")
    r["valid"] = v.validate(good, now)
    r["bool_iat"] = v.validate({**good, "iat": True}, now)
    r["non_dict"] = v.validate("x", now)
    r["expired"] = v.validate(good, 3000)
    r["skew"] = v.validate({**good, "iat": 5000, "exp": 9000, "sig": v.sign("a", 5000, 9000, "j1")}, now)
    v.revoke("j1")
    r["revoked"] = v.validate(good, now)
    t = [0.0]
    c = TTLCache(2, lambda: t[0])
    c.set("a", 1, 5)
    r["cache_hit"] = c.get("a")
    t[0] = 6
    r["cache_expired"] = c.get("a")
    with tempfile.TemporaryDirectory() as d:
        g = PathCanonicalizationGuard(d)
        os.symlink("/", os.path.join(d, "esc"))
        r["path"] = [g.allowed("ok.txt"), g.allowed("../x"), g.allowed("/etc/passwd"), g.allowed("esc/etc"), g.allowed(".")]
    return r


EXPECTED = {"sha256_sample": True, "valid": 200, "bool_iat": 403, "non_dict": 403,
            "expired": 401, "skew": 401, "revoked": 401, "cache_hit": 1,
            "cache_expired": None, "path": [True, False, False, False, False]}

if __name__ == "__main__":
    out = run_suite()
    print(json.dumps(out, sort_keys=True))
    sys.exit(0 if out == EXPECTED else 1)
