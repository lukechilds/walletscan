#!/usr/bin/env python3
"""Adversarial corpus for checking that a faster walletscan finds exactly the same
hits: near-misses and real hits for every detector, at random offsets so some
straddle chunk boundaries.

Usage: make-fuzz.py <output> <bip39 word list> [size]"""
import hashlib, random, sys

r = random.Random(42)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
words = open(sys.argv[2]).read().split()
SIGS = [b"\x30\x82\x01\x13\x02\x01\x01\x04\x20", b"\x03key\x41\x04", b"\x04ckey\x21\x02", b"\x04mkey",
        b"\x0adefaultkey", b"\x04name\x22", b"\x04pool", b"wallet.dat", "wallet.dat".encode("utf-16-le"),
        b"seed_version", b"master_public_key", b"use_encryption", b'"imported"', b'"keystore"', b"QklFMQ",
        b"electrum", b"Electrum", b"blockchain.info", b"sharedKey", b'"priv"', b'"payload"', b"U2FsdGVkX1",
        b"\xbaWALLET\x00", b"privkey", b"mnemonic", b"'seed'", b'"seed"', b"# KEEP YOUR PRIVATE KEYS SAFE"]
SEPS = [" ", "  ", "\n", "\r\n", ", ", ",", "\t", " - ", "\n\n", "\n\n\n", ". ", "-", "1. ", "\n2) ", " 3: "]


def b58check(b):
    b += hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4]
    n, out = int.from_bytes(b, "big"), ""
    while n:
        n, m = divmod(n, 58)
        out = B58[m] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


def valid_key():
    k = r.random()
    if k < 0.3:
        return b58check(b"\x80" + r.randbytes(32))
    if k < 0.6:
        return b58check(b"\x80" + r.randbytes(32) + b"\x01")
    if k < 0.8:
        return b58check(bytes.fromhex(r.choice(["0488ade4", "04b2430c", "049d7878"])) + r.randbytes(74))
    return b58check(b"\x01\x42" + r.randbytes(37))


def piece():
    k = r.random()
    if k < 0.01:
        s = valid_key()
        return s.encode("utf-16-le") if r.random() < 0.3 else s.encode()
    if k < 0.25:   # base58 runs around the interesting lengths
        n = r.choice([21, 22, 23, 25, 26, 27, 29, 30, 31, 50, 51, 52, 53, 57, 58, 59, 110, 111, 112, r.randint(1, 140)])
        first = r.choice(["S", "5", "K", "L", "6P", "xprv", "zprv", ""])
        s = (first + "".join(r.choice(B58) for _ in range(n)))[:n]
        return s.encode("utf-16-le") if r.random() < 0.3 else s.encode()
    if k < 0.45:   # seed-ish word runs
        n = r.randint(1, 30)
        s = ""
        for i in range(n):
            s += r.choice(words) if r.random() < 0.93 else r.choice(["Hello", "x1", "zzzz", "the"])
            if i + 1 < n:
                s += r.choice(SEPS)
        if r.random() < 0.2:
            s = "1. " + s
        return s.encode()
    if k < 0.55:
        return r.choice(SIGS)
    if k < 0.62:   # base64 runs
        n = r.choice([150, 199, 200, 201, 300, 1000, r.randint(1, 5000)])
        s = "".join(r.choice(B64) for _ in range(n))
        return (b'"payload":"' if r.random() < 0.3 else b"") + s.encode() + (b"==" if r.random() < 0.5 else b"")
    if k < 0.8:    # binary noise
        return r.randbytes(r.randint(1, 300))
    return bytes([r.choice([0, 0x20, 0x0a, ord("a"), ord("1")])]) * r.randint(1, 200)


out = bytearray()
size = int(sys.argv[3]) if len(sys.argv) > 3 else 256 << 20
while len(out) < size:
    out += piece()
open(sys.argv[1], "wb").write(out[:size])
