#!/usr/bin/env python3
"""
Write the generated test secrets into <dir>/files and their values into
<dir>/expected.json. Every key is derived from a fixed string, so it is
worthless and the same on every run.
"""
import hashlib
import json
import os
import sys
import zipfile

out, wordlist_path = sys.argv[1], sys.argv[2]
files = os.path.join(out, "files")
os.makedirs(files, exist_ok=True)
wordlist = open(wordlist_path).read().split()
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58check(b):
    b += hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4]
    n, s = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def key(label):
    return hashlib.sha256(b"walletscan bench " + label.encode()).digest()


def wif(label, compressed=True):
    return b58check(b"\x80" + key(label) + (b"\x01" if compressed else b""))


def mnemonic(label, words):
    ent = key(label)[:words * 4 // 3]
    bits = bin(int.from_bytes(ent, "big"))[2:].zfill(len(ent) * 8)
    bits += bin(hashlib.sha256(ent).digest()[0])[2:].zfill(8)[:len(ent) // 4]
    return " ".join(wordlist[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))


def write(name, text, enc="utf-8"):
    with open(os.path.join(files, name), "wb") as f:
        f.write(text.encode(enc))


e = {}
e["seed12"] = mnemonic("seed12", 12)
write("seed.txt", f"wallet backup words, keep safe!\n{e['seed12']}\n")
e["seed24"] = mnemonic("seed24", 24)
write("ledger-recovery-sheet.txt", "".join(f"{i + 1}. {w}\n" for i, w in enumerate(e["seed24"].split())))
e["wif_paper"] = wif("paper", compressed=False)
write("paper-wallet.txt", f"Bitcoin paper wallet\nPrivate key (WIF): {e['wif_paper']}\n")
e["wif_utf16"] = wif("utf16")
write("notes-unicode.txt", f"﻿backup key {e['wif_utf16']}\r\n", "utf-16-le")
e["wif_zip"] = wif("zip")
with zipfile.ZipFile(os.path.join(files, "backup.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("keys/key.txt", f"importprivkey {e['wif_zip']}\n")
# BIP38 and BIP32 published test vectors
e["bip38"] = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg"
write("bip38.txt", f"BIP38 paper wallet, passphrase hint: test\n{e['bip38']}\n")
e["xprv"] = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
write("xprv.txt", f"{e['xprv']}\n")
# 100 keys each for the two unencrypted Bitcoin Core wallets, like a default keypool
for kind, compressed in (("uncompressed", False), ("compressed", True)):
    e[f"core_{kind}"] = [key(f"core-{kind}-{i}").hex() for i in range(100)]
    with open(os.path.join(out, f"core-{kind}.txt"), "w") as f:
        f.write("".join(wif(f"core-{kind}-{i}", compressed) + "\n" for i in range(100)))
with open(os.path.join(out, "expected.json"), "w") as f:
    json.dump(e, f, indent=1)
