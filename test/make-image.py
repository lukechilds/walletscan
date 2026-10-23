#!/usr/bin/env python3
"""
Build a test disk image: random bytes with known wallet material planted in
it, using well known test keys (private key 1) that hold nothing.

  make-image.py <disk.img> <archives-dir>
"""
import base64
import hashlib
import hmac
import importlib.machinery
import importlib.util
import json
import os
import random
import struct
import sys
import zipfile
import zlib

sys.dont_write_bytecode = True   # don't leave __pycache__ next to walletscan-analyze
HERE = os.path.dirname(os.path.realpath(__file__))
loader = importlib.machinery.SourceFileLoader("analyze", os.path.join(HERE, "..", "walletscan-analyze"))
spec = importlib.util.spec_from_loader("analyze", loader)
wa = importlib.util.module_from_spec(spec)
loader.exec_module(wa)

AES = wa.AES

CHUNK = 32 << 20
SIZE = 48 << 20
K = 1
PUB_U = wa.ser(wa.pubkey(K), False)
PUB_C = wa.ser(wa.pubkey(K), True)
XPRV = ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
SEED2 = "legal winner thank year wave sausage worth useful legal winner thank yellow"
SEED3 = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"


def der_compressed(k):
    """The 214 byte DER private key Bitcoin Core stores for a compressed key."""
    head = bytes.fromhex("3081d30201010420") + k.to_bytes(32, "big")
    params = bytes([0xa0, 0x81, 0x85]) + bytes(133)      # curve parameters (not checked)
    tail = bytes([0xa1, 0x24, 0x03, 0x22, 0x00]) + PUB_C
    blob = head + params + tail
    assert len(blob) == 214
    return blob


def blockchain_backup(password):
    wallet = {"guid": "00000000-1111-2222-3333-444444444444", "sharedKey": "55555555-6666-7777-8888-999999999999",
              "keys": [{"addr": wa.address(PUB_U), "priv": wa.b58enc(K.to_bytes(32, "big"))}]}
    plain = json.dumps(wallet).encode()
    plain += bytes([16 - len(plain) % 16]) * (16 - len(plain) % 16)
    iv = bytes(range(16))
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), iv, 5000, 32)
    payload = base64.b64encode(iv + AES.new(key, AES.MODE_CBC, iv).encrypt(plain)).decode()
    return json.dumps({"pbkdf2_iterations": 5000, "version": 2, "payload": payload}).encode()


def blockchain_v0_backup(password):
    """A 2011-2014 blockchain.info backup: bare base64, 10 PBKDF2 iterations."""
    wallet = {"guid": "00000000-1111-2222-3333-555555555555", "sharedKey": "55555555-6666-7777-8888-999999999999",
              "keys": [{"addr": wa.address(PUB_C), "priv": wa.b58enc(K.to_bytes(32, "big"))}]}
    plain = json.dumps(wallet).encode()
    plain += bytes([16 - len(plain) % 16]) * (16 - len(plain) % 16)
    iv = bytes(range(16, 32))
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), iv, 10, 32)
    return base64.b64encode(iv + AES.new(key, AES.MODE_CBC, iv).encrypt(plain)) + b"\n"


def openssl_backup(text, password):
    """openssl enc -aes-256-cbc -a, as MultiBit wrote its .key backups."""
    salt = bytes(range(8))
    d = prev = b""
    while len(d) < 48:
        prev = hashlib.md5(prev + password.encode() + salt).digest()
        d += prev
    text += bytes([16 - len(text) % 16]) * (16 - len(text) % 16)
    b64 = base64.b64encode(b"Salted__" + salt + AES.new(d[:32], AES.MODE_CBC, d[32:48]).encrypt(text))
    return b"\n".join(b64[i:i + 76] for i in range(0, len(b64), 76)) + b"\n"


def zprv():
    """BIP32 test vector 1's master key with the zprv (BIP84) version bytes."""
    raw = wa.b58dec(XPRV)[:-4]
    raw = bytes.fromhex("04b2430c") + raw[4:]
    return wa.b58enc(raw + wa.sha256d(raw)[:4])


def electrum_encode(text, password):
    """Electrum's pw_encode for one field."""
    iv = bytes(range(32, 48))
    data = text.encode() + bytes([16 - len(text) % 16]) * (16 - len(text) % 16)
    return base64.b64encode(iv + AES.new(wa.sha256d(password.encode()), AES.MODE_CBC, iv).encrypt(data)).decode()


def electrum28_file(wallet, password):
    """An Electrum 2.8+ encrypted wallet file (ECIES, "BIE1")."""
    k = int.from_bytes(hashlib.pbkdf2_hmac("sha512", password.encode(), b"", 1024, 64), "big") % wa.N
    e = 12345
    key = hashlib.sha512(wa.ser(wa.mul(wa.pubkey(k), e), True)).digest()
    plain = zlib.compress(json.dumps(wallet, indent=4).encode())
    plain += bytes([16 - len(plain) % 16]) * (16 - len(plain) % 16)
    data = b"BIE1" + wa.ser(wa.pubkey(e), True) + AES.new(key[16:32], AES.MODE_CBC, key[:16]).encrypt(plain)
    return base64.b64encode(data + hmac.new(key[32:], data, hashlib.sha256).digest())


def core_encrypted(k, password, seed):
    """A Bitcoin Core wallet's mkey record and one ckey record holding private key k."""
    rnd = random.Random(seed)
    master, salt, it = rnd.randbytes(32), rnd.randbytes(8), 1000
    d = hashlib.sha512(password.encode() + salt).digest()
    for _ in range(it - 1):
        d = hashlib.sha512(d).digest()
    ck = AES.new(d[:32], AES.MODE_CBC, d[32:48]).encrypt(master + b"\x10" * 16)
    mkey = b"\x04mkey\x01\x00\x00\x00" + b"\x30" + ck + b"\x08" + salt + bytes(4) + struct.pack("<I", it) + b"\x00"
    pub = wa.ser(wa.pubkey(k), True)
    secret = AES.new(master, AES.MODE_CBC, wa.sha256d(pub)[:16]).encrypt(k.to_bytes(32, "big") + b"\x10" * 16)
    return mkey + b"\x00" * 64 + b"\x04ckey\x21" + pub + b"\x00" * 8 + b"\x30" + secret


def xpress_block(page):
    """One hiberfil.sys Xpress block holding a single page, all literals."""
    assert len(page) == 4096
    data = b"".join(b"\0\0\0\0" + page[i:i + 32] for i in range(0, 4096, 32))
    size_field = (len(data) - 1) << 10
    header = b"\x81\x81xpress" + bytes([0]) + struct.pack("<I", size_field)[1:4] + bytes(20)
    return header + data


def xpress_compress(data):
    """Plain LZ77 Xpress (MS-XCA 2.3), greedy: every kind of match length and overlapping matches."""
    out, flags, nflags, flag_pos, nibble, i = bytearray(4), 0, 0, 0, None, 0
    last = {}
    while i < len(data):
        best_len = best_off = 0
        for j in last.get(data[i:i + 3], [])[-64:]:
            n = 0
            while i + n < len(data) and data[j + n] == data[i + n]:
                n += 1
            if n > best_len and i - j <= 8192:
                best_len, best_off = n, i - j
        for k in range(i, i + max(best_len, 1)):
            last.setdefault(data[k:k + 3], []).append(k)
        if best_len >= 3:
            out += struct.pack("<H", (best_off - 1) << 3 | min(best_len - 3, 7))
            n = best_len - 3
            if n >= 7:
                n -= 7
                if nibble is None:
                    nibble = len(out)
                    out.append(min(n, 15))
                else:
                    out[nibble] |= min(n, 15) << 4
                    nibble = None
                if n >= 15:
                    n -= 15
                    if n < 255:
                        out.append(n)
                    else:
                        out.append(255)
                        out += struct.pack("<H", best_len - 3)
            flags, i = flags << 1 | 1, i + best_len
        else:
            out.append(data[i])
            flags, i = flags << 1, i + 1
        nflags += 1
        if nflags == 32:
            out[flag_pos:flag_pos + 4] = struct.pack("<I", flags)
            flag_pos, flags, nflags = len(out), 0, 0
            out += bytes(4)
    out[flag_pos:flag_pos + 4] = struct.pack("<I", (flags << (32 - nflags) | (1 << (32 - nflags)) - 1) & 0xffffffff)
    return bytes(out)


def xpress_compressed_block(ram):
    """A hiberfil.sys Xpress block holding len(ram) // 4096 pages, compressed."""
    data = xpress_compress(ram)
    data += bytes(-len(data) % 8)
    header = b"\x81\x81xpress" + bytes([len(ram) // 4096 - 1]) + struct.pack("<I", (len(data) - 1) << 10)[1:4] + bytes(20)
    return header + data


def main():
    img, archives = sys.argv[1], sys.argv[2]
    rnd = random.Random(1)
    disk = bytearray(rnd.randbytes(SIZE))

    def plant(off, data):
        disk[off:off + len(data)] = data

    plant(1 << 20, b"key: " + wa.wif(K, False).encode() + b"\n")
    plant(2 << 20, (wa.wif(K, True) + "\n").encode("utf-16-le"))
    plant(3 << 20, b"\x03key\x21" + PUB_C + b"\x00" * 8 + der_compressed(K))
    # A seed phrase straddling the boundary between two scan chunks.
    plant(CHUNK - 30, b" jelly better achieve collect unaware mountain thought cargo oxygen act hood bridge\n")
    plant(5 << 20, b'{"seed_version": 11, "use_encryption": false, "wallet_type": "standard"}')
    plant(6 << 20, blockchain_backup("hunter2"))
    plant(7 << 20, b'<a href="https://blockchain.info/address/' + wa.address(PUB_U).encode() + b'">'
                   b' pay to bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 ')
    plant(8 << 20, blockchain_v0_backup("hunter3"))
    plant(9 << 20, openssl_backup(b"# KEEP YOUR PRIVATE KEYS SAFE!\n" + wa.wif(K, True).encode()
                                  + b" 2013-01-01T00:00:00Z\n", "hunter4"))
    # A seed written as a numbered list in two columns.
    w = SEED2.split()
    plant(10 << 20, "".join(f"{i + 1}. {w[i]}    {i + 7}. {w[i + 6]}\n" for i in range(6)).encode())
    plant(11 << 20, b"zprv: " + zprv().encode() + b"\n")
    plant(12 << 20, json.dumps({"keystore": {"type": "bip32", "xprv": electrum_encode(XPRV, "hunter5"),
                                             "seed": electrum_encode(SEED3, "hunter5")},
                                "seed_version": 13, "use_encryption": True}, indent=4).encode())
    plant(13 << 20, electrum28_file({"keystore": {"seed": SEED3, "type": "bip32", "xprv": XPRV},
                                     "seed_version": 18, "wallet_type": "standard"}, "hunter6"))
    # Word runs that pass the BIP39 checksum by chance and must not be reported (seen on real disks).
    plant(14 << 20, b"\n" + b"pause\r\n" * 19)
    plant(15 << 20, b"\nMake sure you only ask someone you trust, because that person will have access\n")
    # Two encrypted Bitcoin Core wallets with different passwords and master keys.
    plant(16 << 20, core_encrypted(2, "hunter7", 7))
    plant(17 << 20, core_encrypted(3, "hunter8", 8))
    plant(18 << 20, b"server=1\nrpcuser=bitcoinrpc\nrpcpassword=hunter9\n")
    page = b'{"sharedKey":"55555555-6666-7777-8888-999999999999"}'.ljust(4096, b" ")
    plant(40 << 20, xpress_block(page))
    # Two pages of RAM, compressed: long zero runs, repeated text and a key on the second page. The
    # block starts just before a 4 MiB scan chunk ends, so it's read again in full.
    ram = (b"\0" * 1500 + b"Firefox session " * 40 + b"x" * 300 + bytes(range(256)) * 3).ljust(4096, b"\0")
    ram += (b"Firefox session " * 9 + b"key " + wa.wif(4, True).encode() + b"\n").ljust(4096, b"\0")
    plant((44 << 20) - 200, xpress_compressed_block(ram))

    with open(img, "wb") as f:
        f.write(disk)

    os.makedirs(archives, exist_ok=True)
    with zipfile.ZipFile(os.path.join(archives, "backup.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("keys/paper-wallet.txt", "Private key: " + wa.wif(K, True) + "\n")


if __name__ == "__main__":
    main()
