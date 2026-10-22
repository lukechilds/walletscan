#!/usr/bin/env python3
"""
Build a test disk image: random bytes with known wallet material planted in
it, using well known test keys (private key 1) that hold nothing.

  make-image.py <disk.img> <archives-dir>
"""
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import random
import struct
import sys
import zipfile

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


def xpress_block(page):
    """One hiberfil.sys Xpress block holding a single page, all literals."""
    assert len(page) == 4096
    data = b"".join(b"\0\0\0\0" + page[i:i + 32] for i in range(0, 4096, 32))
    size_field = (len(data) - 1) << 10
    header = b"\x81\x81xpress" + bytes([0]) + struct.pack("<I", size_field)[1:4] + bytes(20)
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
    plant(CHUNK - 30, b" abandon abandon abandon abandon abandon abandon abandon abandon"
                      b" abandon abandon abandon about\n")
    plant(5 << 20, b'{"seed_version": 11, "use_encryption": false, "wallet_type": "standard"}')
    plant(6 << 20, blockchain_backup("hunter2"))
    plant(7 << 20, b'<a href="https://blockchain.info/address/' + wa.address(PUB_U).encode() + b'">'
                   b' pay to bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 ')
    page = b'{"sharedKey":"55555555-6666-7777-8888-999999999999"}'.ljust(4096, b" ")
    plant(40 << 20, xpress_block(page))

    with open(img, "wb") as f:
        f.write(disk)

    os.makedirs(archives, exist_ok=True)
    with zipfile.ZipFile(os.path.join(archives, "backup.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("keys/paper-wallet.txt", "Private key: " + wa.wif(K, True) + "\n")


if __name__ == "__main__":
    main()
