#!/usr/bin/env python3
"""
Score the benchmark results in <work dir> and print the README tables.

  ✅  the key, seed or decrypted wallet is in the tool's output
  🟡  the wallet or key was found but not opened, or only some of its keys
  ❌  missed
"""
import glob
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys

W = sys.argv[1]
TOOLS = ("walletscan", "pywallet", "keyhunter", "walletfinder")
ROWS = [
    ("bitcoin-0.3-wallet.dat", "Bitcoin Core wallet, unencrypted, uncompressed keys (2010)"),
    ("bitcoin-0.6-wallet.dat", "Bitcoin Core wallet, unencrypted, compressed keys (2012)"),
    ("bitcoin-core-encrypted-wallet.dat", "Bitcoin Core wallet, encrypted"),
    ("electrum1-wallet", "Electrum 1.x wallet"),
    ("electrum27-wallet", "Electrum 2.7 wallet"),
    ("electrum4-wallet", "Electrum 4 wallet"),
    ("blockchain-2012-wallet.aes.json", "blockchain.info wallet backup (2012)"),
    ("blockchain-wallet.aes.json", "blockchain.info wallet backup, with second password"),
    ("multibit-wallet.key", "MultiBit private key backup"),
    ("seed.txt", "BIP39 seed (12 words) in a text file"),
    ("ledger-recovery-sheet.txt", "BIP39 seed (24 words) as a numbered list"),
    ("paper-wallet.txt", "WIF private key"),
    ("notes-unicode.txt", "WIF private key in a UTF-16 text file"),
    ("backup.zip", "WIF private key inside a zip file"),
    ("bip38.txt", "BIP38 encrypted private key"),
    ("xprv.txt", "BIP32 extended private key (xprv)"),
]
CORE = {"bitcoin-0.3-wallet.dat": "core_uncompressed", "bitcoin-0.6-wallet.dat": "core_compressed"}
SECRET_TYPES = ("wif_", "bip38", "xprv", "yprv", "zprv", "Yprv", "Zprv", "der_privkey", "ckey_decrypted", "seed_",
                "electrum_seed_decrypted", "electrum_xprv_decrypted", "electrum_key_decrypted",
                "blockchain_backup_decrypted", "blockchain_priv", "blockchain_hd_", "openssl_key")
NOT_LOCATING = ("privkey_word", "mnemonic_word", "casascius", "base64_blob")   # base64 alone isn't a wallet
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def secrets_in(text):
    """Raw 32 byte secrets (hex) from any hex or WIF strings in text."""
    out = set(re.findall(r"\b[0-9a-f]{64}\b", text))
    for w in re.findall(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b", text):
        n = 0
        for c in w:
            n = n * 58 + B58.index(c)
        b = n.to_bytes(38 if w[0] in "KL" else 37, "big")
        if hashlib.sha256(hashlib.sha256(b[:-4]).digest()).digest()[:4] == b[-4:]:
            out.add(b[1:33].hex())
    return out


def block_map():
    """ext4 block number -> file name, from the live disk (the deleted disk is a copy of it)."""
    m = {}
    for name, _ in ROWS:
        r = subprocess.run(["debugfs", "-R", f"blocks /{name}", f"{W}/corpus/live.img"],
                           capture_output=True, text=True)
        for b in r.stdout.split():
            m[int(b)] = name
    return m


expected = json.load(open(f"{W}/corpus/expected.json"))
core_sets = {k: set(expected[k]) for k in CORE.values()}
all_core = set().union(*core_sets.values())
blocks = block_map()


def file_at(offset):
    return blocks.get(offset // 4096)


def cell(status, n=None):
    return {"y": "✅", "p": "🟡", "n": "❌"}[status] + (f" {n}" if n is not None else "")


def score_walletscan(s):
    res = {name: "n" for name, _ in ROWS}
    counts = {}
    d = f"{W}/results/walletscan-{s}"
    for line in read(f"{d}/hits.tsv").splitlines():
        off, typ = line.split("\t")[:2]
        name = file_at(int(off))
        if name and not typ.startswith(NOT_LOCATING):
            res[name] = "p"
    ckeys = set()
    for line in read(f"{d}/report/secrets.txt").splitlines()[1:]:
        typ, secret = line.split("\t")[:2]
        if not typ.startswith(SECRET_TYPES):
            continue
        for off in re.findall(r"@ byte (\d+)", line):
            name = file_at(int(off))
            if name:
                res[name] = "y"
                if typ == "ckey_decrypted":
                    ckeys |= secrets_in(secret)
    found = secrets_in(read(f"{d}/report/secrets.txt"))
    for name, k in CORE.items():
        counts[name] = len(found & core_sets[k])
    counts["bitcoin-core-encrypted-wallet.dat"] = len(ckeys)
    if s == "live" and any(l.split("\t")[0].startswith(SECRET_TYPES)
                           for l in read(f"{W}/results/walletscan-live-archives/report/secrets.txt").splitlines()[1:]):
        res["backup.zip"] = "y"
    return res, counts


def score_keys(found, encrypted_found=set()):
    """pywallet / keyhunter: Bitcoin Core keys only."""
    res = {name: "n" for name, _ in ROWS}
    counts = {}
    for name, k in CORE.items():
        counts[name] = len(found & core_sets[k])
        res[name] = "y" if counts[name] else "n"
    other = encrypted_found - all_core
    if other:
        res["bitcoin-core-encrypted-wallet.dat"] = "y"
        counts["bitcoin-core-encrypted-wallet.dat"] = len(other)
    return res, counts


def score_pywallet(s):
    text = lambda mode: read(f"{W}/results/pywallet-{s}-{mode}/dump.txt")
    hexsecs = lambda t: set(re.findall(r'"hexsec": "([0-9a-f]{64})"', t))
    nopass, withpass = hexsecs(text("nopass")), hexsecs(text("pass"))
    res, counts = score_keys(nopass | withpass, withpass)
    for name, k in CORE.items():     # best of the two runs, not their union
        counts[name] = max(len(nopass & core_sets[k]), len(withpass & core_sets[k]))
    return res, counts


def score_walletfinder(s):
    res = {name: "n" for name, _ in ROWS}
    current, kind = None, ""
    for line in read(f"{W}/results/walletfinder-{s}.txt").splitlines():
        m = re.match(r"Wallet\w+\s+\[(definite|possible)\]\s+\S*/([^/\s]+)$", line)
        if m and res.get(m.group(2)) == "n":
            res[m.group(2)] = "p"
        m = re.match(r"\S*/files/([^/\s]+) \(\d+ bytes\)$", line)
        if m:     # text mode: a file header, then "[Kind: ...]" lines each followed by matches
            current, kind = m.group(1), ""
            continue
        k = re.match(r"\s+\[([^\]:]+)", line)
        if current and k:
            kind = k.group(1)
        elif current and line.startswith("    ") and (
                kind == "Private Key" or (kind == "Mnemonic" and "Sequential" in line and "checksum valid" in line)):
            res[current] = "y"
    return res, {}


def detection(times):
    scores = {}
    for s in ("live", "deleted"):
        scores[s] = {
            "walletscan": score_walletscan(s),
            "pywallet": score_pywallet(s),
            "keyhunter": score_keys(secrets_in(read(f"{W}/results/keyhunter-{s}.txt"))),
            "walletfinder": score_walletfinder(s),
        }
    print("| Test file | " + " | ".join(TOOLS) + " |")
    print("|---|" + "---|" * len(TOOLS))
    for name, label in ROWS:
        cells = []
        for t in TOOLS:
            res, counts = scores["live"][t]
            n = counts.get(name)
            if name in CORE and n is not None:
                total = len(core_sets[CORE[name]])
                cells.append(cell("y" if n == total else "p" if n else "n", f"{n}/{total}" if n else None))
            elif name == "bitcoin-core-encrypted-wallet.dat" and n:
                cells.append(cell("y", f"{n} keys"))
            else:
                cells.append(cell(res[name]))
        print(f"| {label} | " + " | ".join(cells) + " |")
    for s, label in (("live", "Found"), ("deleted", "Found after the files are deleted")):
        found = [sum(v != "n" for v in scores[s][t][0].values()) for t in TOOLS]
        print(f"| **{label}** | " + " | ".join(f"{n} of {len(ROWS)}" for n in found) + " |")
    if times:
        print("| **Time to search the 3.5 GiB Ubuntu disk** | " + " | ".join(times.get(t, ("–",))[0] for t in TOOLS) + " |")
        fast = times["walletscan"][1]
        speeds = [f"{v:,.0f} MiB/s" + (f" ({fast / v:,.{0 if fast / v >= 10 else 1}f}x slower)" if t != "walletscan" else "")
                  for t, v in ((t, times[t][1]) for t in TOOLS if t in times)]
        print("| **Speed** | " + " | ".join(speeds) + " |")


def speed():
    """Print the speed table, return the time and speed of each tool for the detection table."""
    rounds = sorted(glob.glob(f"{W}/speed/*/"))
    if not rounds:
        return None
    def median(tool, field):
        vals = []
        for r in rounds:
            parts = read(f"{r}{tool}").split()
            if len(parts) >= 2:
                vals.append(float(parts[field]))
        return statistics.median(vals) if vals else None
    disk = os.path.getsize(f"{W}/ubuntu/disk.raw")
    files = nbytes = 0
    for root, _, names in os.walk(f"{W}/ubuntu/fs"):
        for n in names:
            p = os.path.join(root, n)
            if os.path.isfile(p) and not os.path.islink(p):
                files += 1
                nbytes += os.path.getsize(p)
    gib = lambda n: f"{n / 2**30:.1f} GiB"
    rows = [
        ("walletscan", "walletscan", f"raw disk, {gib(disk)}", disk),
        ("pywallet `--recover`", "pywallet", f"raw disk, {gib(disk)}", disk),
        ("keyhunter", "keyhunter", f"raw disk, {gib(disk)}", disk),
        ("walletfinder", "walletfinder", f"{files:,} files, {gib(nbytes)}", nbytes),
    ]
    out = ["| Tool | Reads | Time | Speed | Memory |", "|---|---|---|---|---|"]
    times = {}
    for label, tool, what, size in rows:
        t, mem = median(tool, 0), median(tool, 1)
        if t is None:
            continue
        out.append(f"| {label} | {what} | {t:.1f} s | {size / 2**20 / t:,.0f} MiB/s | {mem / 1024:,.0f} MiB |")
        times.setdefault(tool.split("-")[0], (f"{t:.1f} s", size / 2**20 / t))
    times["walletfinder"] = (times["walletfinder"][0] + f" ({gib(nbytes)} of files)", times["walletfinder"][1])
    a = median("walletscan-analyze", 0)
    out.append(f"\nwalletscan-analyze took {a:.1f} s on the hits. Median of {len(rounds)} runs.")
    return times, "\n".join(out)


times, table = speed() or ({}, "")
if os.path.exists(f"{W}/results"):
    detection(times)
print("\n" + table)
