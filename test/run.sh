#!/usr/bin/env bash
#
# End-to-end test: plant known (worthless) test keys in a random disk image,
# scan it, analyse the hits and check everything was found and decrypted.
set -euo pipefail

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
expect_not() {
  local file=$1 text=$2
  if grep -qF -- "$text" "$tmp/$file"; then
    echo "FAIL  $text (in $file)"
    failures=$((failures + 1))
  else
    echo "ok    not: $text"
  fi
}
expect() {
  local file=$1 text=$2
  if grep -qF -- "$text" "$tmp/$file"; then
    echo "ok    $text"
  else
    echo "FAIL  $text (not in $file)"
    failures=$((failures + 1))
  fi
}

python3 test/make-image.py "$tmp/disk.img" "$tmp/archives"

# Full scan with the footprint patterns, two threads.
./walletscan -q -j 2 -p patterns/footprint.txt -o "$tmp/disk.tsv" "$tmp/disk.img"
./walletscan-analyze -o "$tmp/report" -p wrong -p hunter2 -p hunter3 -p hunter4 -p hunter5 -p hunter6 -p hunter7 -p hunter8 "$tmp/disk.tsv" >/dev/null
expect report/report.txt "[wif_uncompressed] address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
expect disk.tsv "wif_compressed_u16	KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
expect report/report.txt "[wif_compressed] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
expect report/report.txt "[der] VERIFIED key, address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
expect report/report.txt "[key record] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
expect report/report.txt "[bip39] 12-word phrase at disk @ byte 33554403"
expect report/report.txt "[electrum_wallet]"
expect report/report.txt "-> DECRYPTED"
expect report/secrets.txt "password='hunter2'"
expect report/report.txt "[blockchain.info key] address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
expect report/report.txt "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm  (disk)"
expect report/report.txt "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4  (disk)"
expect report/report.txt "[bci_address_url]"
expect report/secrets.txt "jelly better achieve collect unaware mountain thought cargo oxygen act hood bridge"
expect report/secrets.txt "der_privkey	KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
expect report/secrets.txt "password='hunter3'"
expect report/report.txt "[blockchain.info key] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
expect report/report.txt "[backup key] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
expect_not report/report.txt "at disk @ byte 14680065"
expect_not report/report.txt "at disk @ byte 15728646"
expect report/report.txt "checksum-valid windows were repeated words or English sentences"
expect report/secrets.txt "seed_bip39_unlikely	pause pause pause"
expect report/secrets.txt "legal winner thank year wave sausage worth useful legal winner thank yellow"
expect report/report.txt "[zprv] extended private key at disk @ byte 11534342"
expect report/report.txt "-> Electrum xprv DECRYPTED"
expect report/report.txt "-> Electrum seed DECRYPTED"
expect report/report.txt "[Electrum 2.8+ encrypted wallet] at disk @ byte 13631488"
expect report/secrets.txt "password='hunter6'"
expect report/secrets.txt "ckey_decrypted	KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4	1cMh228HTCiwS8ZsaakH8A8wze1JR5ZsP"
expect report/secrets.txt "ckey_decrypted	KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S	1CUNEBjYrCn2y1SdiUMohaKUi4wpP326Lb"
expect report/secrets.txt "rpcpassword=hunter9"
# report.txt holds no passwords: decrypted ones and bitcoin.conf's go in secrets.txt
expect_not report/report.txt "hunter"

# Single thread, a byte range, and patterns only (no built-in detectors).
echo "1048576 2097152" >"$tmp/ranges"
./walletscan -q -j 1 -r "$tmp/ranges" -o "$tmp/range.tsv" "$tmp/disk.img"
expect range.tsv "wif_uncompressed	5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"
if grep -q wif_compressed "$tmp/range.tsv"; then
  echo "FAIL  -r scanned outside its range"; failures=$((failures + 1))
fi

# Hibernation file remnants are decompressed and their RAM scanned, with hits at the block's offset.
expect disk.tsv "41943040	blockchain_sharedkey"
expect disk.tsv "41943040	hiberfil_block	1 pages, 4096 bytes of RAM"
expect report/report.txt "at disk @ byte 41943040 (hibernation file RAM)"
expect disk.tsv "46137144	wif_compressed	KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU75NBY2dKG"
expect disk.tsv "46137144	hiberfil_block	2 pages, 8192 bytes of RAM"
./walletscan -q -P -p patterns/web-wallet.txt -o "$tmp/ram.tsv" "$tmp/disk.img"
expect ram.tsv '41943040	web_wallet	1	{"sharedKey":"55555555-6666-7777-8888-999999999999"}'

# Keys inside archives.
extras/unpack-archives -o "$tmp/unpacked" "$tmp/archives" >/dev/null
./walletscan -q -o "$tmp/unpacked.tsv" "$tmp/unpacked/blob.bin"
expect unpacked.tsv "wif_compressed	KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
offset=$(awk -F'\t' '$2 == "wif_compressed" {print $1; exit}' "$tmp/unpacked.tsv")
extras/unpack-archives -o "$tmp/unpacked" -l "${offset:-0}" >"$tmp/lookup.txt" || true
expect lookup.txt "backup.zip :: keys/paper-wallet.txt"

# The SIMD signature search must find exactly what the plain one does.
python3 bench/make-fuzz.py "$tmp/fuzz.bin" wordlists/bip39-english.txt 16777216
./walletscan -q -p patterns/footprint.txt -o "$tmp/simd.tsv" "$tmp/fuzz.bin"
WALLETSCAN_NO_SIMD=1 ./walletscan -q -p patterns/footprint.txt -o "$tmp/plain.tsv" "$tmp/fuzz.bin"
if [ -s "$tmp/simd.tsv" ] && cmp -s <(sort "$tmp/simd.tsv") <(sort "$tmp/plain.tsv"); then
  echo "ok    SIMD and plain signature search agree ($(wc -l < "$tmp/simd.tsv") hits)"
else
  echo "FAIL  SIMD and plain signature search disagree"; failures=$((failures + 1))
fi

# Holes in a sparse file are skipped, with the same hits as reading every byte.
python3 - "$tmp/fuzz.bin" "$tmp/sparse.bin" <<'PY'
import random, sys
r, src = random.Random(1), open(sys.argv[1], "rb").read()
with open(sys.argv[2], "wb") as f:
    for i in range(40):
        f.seek(f.tell() + r.choice([1, 70000, 1 << 20]))
        a = r.randrange(len(src))
        f.write(src[a:a + r.choice([100, 5000, 70000])])
    f.truncate(f.tell() + (1 << 20))
PY
cat "$tmp/sparse.bin" >"$tmp/dense.bin"
./walletscan -q -o "$tmp/sparse.tsv" "$tmp/sparse.bin"
./walletscan -q -o "$tmp/dense.tsv" "$tmp/dense.bin"
if [ -s "$tmp/sparse.tsv" ] && cmp -s <(sort "$tmp/sparse.tsv") <(sort "$tmp/dense.tsv"); then
  echo "ok    sparse file scanned the same as a dense copy ($(wc -l < "$tmp/sparse.tsv") hits)"
else
  echo "FAIL  sparse file scanned differently from a dense copy"; failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
  echo "$failures checks failed"
  exit 1
fi
echo "All checks passed"
