# walletscan

> Find lost Bitcoin wallets, keys and seed phrases on old disks

[![CI](https://github.com/lukechilds/walletscan/actions/workflows/ci.yml/badge.svg)](https://github.com/lukechilds/walletscan/actions/workflows/ci.yml)

`walletscan` reads a disk, disk image or file byte by byte looking for anything that can spend Bitcoin: Bitcoin Core `wallet.dat` keys, Electrum, blockchain.info, MultiBit and Armory wallets, WIF private keys, Casascius mini keys, BIP38 keys, xprvs/zprvs and seed phrases.

It ignores the filesystem completely, so it also finds deleted files, fragments of files that have since been overwritten, stale copies left behind by editors and defragmenters, swap, crash dumps and browser caches. Windows hibernation files hold compressed RAM, so it decompresses them and scans that too, which can turn up a wallet that was open in a browser. If a wallet was ever written to the disk and those sectors haven't been reused, `walletscan` will find it.

Raw scans are noisy, random data matches wallet signatures all the time. `walletscan-analyze` separates the real thing from the noise by validating every hit cryptographically. Private keys must be valid secp256k1 keys and match the public key stored next to them, seed phrases must pass their checksum and wallet records must parse. Encrypted wallets are tried against any passwords you give it.

Even if no keys survived, the hits tell you where to look next. Addresses you looked up on block explorers, blockchain.info wallet IDs, exchanges and wallet software you used are all reported.

The scanner is a single dependency free C file. Inputs are only ever opened read-only, hits are flushed to disk as soon as they're found and a read error stops the scan with a non-zero exit code instead of silently skipping data.

## Usage

```
$ walletscan -h
walletscan 0.1.0

Usage: walletscan [options] <input>

Scans a disk, disk image, partition or file byte by byte for Bitcoin wallets,
private keys and seed phrases. The input is only ever opened read-only.

Options:
  -o   Write hits to a file instead of stdout
  -j   Number of scan threads [number of CPUs, 1 for spinning disks]
  -r   Only scan the byte ranges listed in a file ("start end" per line)
  -p   Also search for the patterns in a file (can be repeated)
  -P   Only search for -p patterns, disable the built-in detectors
  -w   Extra seed word list, one word per line (can be repeated)
  -m   Minimum words in a row to report as a seed phrase [12]
  -q   Don't print progress
  -h   Display this help and exit

Examples:
  $ walletscan -o hits.tsv /dev/sdb
  $ walletscan -o hits.tsv old-laptop.img
  $ walletscan -j 1 -p patterns/footprint.txt -o hits.tsv /dev/disk4
  $ walletscan -P -p patterns/hiberfil.txt -o hiberfil.tsv disk.img
```

```
$ walletscan-analyze -h
walletscan-analyze 0.1.0

Usage: walletscan-analyze [options] <hits.tsv>...

Validates walletscan hits and writes a report of everything that could
control Bitcoin. Secrets go to a separate secrets.txt (mode 600).

Options:
  -o   Output directory [walletscan-report]
  -p   Try this password on encrypted wallets (can be repeated)
  -P   Try every password in a file, one per line
  -h   Display this help and exit

Examples:
  $ walletscan-analyze hits.tsv
  $ walletscan-analyze -o report -p hunter2 -p Hunter2 laptop.tsv desktop.tsv
  $ walletscan-analyze -P passwords.txt hits.tsv
```

## Example

This is the test disk from [`test/make-image.py`](test/make-image.py): 48 MiB of random data with well known (and worthless) test keys planted in it, some of them in encrypted wallets or compressed hibernation file blocks. `passwords.txt` holds their passwords, `hunter2` to `hunter8`.

```
$ walletscan -p patterns/footprint.txt -o test-disk.tsv test-disk.img
Done: scanned 48.0 MiB in 0s, 35 hits
Including 12.0 KiB of RAM from 2 hibernation file blocks

$ walletscan-analyze -P passwords.txt test-disk.tsv
33 hits analysed, 33 secrets written to walletscan-report/secrets.txt
Full report: walletscan-report/report.txt

[wif_uncompressed] address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm  at test-disk @ byte 1048581
[wif_compressed] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH  at test-disk @ byte 2097152
[zprv] extended private key at test-disk @ byte 11534342
[wif_compressed] address 1JtK9CQw1syfWj1WtFMWomrYdV3W2tWBF9  at test-disk @ byte 46137144 (hibernation file RAM)
[der] VERIFIED key, address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH  at test-disk @ byte 3145774
[key record] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH  at test-disk @ byte 3145728
[ckey record, encrypted] address 1cMh228HTCiwS8ZsaakH8A8wze1JR5ZsP  at test-disk @ byte 16777356
[ckey record, encrypted] address 1CUNEBjYrCn2y1SdiUMohaKUi4wpP326Lb  at test-disk @ byte 17825932
[mkey] encrypted master key, 1000 iterations, at test-disk @ byte 16777216
    -> DECRYPTED
[mkey] encrypted master key, 1000 iterations, at test-disk @ byte 17825792
    -> DECRYPTED
    [ckey decrypted] address 1cMh228HTCiwS8ZsaakH8A8wze1JR5ZsP
    [ckey decrypted] address 1CUNEBjYrCn2y1SdiUMohaKUi4wpP326Lb
[bip39] 12-word phrase at test-disk @ byte 10485760
[bip39] 12-word phrase at test-disk @ byte 33554403
[electrum_wallet] 2 hits, 2 distinct
    -> Electrum seed DECRYPTED
[blockchain_backup] 2 hits, 2 distinct
[electrum_keystore] 1 hits, 1 distinct
    -> Electrum xprv DECRYPTED
[electrum_encrypted] 2 hits, 2 distinct
[blockchain_wallet_json] 1 hits, 1 distinct
[blockchain.info wallet backup] at test-disk @ byte 6291510
    -> DECRYPTED
    [blockchain.info key] address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm
[blockchain.info wallet backup] at test-disk @ byte 8388608
    -> DECRYPTED
    [blockchain.info key] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
[openssl/MultiBit backup] at test-disk @ byte 9437184
    -> DECRYPTED
    [backup key] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
[Electrum 2.8+ encrypted wallet] at test-disk @ byte 13631488
    -> DECRYPTED
    -> Electrum seed DECRYPTED
    -> Electrum xprv DECRYPTED
[blockchain_name] 1 hits: test-disk x1
[bitcoin_conf_rpc] 1 hits: test-disk x1
[bci_address_url] 1 hits
[bitcoin_uri] 1 hits
```

`walletscan-report/` then contains:

- `report.txt` the full report, with the keys, seeds and passwords left out (it still lists your addresses and quotes text from the disk, so keep it private too)
- `secrets.txt` every private key, seed phrase, password and decrypted wallet with its address and location on disk
- `summary.json` counts per category and every address found

Raw hits are TSV, one per line: byte offset, hit type and the match with surrounding context (hex for binary records, escaped text otherwise).

```
3145728	bdb_key	64	b2dbee8652a0737035b83ed312491e3f1fffd7338c94d22076eda6fed5824be7…
```

## What it finds

| | |
|---|---|
| **Bitcoin Core** | `wallet.dat` key, ckey, mkey, defaultkey, pool and address book records. Unencrypted DER private keys are checked against their public key. Encrypted wallets are tried against the passwords and decrypted if one matches. `dumpwallet` exports. |
| **Electrum** | 1.x to 4.x wallet files (seed version, master keys, keystores, imported keys) and 2.8+ encrypted wallet files. Encrypted seeds, xprvs and keys, and encrypted files, are tried against the passwords. |
| **blockchain.info** | Wallet JSON, `sharedKey`/`guid`, and encrypted backups of every version from 2011 on, including the early ones that are bare base64 with nothing around them. Backups are tried against the passwords, then second passwords, and their keys, xprvs and HD seeds are listed. |
| **Other wallets** | MultiBit `.key` backups (encrypted and not), MultiBit `.wallet` files, Armory wallets, `bitcoin.conf` RPC passwords. Other OpenSSL encrypted text (`U2FsdGVkX1…`) is tried against the passwords too. |
| **Private keys** | WIF (compressed and uncompressed), Casascius mini keys, BIP38 encrypted keys and xprv/yprv/zprv keys, all checksum validated, in ASCII and UTF-16 (Windows apps and browser memory). |
| **Seed phrases** | Runs of BIP39 or old Electrum words, on one line, one per line or as a numbered list (put back in order, even from two columns). Reported if they pass the BIP39 checksum, are an Electrum 2+ seed or a 12 word old Electrum seed. Add other lists with `-w`. |
| **Your patterns** | Anything in a `-p` pattern file, see below. |

## Comparison

walletscan compared with the most popular open source tools for finding lost Bitcoin wallets: [pywallet](https://github.com/jackjack-jj/pywallet) `--recover`, [keyhunter](https://github.com/pierce403/keyhunter) and [BTCRecover](https://github.com/3rdIteration/btcrecover)'s `walletfinder.py`.

Each tool searches a 64 MiB disk with one of each wallet and key type on it, given the passwords, then the same disk after all the files are deleted. walletfinder only reads files, so it gets the files instead. Speed is measured on the 3.5 GiB [Ubuntu 24.04 cloud image](https://cloud-images.ubuntu.com/releases/noble/release/) on an M4 Max.

- ✅ the key, seed or decrypted wallet is in the output
- 🟡 found but not opened, or only some of its keys
- ❌ missed

| Test file | walletscan | pywallet | keyhunter | walletfinder |
|---|---|---|---|---|
| Bitcoin Core wallet, unencrypted, uncompressed keys (2010) | ✅ 100/100 | 🟡 94/100 | ✅ 100/100 | ❌ |
| Bitcoin Core wallet, unencrypted, compressed keys (2012) | ✅ 100/100 | 🟡 92/100 | ❌ | ❌ |
| Bitcoin Core wallet, encrypted | ✅ 201 keys | ✅ 201 keys | ❌ | 🟡 |
| Electrum 1.x wallet | ✅ | ❌ | ❌ | 🟡 |
| Electrum 2.7 wallet | ✅ | ❌ | ❌ | 🟡 |
| Electrum 4 wallet | ✅ | ❌ | ❌ | ✅ |
| blockchain.info wallet backup (2012) | ✅ | ❌ | ❌ | 🟡 |
| blockchain.info wallet backup, with second password | ✅ | ❌ | ❌ | 🟡 |
| MultiBit private key backup | ✅ | ❌ | ❌ | 🟡 |
| BIP39 seed (12 words) in a text file | ✅ | ❌ | ❌ | ❌ |
| BIP39 seed (24 words) as a numbered list | ✅ | ❌ | ❌ | ✅ |
| WIF private key | ✅ | ❌ | ❌ | ✅ |
| WIF private key in a UTF-16 text file | ✅ | ❌ | ❌ | ❌ |
| WIF private key inside a zip file | ✅ | ❌ | ❌ | ❌ |
| BIP38 encrypted private key | ✅ | ❌ | ❌ | ✅ |
| BIP32 extended private key (xprv) | ✅ | ❌ | ❌ | ✅ |
| **Found** | 16 of 16 | 3 of 16 | 1 of 16 | 11 of 16 |
| **Found after the files are deleted** | 15 of 16 | 3 of 16 | 1 of 16 | 0 of 16 |
| **Time to search the 3.5 GiB Ubuntu disk** | 0.2 s | 6.8 s | 0.7 s | 215.7 s (1.5 GiB of files) |
| **Speed** | 15,583 MiB/s | 529 MiB/s (29x slower) | 5,349 MiB/s (2.9x slower) | 7 MiB/s (2,131x slower) |

Run `bench/run.sh` to reproduce this (needs Docker, about 15 minutes).

## Patterns

Pattern files add your own search strings. Each line is a name, a tab and the text to find (`\xNN` escapes for raw bytes). Every pattern is searched for in ASCII and UTF-16 (reported as `<name>_u16`). Lines starting with `#` are ignored.

```
exchange	mtgox
exchange	Mt.Gox
my_address	1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm
```

Adding patterns costs very little: the scanner matches all of them in a single pass. `walletscan-analyze` lists every pattern hit with context and pulls out any checksum valid Bitcoin addresses and blockchain.info wallet IDs it finds around them.

These are included in [`patterns/`](patterns):

- `footprint.txt` block explorer and web wallet URLs, `bitcoin:` URIs, exchanges, wallet software, vanitygen output. Answers "where did my coins go?" when the keys are gone.
- `web-wallet.txt` web wallet structures in RAM, for memory dumps and carved hibernation files.
- `hiberfil.txt` Windows hibernation file remnants, use with `-P` and `carve-hiberfil`.

## Extras

Two helpers in [`extras/`](extras) for data a raw scan can't read.

### unpack-archives

Keys inside a zip, an encrypted 7z or a backup tarball are compressed, so they're invisible to a raw scan. `unpack-archives` walks a folder (e.g. a disk image mounted read-only), unpacks every archive and document recursively into one blob and keeps an index so hits can be traced back to the file they came from.

```
$ unpack-archives -p hunter2 old-laptop
Done: 3 archives, 5.5 KiB read, 39.9 KiB unpacked to unpacked/blob.bin, 0 still locked (see notes.txt)

$ walletscan -o unpacked.tsv unpacked/blob.bin
Done: scanned 39.9 KiB in 0s, 2 hits

$ cut -f1,2 unpacked.tsv
128	wif_compressed
0	seed_words_12

$ unpack-archives -l 128
old-laptop/Documents/backup.zip :: keys/paper-wallet.txt	(byte 13 of 66)

$ unpack-archives -l 0
old-laptop/Desktop/seed.7z :: seed.txt	(byte 0 of 94)
```

Handles zip, rar, 7z, tar, gz, bz2, xz, Office/OpenDocument files and PDF streams. rar and 7z need `7z` or `unar`.

### carve-hiberfil

Windows XP to 7 compress RAM into `hiberfil.sys` when hibernating. Old hibernation files leave thousands of compressed blocks of RAM in free space, which can include a wallet that was open (and decrypted) in a browser at the time. `carve-hiberfil` decompresses them so they can be scanned.

```
$ walletscan -P -p patterns/hiberfil.txt -o hiberfil.tsv test-disk.img
Done: scanned 48.0 MiB in 0s, 1 hits

$ carve-hiberfil -o ram.bin test-disk.img hiberfil.tsv
Done: 1 blocks decompressed, 0 unusable, 4.0 KiB of RAM written to ram.bin

$ walletscan -p patterns/web-wallet.txt -p patterns/footprint.txt -o ram.tsv ram.bin
Done: scanned 4.0 KiB in 0s, 2 hits
```

On a real disk expect thousands of blocks and hundreds of MiB of RAM. Some "blocks" are the signature appearing inside a program, they fail to decompress and are counted as unusable. Windows 8 and later use a different hibernation format that isn't supported.

## Tips

- **Image failing disks first.** Don't hammer a dying disk with scans, copy it once with [`ddrescue`](https://www.gnu.org/software/ddrescue/) and scan the image.
- **Scan the whole disk**, not a partition. Old partitions, unpartitioned space and other operating systems' swap all hold data.
- **Use `-j 1` for spinning disks and external drives.** Parallel reads make spinning disks seek constantly, and some USB/Thunderbolt enclosures don't cope well with many outstanding reads. One thread reads faster than any spinning disk, and on Linux walletscan uses one by itself when the kernel says the disk spins. On SSDs and local images the default of one thread per CPU is fastest.
- **Virtual disk images** (qcow2, vmdk, vdi) can be exposed read-only on Linux with `qemu-nbd --read-only --connect /dev/nbd0 disk.qcow2`. To skip the unallocated parts of a sparse image, pass its allocated ranges with `-r`:

  ```shell
  qemu-img map --output=json disk.qcow2 | jq -r '.[] | select(.data) | "\(.start) \(.start + .length)"' > ranges
  walletscan -r ranges -o hits.tsv /dev/nbd0
  ```

- **On macOS** walletscan reads `/dev/disk4` through the raw device, `/dev/rdisk4`, which is much faster (macOS's buffered disk devices are slow, and slower still from several threads). `diskutil list` shows which disk is which.
- **Look up the addresses.** If `walletscan-analyze` lists addresses but no keys, check them on a block explorer. Their history shows whether they still hold anything and where the coins went: other wallets you control, or exchange deposit addresses.

## Security

`secrets.txt` holds private keys, and so do the scan's hits file and anything the extras unpack. Keep them somewhere safe and move any coins you find to a new wallet.

Only scan disks you own or have permission to examine.

## Installation

### macOS / Linux

```shell
git clone https://github.com/lukechilds/walletscan.git
cd walletscan
make
make test
sudo make install
```

The scanner needs a C compiler and nothing else. `walletscan-analyze` and the extras need Python 3 and `pycryptodome` (`pip install pycryptodome`). Installed pattern files live in `/usr/local/share/walletscan/patterns`.

### Docker

```shell
docker build -t walletscan .
docker run --rm -v "$PWD:/out" --device /dev/sdb:/dev/sdb:r walletscan -o /out/sdb.tsv /dev/sdb
docker run --rm -v "$PWD:/out" --entrypoint walletscan-analyze walletscan -o /out/report /out/sdb.tsv
```

## License

MIT © Luke Childs
