# walletscan

> Find lost Bitcoin wallets, keys and seed phrases on old disks

[![CI](https://github.com/lukechilds/walletscan/actions/workflows/ci.yml/badge.svg)](https://github.com/lukechilds/walletscan/actions/workflows/ci.yml)

`walletscan` reads a disk, disk image or file byte by byte looking for anything that can spend Bitcoin: Bitcoin Core `wallet.dat` keys, Electrum, blockchain.info, MultiBit and Armory wallets, WIF private keys, Casascius mini keys, BIP38 keys, xprvs/zprvs and seed phrases.

It ignores the filesystem completely, so it also finds deleted files, fragments of files that have since been overwritten, stale copies left behind by editors and defragmenters, swap, crash dumps and browser caches. If a wallet was ever written to the disk and those sectors haven't been reused, `walletscan` will find it.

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

This is the test disk from [`test/make-image.py`](test/make-image.py): 48 MiB of random data with well known (and worthless) test keys planted in it, some of them in encrypted wallets. `passwords.txt` holds their passwords, `hunter2` to `hunter6`.

```
$ walletscan -p patterns/footprint.txt -o test-disk.tsv test-disk.img
Done: scanned 48.0 MiB in 0s, 26 hits

$ walletscan-analyze -P passwords.txt test-disk.tsv
26 hits analysed, 26 secrets written to walletscan-report/secrets.txt
Full report: walletscan-report/report.txt

[wif_uncompressed] address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm  at test-disk @ byte 1048581
[wif_compressed] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH  at test-disk @ byte 2097152
[zprv] extended private key at test-disk @ byte 11534342
[der] VERIFIED key, address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH  at test-disk @ byte 3145774
[key record] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH  at test-disk @ byte 3145728
[bip39] 12-word phrase at test-disk @ byte 10485760
[bip39] 12-word phrase at test-disk @ byte 33554403
[electrum_wallet] 2 hits, 2 distinct
    -> Electrum seed DECRYPTED with 'hunter5'
[blockchain_backup] 2 hits, 2 distinct
[electrum_keystore] 1 hits, 1 distinct
    -> Electrum xprv DECRYPTED with 'hunter5'
[electrum_encrypted] 2 hits, 2 distinct
[blockchain.info wallet backup] at test-disk @ byte 6291510
    -> DECRYPTED with 'hunter2'
    [blockchain.info key] address 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm
[blockchain.info wallet backup] at test-disk @ byte 8388608
    -> DECRYPTED with 'hunter3'
    [blockchain.info key] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
[openssl/MultiBit backup] at test-disk @ byte 9437184
    -> DECRYPTED with 'hunter4'
    [backup key] address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
[Electrum 2.8+ encrypted wallet] at test-disk @ byte 13631488
    -> DECRYPTED with 'hunter6'
    -> Electrum seed DECRYPTED with 'hunter6'
    -> Electrum xprv DECRYPTED with 'hunter6'
[blockchain_name] 1 hits: test-disk x1
[bci_address_url] 1 hits
[bitcoin_uri] 1 hits
```

`walletscan-report/` then contains:

- `report.txt` the full report, with no secrets in it, safe to share for help
- `secrets.txt` every private key, seed phrase and decrypted wallet with its address and location on disk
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

The test disk is a 64 MiB ext4 file system with one of each wallet and key type on it: real wallets from BTCRecover's test suite, two Bitcoin Core wallets with 100 keys each made with pywallet, and generated keys and seeds. Every tool is given the passwords. Then all the files are deleted and the tools run again. walletfinder only reads files, so it gets the files themselves.

✅ the key, seed or decrypted wallet is in the output, 🟡 found but not opened, or only some of its keys, ❌ missed.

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

- pywallet reads the bytes after each `key` record, but Berkeley DB stores a record's value before its key, so it gets each key from the next record and misses the last one on every page. When every encrypted key decrypts it also drops the unencrypted keys it found, so it's shown with its best result from runs with and without passwords.
- walletfinder finds wallet files for BTCRecover to crack, so it reports encrypted wallets without opening them and skips unencrypted Bitcoin Core wallets. It only reads files, so deleted files and raw disks are invisible to it. It checks a seed's checksum over the whole run of words, so the 12 word seed after "keep safe" fails.
- walletscan reads the zip with `extras/unpack-archives`, which needs the files, so the zip is the one thing it loses when they're deleted.

Speed is measured on the [Ubuntu 24.04 cloud image](https://cloud-images.ubuntu.com/releases/noble/release/) as a 3.5 GiB raw disk, read from the page cache in Docker on an M4 Max with 16 cores. The disk is written out in full, with no sparse holes for walletscan to skip, so every tool that reads it reads all 3.5 GiB. walletfinder gets the image's files instead, which hold 1.5 GiB, so compare speeds rather than times. Median of 3 runs:

| Tool | Reads | Time | Speed | Memory |
|---|---|---|---|---|
| walletscan | raw disk, 3.5 GiB | 0.2 s | 15,583 MiB/s | 67 MiB |
| pywallet `--recover` | raw disk, 3.5 GiB | 6.8 s | 529 MiB/s | 18 MiB |
| keyhunter | raw disk, 3.5 GiB | 0.7 s | 5,349 MiB/s | 28 MiB |
| walletfinder | 71,478 files, 1.5 GiB | 215.7 s | 7 MiB/s | 449 MiB |

keyhunter searches for one byte string, the start of an uncompressed Bitcoin Core key, and pywallet for three. walletscan looks for 41 wallet signatures 16 bytes at a time with SIMD instructions, and for base58 keys 64 bytes at a time. For UTF-16 keys, long base64 runs (encrypted backups with no markers) and runs of seed words it only needs to look at every 44th, 200th and 47th byte, because anything shorter can't be a key, a backup or a seed. It also skips the holes in sparse disk images, though this one has none. `walletscan-analyze` took 0.1 s on the hits. On a real disk the drive is the limit: one walletscan thread keeps up with drives up to about 1.5 GiB/s, and a hard drive reads at 100-200 MiB/s.

Run `bench/run.sh` to reproduce this. It needs Docker, takes about 15 minutes and downloads the tools at the commits tested and the 600 MB Ubuntu image. To check a change to walletscan, `bench/perf.sh [ref]` times it against another commit (main by default) on the Ubuntu disk, text, random bytes and `bench/make-fuzz.py`'s near misses, and checks both find exactly the same hits.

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

`secrets.txt` holds private keys. Keep it somewhere safe and move any coins you find to a new wallet.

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
