/*
 * walletscan - find Bitcoin wallets, private keys and seed phrases in raw bytes.
 *
 * Reads a disk, disk image, partition or file (only ever opened O_RDONLY) and
 * writes one TSV line per hit:  offset <TAB> type <TAB> payload
 *
 * Detectors:
 *   - binary/text signatures (Bitcoin Core wallet.dat records and DER private
 *     keys, Electrum, blockchain.info, MultiBit, Armory, ...) with context;
 *   - base58 runs that pass checksum validation: WIF private keys, Casascius
 *     mini keys, BIP38 keys and xprv/yprv/zprv keys, in ASCII and UTF-16LE;
 *   - long base64 runs: encrypted backups with no markers around them
 *     (blockchain.info v0 backups, Electrum 2.8+ wallet files);
 *   - runs of seed words (BIP39 / old Electrum, plus any -w lists), one per
 *     line or numbered too;
 *   - user patterns from -p files;
 *   - all of the above in Windows hibernation file remnants, which are
 *     compressed: each block is decompressed and its RAM scanned.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/sysmacros.h>
#endif
#ifdef __APPLE__
#include <sys/disk.h>
#endif

#include "wordlists.h"

#define VERSION  "0.1.0"
#define CHUNK    (4u << 20)    /* bytes each work item owns */
#define PRE      (1u << 10)    /* look-behind so runs crossing a chunk start are seen whole */
#define OVERLAP  (16u << 10)   /* look-ahead so hits near a chunk end are complete */
#define PROGRESS_SECS 15

typedef struct {
    uint64_t lo, hi;           /* readable bytes (within one range) */
    uint64_t own_lo, own_hi;   /* hits are reported only if they start here */
    uint64_t end;              /* end of the range this work item is in */
} work_t;

static int in_fd;
static work_t *work;
static size_t nwork;
static atomic_size_t next_work;
static atomic_uint_fast64_t bytes_done;
static uint64_t bytes_total;
static FILE *out;
static pthread_mutex_t out_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_uint_fast64_t nhits;
static atomic_int read_failed;   /* any read error: stop and exit non-zero */
static atomic_int workers_done;
static int min_seed_words = 12;

/*
 * pread that also works on raw devices (macOS /dev/rdisk*), which only read
 * whole sectors: if an unaligned read is refused, read the 4 KiB-aligned span
 * around it and copy out the part asked for.
 */
static ssize_t read_at(uint8_t *dst, size_t n, uint64_t off)
{
    ssize_t r = pread(in_fd, dst, n, (off_t)off);
    if (r >= 0 || errno != EINVAL) return r;
    uint64_t a = off & ~4095ull, b = (off + n + 4095) & ~4095ull;
    uint8_t *tmp = malloc(b - a);
    if (!tmp) return -1;
    r = pread(in_fd, tmp, b - a, (off_t)a);
    if (r > (ssize_t)(off - a)) {
        size_t got = (size_t)r - (off - a);
        memcpy(dst, tmp + (off - a), got < n ? got : n);
        r = (ssize_t)(got < n ? got : n);
    } else if (r >= 0) {
        r = 0;
    }
    free(tmp);
    return r;
}

/* ---- output ------------------------------------------------------------ */

/* Each thread collects its hits and writes them out when it finishes a chunk (or has OUT_MAX bytes of them). */
#define OUT_MAX (1u << 20)
static _Thread_local char *obuf;
static _Thread_local size_t olen, ocap;
static _Thread_local int in_ram;           /* scanning a decompressed hibernation block... */
static _Thread_local uint64_t ram_off;     /* ...which starts here on disk */
static _Thread_local uint64_t ram_hits;

static void out_flush(void)
{
    if (!olen) return;
    pthread_mutex_lock(&out_lock);
    fwrite(obuf, 1, olen, out);
    fflush(out);   /* never lose finished chunks' hits if the disk goes away */
    pthread_mutex_unlock(&out_lock);
    olen = 0;
}

static void emit(uint64_t off, const char *type, const char *payload)
{
    if (in_ram) {
        off = ram_off;
        ram_hits++;
    }
    size_t need = 24 + strlen(type) + strlen(payload);
    if (olen + need > ocap) obuf = realloc(obuf, ocap = (olen + need) * 2);
    olen += sprintf(obuf + olen, "%llu\t%s\t%s\n", (unsigned long long)off, type, payload);
    atomic_fetch_add(&nhits, 1);
    if (olen > OUT_MAX) out_flush();
}

/* Hex dump of buf[a, b). Caller frees. */
static char *hexdump(const uint8_t *buf, size_t a, size_t b)
{
    static const char hx[] = "0123456789abcdef";
    char *s = malloc((b - a) * 2 + 1), *p = s;
    for (size_t i = a; i < b; i++) {
        *p++ = hx[buf[i] >> 4];
        *p++ = hx[buf[i] & 15];
    }
    *p = 0;
    return s;
}

/* Printable rendering of buf[a, b): ASCII kept, everything else as \xNN. */
static char *textdump(const uint8_t *buf, size_t a, size_t b)
{
    char *s = malloc((b - a) * 4 + 1), *p = s;
    for (size_t i = a; i < b; i++) {
        uint8_t c = buf[i];
        if (c >= 0x20 && c < 0x7f && c != '\\') {
            *p++ = (char)c;
        } else {
            static const char hx[] = "0123456789abcdef";
            p[0] = '\\'; p[1] = 'x'; p[2] = hx[c >> 4]; p[3] = hx[c & 15];
            p += 4;
        }
    }
    *p = 0;
    return s;
}

/* ---- SHA-256 (FIPS 180-4), only used for checksums --------------------- */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, k;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; k = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = k + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out32[32])
{
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    uint8_t block[64];
    size_t i = 0;
    for (; i + 64 <= len; i += 64) sha256_block(h, data + i);
    size_t rem = len - i;
    memset(block, 0, 64);
    memcpy(block, data + i, rem);
    block[rem] = 0x80;
    if (rem >= 56) {
        sha256_block(h, block);
        memset(block, 0, 64);
    }
    uint64_t bits = (uint64_t)len * 8;
    for (int j = 0; j < 8; j++) block[63 - j] = (uint8_t)(bits >> (8 * j));
    sha256_block(h, block);
    for (int j = 0; j < 8; j++) {
        out32[4 * j] = h[j] >> 24;
        out32[4 * j + 1] = h[j] >> 16;
        out32[4 * j + 2] = h[j] >> 8;
        out32[4 * j + 3] = h[j];
    }
}

/* ---- signatures -------------------------------------------------------- */

enum { HEX, TEXT, XPRESS };   /* XPRESS: a hibernation block to decompress, not a hit */

typedef struct {
    const char *name;
    const char *pat;
    size_t len;
    size_t before, after;   /* context to capture around the match */
    int fmt;
} signature_t;

#define S(name, pat, before, after, fmt) { name, pat, sizeof(pat) - 1, before, after, fmt }

static const signature_t builtin_sigs[] = {
    /* Bitcoin Core / bitcoind wallet.dat (Berkeley DB). The DER private key
     * blobs are what actually hold unencrypted keys. */
    S("der_privkey_uncompressed", "\x30\x82\x01\x13\x02\x01\x01\x04\x20", 0, 279, HEX),
    S("der_privkey_compressed",   "\x30\x81\xd3\x02\x01\x01\x04\x20",     0, 214, HEX),
    S("bdb_key",        "\x03key\x41\x04",      64, 160, HEX),
    S("bdb_key",        "\x03key\x21\x02",      64, 160, HEX),
    S("bdb_key",        "\x03key\x21\x03",      64, 160, HEX),
    S("bdb_ckey",       "\x04" "ckey\x41\x04",  128, 192, HEX),
    S("bdb_ckey",       "\x04" "ckey\x21\x02",  128, 192, HEX),
    S("bdb_ckey",       "\x04" "ckey\x21\x03",  128, 192, HEX),
    S("bdb_mkey",       "\x04mkey",             512, 512, HEX),
    S("bdb_defaultkey", "\x0a" "defaultkey",    64, 128, HEX),
    S("bdb_name",       "\x04name\x22",         0, 48, TEXT),
    S("bdb_name",       "\x04name\x21",         0, 48, TEXT),
    S("bdb_pool",       "\x04pool",             0, 64, HEX),
    S("bitcoin_dumpwallet", "# Wallet dump created by Bitcoin", 0, 1024, TEXT),
    S("wallet_dat_name", "wallet.dat",          96, 96, TEXT),
    S("wallet_dat_name_u16", "w\0a\0l\0l\0e\0t\0.\0d\0a\0t\0", 128, 128, TEXT),

    /* Electrum 1.x (Python dict literal) and 2.x+ (JSON). */
    S("electrum_seed_version",     "seed_version",       256, 768, TEXT),
    S("electrum_master_pubkey",    "master_public_key",  256, 512, TEXT),
    S("electrum_master_privkeys",  "master_private_keys", 256, 1024, TEXT),
    S("electrum_use_encryption",   "use_encryption",     1024, 512, TEXT),
    S("electrum_imported",         "\"imported\"",       64, 2048, TEXT),
    S("electrum_keystore",         "\"keystore\"",       256, 1536, TEXT),
    S("electrum_encrypted_file",   "QklFMQ",             64, 256, TEXT),   /* base64("BIE1") */
    S("electrum_name",             "electrum",           96, 160, TEXT),
    S("electrum_name",             "Electrum",           96, 160, TEXT),

    /* blockchain.info / blockchain.com wallets and backups. */
    S("blockchain_name",           "blockchain.info",    128, 256, TEXT),
    S("blockchain_name_u16",       "b\0l\0o\0c\0k\0c\0h\0a\0i\0n\0.\0i\0n\0f\0o\0", 128, 256, TEXT),
    S("blockchain_sharedkey",      "sharedKey",          256, 768, TEXT),
    S("blockchain_double_enc",     "double_encryption",  256, 768, TEXT),
    S("blockchain_pbkdf2",         "pbkdf2_iterations",  512, 512, TEXT),
    S("json_priv",                 "\"priv\"",           128, 256, TEXT),
    S("json_payload",              "\"payload\"",        64, 512, TEXT),

    /* Other wallets. */
    S("multibit_wallet",  "org.bitcoin.production",       64, 256, HEX),
    S("multibit_keyfile", "# KEEP YOUR PRIVATE KEYS SAFE", 0, 1024, TEXT),
    S("openssl_salted",   "U2FsdGVkX1",                   0, 4096, TEXT),   /* base64("Salted__"): MultiBit .key backups */
    S("armory_wallet",    "\xba" "WALLET\x00",            0, 256, HEX),
    S("bitcoin_conf_rpc", "rpcpassword",                  128, 128, TEXT),
    S("privkey_word",     "privkey",                      128, 256, TEXT),
    S("mnemonic_word",    "mnemonic",                     128, 256, TEXT),
    S("seed_key_py",      "'seed'",                       128, 256, TEXT),
    S("seed_key_json",    "\"seed\"",                     128, 256, TEXT),
};
static signature_t *sigs;
static size_t nsigs;
static int patterns_only;   /* -P: only -p patterns, no key/seed detectors */

/*
 * Pattern files hold lines of "name<TAB>literal" (\xNN escapes allowed, lines
 * starting with # ignored). Each pattern is also searched for as UTF-16LE
 * under "<name>_u16".
 */
static void load_patterns(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); exit(1); }
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *tab = strchr(line, '\t');
        if (line[0] == '#' || !tab || !tab[1]) continue;
        *tab = 0;
        char *pat = malloc(strlen(tab + 1) + 1), *u16;
        size_t len = 0;
        for (char *p = tab + 1; *p; p++) {
            unsigned v;
            if (p[0] == '\\' && p[1] == 'x' && sscanf(p + 2, "%2x", &v) == 1) { pat[len++] = (char)v; p += 3; }
            else pat[len++] = *p;
        }
        u16 = malloc(len * 2);
        for (size_t i = 0; i < len; i++) { u16[2 * i] = pat[i]; u16[2 * i + 1] = 0; }
        char *u16name = malloc(strlen(line) + 5);
        sprintf(u16name, "%s_u16", line);
        sigs = realloc(sigs, (nsigs + 2) * sizeof(*sigs));
        sigs[nsigs++] = (signature_t){ strdup(line), pat, len, 200, 400, TEXT };
        sigs[nsigs++] = (signature_t){ u16name, u16, len * 2, 400, 800, TEXT };
    }
    fclose(f);
}

/*
 * All signatures are matched in a single pass: a bitmap of their first two
 * bytes rejects almost every position, the rest are compared against the
 * signatures starting with that byte. Cost doesn't grow with the pattern count.
 */
static uint8_t prefix2[65536 / 8];
static size_t *by_first[256], nby_first[256];
static uint16_t *by_first2[65536];   /* signatures by first two bytes (one-byte ones under every second byte) */
static uint16_t nby_first2[65536];

static void index_sigs(void)
{
    if (nsigs > 65535) { fprintf(stderr, "Error: too many patterns (max 65535)\n"); exit(1); }
    for (size_t k = 0; k < nsigs; k++) {
        const uint8_t *p = (const uint8_t *)sigs[k].pat;
        if (sigs[k].len == 0) continue;
        for (unsigned second = 0; second < 256; second++) {
            if (sigs[k].len > 1 && second != p[1]) continue;
            unsigned key = p[0] | second << 8;
            prefix2[key >> 3] |= 1 << (key & 7);
            by_first2[key] = realloc(by_first2[key], (nby_first2[key] + 1) * sizeof(uint16_t));
            by_first2[key][nby_first2[key]++] = (uint16_t)k;
        }
        by_first[p[0]] = realloc(by_first[p[0]], (nby_first[p[0]] + 1) * sizeof(size_t));
        by_first[p[0]][nby_first[p[0]]++] = k;
    }
}

static void xpress_found(uint64_t off);

/* Report every signature that starts at buf[i]. */
static void sig_check(const uint8_t *buf, size_t len, size_t i, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    uint64_t off = base + i;
    if (off < own_lo || off >= own_hi) return;
    unsigned key = buf[i] | (i + 1 < len ? buf[i + 1] : 0) << 8;
    for (size_t j = 0; j < nby_first2[key]; j++) {
        const signature_t *s = &sigs[by_first2[key][j]];
        if (s->len > len - i || memcmp(buf + i, s->pat, s->len)) continue;
        if (s->fmt == XPRESS) {
            if (!in_ram) xpress_found(off);
            continue;
        }
        size_t a = i > s->before ? i - s->before : 0;
        size_t b = i + s->len + s->after;
        if (b > len) b = len;
        char *d = s->fmt == HEX ? hexdump(buf, a, b) : textdump(buf, a, b);
        char *pl = malloc(strlen(d) + 32);
        sprintf(pl, "%zu\t%s", i - a, d);   /* match position within context */
        emit(off, s->name, pl);
        free(pl);
        free(d);
    }
}

static int prefix2_has(unsigned key)
{
    return prefix2[key >> 3] & (1 << (key & 7));
}

/* Byte-at-a-time: the first two bytes must be a signature's (or one byte, at the end). */
static void scan_sigs_scalar(const uint8_t *buf, size_t from, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    if (from >= len) return;
    for (size_t i = from; i + 1 < len; i++)
        if (__builtin_expect(prefix2_has(buf[i] | buf[i + 1] << 8), 0))
            sig_check(buf, len, i, base, own_lo, own_hi);
    if (prefix2_has(buf[len - 1])) sig_check(buf, len, len - 1, base, own_lo, own_hi);
}

/*
 * SIMD prefilter ("Teddy", from Hyperscan). Signatures go into 8 buckets, one
 * bit each, and for each of their first TEDDY_LEN bytes the bucket bit is set
 * in a 16-entry table for the byte's low nibble and one for its high nibble.
 * Looking both nibbles of 16 bytes up at once (pshufb / tbl) and ANDing the
 * results says, for 16 positions at a time, which buckets could start there.
 * Positions with any bit left are checked properly. A signature shorter than
 * TEDDY_LEN sets its bit for every byte past its end.
 */
#define TEDDY_LEN 4
static uint8_t teddy_lo[TEDDY_LEN][16], teddy_hi[TEDDY_LEN][16];

/* For the signatures and base58: 0 plain C, 1 16 bytes at a time (NEON, SSSE3), 2 32 bytes at a time
   (AVX2). WALLETSCAN_NO_SIMD=1 forces 0; the tests check both find the same hits. */
static int simd;

/* Rough share of each byte value on a disk, to keep buckets from matching common bytes. */
static double byte_weight(unsigned b)
{
    if (b == 0) return 64;
    if (b == 0xff || b == ' ' || b == '\n') return 8;
    if ((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) return 3;
    if (b >= 0x20 && b < 0x7f) return 1.5;
    return 1;
}

/* Roughly how often bucket `bit` would let a position through: lower is better. */
static double teddy_cost(uint8_t lo[TEDDY_LEN][16], uint8_t hi[TEDDY_LEN][16], uint8_t bit)
{
    double cost = 1;
    for (int k = 0; k < TEDDY_LEN; k++) {
        double w = 0;
        for (unsigned b = 0; b < 256; b++)
            if (lo[k][b & 15] & hi[k][b >> 4] & bit) w += byte_weight(b);
        cost *= w / 512;
    }
    return cost;
}

static int simd_available(void);

static void teddy_add(uint8_t lo[TEDDY_LEN][16], uint8_t hi[TEDDY_LEN][16], const signature_t *s, uint8_t bit)
{
    const uint8_t *p = (const uint8_t *)s->pat;
    for (size_t t = 0; t < TEDDY_LEN; t++)
        for (unsigned n = 0; n < 16; n++) {
            if (t >= s->len || (p[t] & 15) == n) lo[t][n] |= bit;
            if (t >= s->len || (p[t] >> 4) == n) hi[t][n] |= bit;
        }
}

static void teddy_init(void)
{
    if (!simd) return;
    /* Signatures with the same first byte share a bucket (sig_check looks them all up
       anyway). Each group goes where it adds the fewest false matches. */
    for (unsigned first = 0; first < 256; first++) {
        if (!nby_first[first]) continue;
        int best = 0;
        double best_cost = 0;
        for (int bucket = 0; bucket < 8; bucket++) {
            uint8_t lo[TEDDY_LEN][16], hi[TEDDY_LEN][16], bit = 1 << bucket;
            memcpy(lo, teddy_lo, sizeof(lo));
            memcpy(hi, teddy_hi, sizeof(hi));
            double before = teddy_cost(lo, hi, bit);
            for (size_t j = 0; j < nby_first[first]; j++) teddy_add(lo, hi, &sigs[by_first[first][j]], bit);
            double cost = teddy_cost(lo, hi, bit) - before;
            if (bucket == 0 || cost < best_cost) { best = bucket; best_cost = cost; }
        }
        for (size_t j = 0; j < nby_first[first]; j++) teddy_add(teddy_lo, teddy_hi, &sigs[by_first[first][j]], 1 << best);
    }
}

/* Check the candidate positions (non-zero bytes of m) of the 16 starting at buf[i]. */
static void teddy_hits(const uint8_t m[16], const uint8_t *buf, size_t len, size_t i, uint64_t base,
                       uint64_t own_lo, uint64_t own_hi)
{
    for (int j = 0; j < 16; j++)
        if (m[j]) sig_check(buf, len, i + j, base, own_lo, own_hi);
}

#if defined(__aarch64__)
#include <arm_neon.h>

#define SIMD_FN
static int simd_available(void) { return 1; }

static inline uint8x16_t teddy_step(const uint8_t *p, const uint8x16_t lo[TEDDY_LEN], const uint8x16_t hi[TEDDY_LEN])
{
    const uint8x16_t low = vdupq_n_u8(15);
    uint8x16_t r = vdupq_n_u8(0xff);
    for (int t = 0; t < TEDDY_LEN; t++) {
        uint8x16_t v = vld1q_u8(p + t);
        r = vandq_u8(r, vandq_u8(vqtbl1q_u8(lo[t], vandq_u8(v, low)), vqtbl1q_u8(hi[t], vshrq_n_u8(v, 4))));
    }
    return r;
}

static size_t scan_sigs_simd(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    uint8x16_t lo[TEDDY_LEN], hi[TEDDY_LEN];
    for (int t = 0; t < TEDDY_LEN; t++) { lo[t] = vld1q_u8(teddy_lo[t]); hi[t] = vld1q_u8(teddy_hi[t]); }
    size_t i = 0;
    for (; i + 64 + TEDDY_LEN - 1 <= len; i += 64) {
        uint8x16_t a = teddy_step(buf + i, lo, hi), b = teddy_step(buf + i + 16, lo, hi);
        uint8x16_t c = teddy_step(buf + i + 32, lo, hi), d = teddy_step(buf + i + 48, lo, hi);
        if (__builtin_expect(!vmaxvq_u8(vorrq_u8(vorrq_u8(a, b), vorrq_u8(c, d))), 1)) continue;
        uint8_t m[64];
        vst1q_u8(m, a); vst1q_u8(m + 16, b); vst1q_u8(m + 32, c); vst1q_u8(m + 48, d);
        for (int q = 0; q < 4; q++) teddy_hits(m + 16 * q, buf, len, i + 16 * q, base, own_lo, own_hi);
    }
    return i;
}

#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>

#define SIMD_FN __attribute__((target("ssse3")))
static int simd_available(void) { return __builtin_cpu_supports("avx2") ? 2 : __builtin_cpu_supports("ssse3"); }

__attribute__((target("avx2")))
static size_t scan_sigs_avx2(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    __m256i lo[TEDDY_LEN], hi[TEDDY_LEN];
    const __m256i low = _mm256_set1_epi8(15);
    for (int t = 0; t < TEDDY_LEN; t++) {
        lo[t] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)teddy_lo[t]));
        hi[t] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)teddy_hi[t]));
    }
    size_t i = 0;
    for (; i + 32 + TEDDY_LEN - 1 <= len; i += 32) {
        __m256i r = _mm256_set1_epi8(-1);
        for (int t = 0; t < TEDDY_LEN; t++) {
            __m256i v = _mm256_loadu_si256((const __m256i *)(buf + i + t));
            r = _mm256_and_si256(r, _mm256_and_si256(_mm256_shuffle_epi8(lo[t], _mm256_and_si256(v, low)),
                                    _mm256_shuffle_epi8(hi[t], _mm256_and_si256(_mm256_srli_epi16(v, 4), low))));
        }
        if (__builtin_expect(_mm256_testz_si256(r, r), 1)) continue;
        uint8_t m[32];
        _mm256_storeu_si256((__m256i *)m, r);
        teddy_hits(m, buf, len, i, base, own_lo, own_hi);
        teddy_hits(m + 16, buf, len, i + 16, base, own_lo, own_hi);
    }
    return i;
}

__attribute__((target("ssse3")))
static size_t scan_sigs_ssse3(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    __m128i lo[TEDDY_LEN], hi[TEDDY_LEN];
    const __m128i low = _mm_set1_epi8(15), zero = _mm_setzero_si128();
    for (int t = 0; t < TEDDY_LEN; t++) {
        lo[t] = _mm_loadu_si128((const __m128i *)teddy_lo[t]);
        hi[t] = _mm_loadu_si128((const __m128i *)teddy_hi[t]);
    }
    size_t i = 0;
    for (; i + 16 + TEDDY_LEN - 1 <= len; i += 16) {
        __m128i r = _mm_set1_epi8(-1);
        for (int t = 0; t < TEDDY_LEN; t++) {
            __m128i v = _mm_loadu_si128((const __m128i *)(buf + i + t));
            r = _mm_and_si128(r, _mm_and_si128(_mm_shuffle_epi8(lo[t], _mm_and_si128(v, low)),
                                 _mm_shuffle_epi8(hi[t], _mm_and_si128(_mm_srli_epi16(v, 4), low))));
        }
        if (__builtin_expect(_mm_movemask_epi8(_mm_cmpeq_epi8(r, zero)) == 0xffff, 1)) continue;
        uint8_t m[16];
        _mm_storeu_si128((__m128i *)m, r);
        teddy_hits(m, buf, len, i, base, own_lo, own_hi);
    }
    return i;
}

static size_t scan_sigs_simd(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    return simd == 2 ? scan_sigs_avx2(buf, len, base, own_lo, own_hi) : scan_sigs_ssse3(buf, len, base, own_lo, own_hi);
}

#else
#define SIMD_FN
static int simd_available(void) { return 0; }
static size_t scan_sigs_simd(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    (void)buf; (void)len; (void)base; (void)own_lo; (void)own_hi;
    return 0;
}
#endif

static void scan_sigs(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    size_t done = simd ? scan_sigs_simd(buf, len, base, own_lo, own_hi) : 0;
    scan_sigs_scalar(buf, done, len, base, own_lo, own_hi);
}

/* ---- base58 ------------------------------------------------------------ */

static int8_t b58v[256];
static uint8_t b58_lo[16], b58_hi[16];   /* c is base58 if b58_lo[c & 15] & b58_hi[c >> 4] */

static void b58_init(void)
{
    static const char a[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    memset(b58v, -1, sizeof(b58v));
    for (int i = 0; i < 58; i++) {
        uint8_t c = (uint8_t)a[i];
        b58v[c] = (int8_t)i;
        b58_lo[c & 15] |= 1 << (c >> 4);
    }
    for (int h = 0; h < 8; h++) b58_hi[h] = 1 << h;
}

/* Decode s[0..n) into exactly outlen big-endian bytes; 0 on overflow. */
static int b58dec(const char *s, int n, uint8_t *dst, int outlen)
{
    memset(dst, 0, outlen);
    for (int i = 0; i < n; i++) {
        unsigned carry = (unsigned)b58v[(uint8_t)s[i]];
        for (int j = outlen - 1; j >= 0; j--) {
            carry += 58u * dst[j];
            dst[j] = carry & 0xff;
            carry >>= 8;
        }
        if (carry) return 0;
    }
    return 1;
}

static int check4(const uint8_t *d, int n)  /* last 4 bytes = sha256d(rest)[0..4] */
{
    uint8_t h1[32], h2[32];
    sha256(d, n - 4, h1);
    sha256(h1, 32, h2);
    return memcmp(h2, d + n - 4, 4) == 0;
}

/* Classify a complete base58 run; NULL if it is not a valid secret. */
static const char *b58_classify(const char *s, int n)
{
    uint8_t d[96];
    if (n == 51 && s[0] == '5') {
        if (b58dec(s, n, d, 37) && d[0] == 0x80 && check4(d, 37)) return "wif_uncompressed";
    } else if (n == 52 && (s[0] == 'K' || s[0] == 'L')) {
        if (b58dec(s, n, d, 38) && d[0] == 0x80 && d[33] == 0x01 && check4(d, 38)) return "wif_compressed";
    } else if ((n == 22 || n == 26 || n == 30) && s[0] == 'S') {
        char t[32];
        uint8_t h[32];
        memcpy(t, s, n);
        t[n] = '?';
        sha256((uint8_t *)t, n + 1, h);
        if (h[0] == 0) return "casascius_minikey";
    } else if (n == 58 && s[0] == '6' && s[1] == 'P') {
        if (b58dec(s, n, d, 43) && d[0] == 0x01 && (d[1] == 0x42 || d[1] == 0x43) && check4(d, 43)) return "bip38";
    } else if (n == 111) {
        static const char *const ext[] = { "xprv", "yprv", "zprv", "Yprv", "Zprv" };
        for (int i = 0; i < 5; i++)
            if (!memcmp(s, ext[i], 4)) return b58dec(s, n, d, 82) && check4(d, 82) ? ext[i] : NULL;
    }
    return NULL;
}

static void b58_run_end(const char *run, int n, uint64_t off, uint64_t own_lo, uint64_t own_hi, int u16)
{
    if (off < own_lo || off >= own_hi) return;
    const char *t = b58_classify(run, n);
    if (!t) return;
    char name[48], pl[160];
    snprintf(name, sizeof(name), "%s%s", t, u16 ? "_u16" : "");
    snprintf(pl, sizeof(pl), "%.*s", n, run);
    emit(off, name, pl);
}

/*
 * ASCII: runs of base58 chars. UTF-16LE: runs of (base58 char, 0x00) pairs.
 *
 * The shortest secret is B58_MIN chars, so any run worth looking at covers one
 * of every B58_MIN'th byte (pair for UTF-16). Only those are looked at and
 * runs are grown out from there.
 */
#define B58_MIN 22

static int b58_wanted(size_t n)
{
    return n == 22 || n == 26 || n == 30 || n == 51 || n == 52 || n == 58 || n == 111;
}

/* The ASCII run through buf[p], reported if it's a secret's length; returns where it ends. */
static size_t b58_ascii_run(const uint8_t *buf, size_t len, size_t p, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    size_t s = p, e = p + 1;
    while (s > 0 && b58v[buf[s - 1]] >= 0) s--;
    while (e < len && b58v[buf[e]] >= 0) e++;
    if (b58_wanted(e - s)) b58_run_end((const char *)buf + s, (int)(e - s), base + s, own_lo, own_hi, 0);
    return e;
}

/*
 * ASCII runs with SIMD: a 64-bit mask says which of 64 bytes are base58, and
 * ANDing it with itself shifted (and with the next block's mask, for runs
 * that carry on into it) says where B58_MIN of them in a row start. Most
 * blocks have none; probing (below) costs a mispredicted branch whenever it
 * lands on a base58 byte, which on real disks is often.
 */
#if defined(__aarch64__)
#define B58_SIMD 1
static inline uint64_t b58_mask64(const uint8_t *p)
{
    static const uint8_t bitv[16] = { 1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128 };
    const uint8x16_t lo = vld1q_u8(b58_lo), hi = vld1q_u8(b58_hi), low = vdupq_n_u8(15), bits = vld1q_u8(bitv);
    uint8x16_t c[4];
    for (int q = 0; q < 4; q++) {   /* each base58 byte keeps its own bit of a byte... */
        uint8x16_t v = vld1q_u8(p + 16 * q);
        uint8x16_t t = vandq_u8(vqtbl1q_u8(lo, vandq_u8(v, low)), vqtbl1q_u8(hi, vshrq_n_u8(v, 4)));
        c[q] = vandq_u8(vtstq_u8(t, t), bits);
    }
    /* ...and adding neighbours three times packs 64 bytes into 64 bits */
    uint8x16_t m = vpaddq_u8(vpaddq_u8(c[0], c[1]), vpaddq_u8(c[2], c[3]));
    return vgetq_lane_u64(vreinterpretq_u64_u8(vpaddq_u8(m, m)), 0);
}
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define B58_SIMD 1
SIMD_FN static inline uint64_t b58_mask64(const uint8_t *p)
{
    const __m128i lo = _mm_loadu_si128((const __m128i *)b58_lo), hi = _mm_loadu_si128((const __m128i *)b58_hi);
    const __m128i low = _mm_set1_epi8(15), zero = _mm_setzero_si128();
    uint64_t m = 0;
    for (int q = 0; q < 4; q++) {
        __m128i v = _mm_loadu_si128((const __m128i *)(p + 16 * q));
        __m128i t = _mm_and_si128(_mm_shuffle_epi8(lo, _mm_and_si128(v, low)),
                                  _mm_shuffle_epi8(hi, _mm_and_si128(_mm_srli_epi16(v, 4), low)));
        m |= (uint64_t)(~_mm_movemask_epi8(_mm_cmpeq_epi8(t, zero)) & 0xffff) << (16 * q);
    }
    return m;
}
#endif

#ifdef B58_SIMD

/* The mask for buf[i, i + 64) where fewer than 64 bytes are left (zero past the end). */
static uint64_t b58_mask_tail(const uint8_t *buf, size_t i, size_t len)
{
    uint64_t m = 0;
    for (size_t k = i; k < len && k < i + 64; k++) m |= (uint64_t)(b58v[buf[k]] >= 0) << (k - i);
    return m;
}

SIMD_FN static void scan_b58_ascii_simd(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    _Static_assert(B58_MIN == 22, "the shifts below find 22 in a row");
    size_t done = 0;   /* runs before here are reported */
    uint64_t m = len >= 64 ? b58_mask64(buf) : b58_mask_tail(buf, 0, len);
    for (size_t i = 0; i < len; i += 64) {
        uint64_t n = i + 128 <= len ? b58_mask64(buf + i + 64) : b58_mask_tail(buf, i + 64, len);
        if (m) {
            unsigned __int128 v = (unsigned __int128)n << 64 | m;
            unsigned __int128 a = v & v >> 1, b = a & a >> 2, c = b & b >> 4, d = c & c >> 8;
            uint64_t starts = (uint64_t)(d & b >> 16 & a >> 20);   /* bit k: buf[i + k] starts 22 in a row */
            while (starts) {
                if (done > i) starts &= done - i >= 64 ? 0 : ~0ULL << (done - i);
                if (!starts) break;
                done = b58_ascii_run(buf, len, i + (size_t)__builtin_ctzll(starts), base, own_lo, own_hi) + 1;
            }
        }
        m = n;
    }
}
#endif

static void scan_b58(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
#ifdef B58_SIMD
    if (simd) {
        scan_b58_ascii_simd(buf, len, base, own_lo, own_hi);
    } else
#endif
    {
        for (size_t p = B58_MIN - 1; p < len; ) {
            if (b58v[buf[p]] < 0) { p += B58_MIN; continue; }
            p = b58_ascii_run(buf, len, p, base, own_lo, own_hi) + B58_MIN;
        }
    }
    for (size_t align = 0; align < 2; align++) {
        for (size_t p = align + 2 * (B58_MIN - 1); p + 1 < len; ) {
            if (buf[p + 1] != 0 || b58v[buf[p]] < 0) { p += 2 * B58_MIN; continue; }
            size_t s = p, e = p + 2;
            while (s >= 2 && buf[s - 1] == 0 && b58v[buf[s - 2]] >= 0) s -= 2;
            while (e + 1 < len && buf[e + 1] == 0 && b58v[buf[e]] >= 0) e += 2;
            size_t n = (e - s) / 2;
            if (b58_wanted(n)) {
                char run[128];
                for (size_t k = 0; k < n; k++) run[k] = (char)buf[s + 2 * k];
                b58_run_end(run, (int)n, base + s, own_lo, own_hi, 1);
            }
            p = e + 2 * B58_MIN;
        }
    }
}

/* ---- base64 ------------------------------------------------------------ */

#define B64_MIN    200          /* a one-key blockchain.info wallet is ~300 chars */
#define B64_MAX    (12u << 10)  /* longer runs are reported cut to this */
#define B64_BEFORE 128          /* context kept before the run, e.g. "payload": */
#define BIE1_MAX   (4u << 20)   /* Electrum 2.8+ wallet files are read whole, up to this */

static uint8_t b64ok[256];

static void b64_init(void)
{
    for (int c = 0; c < 256; c++)
        b64ok[c] = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
}

/*
 * Unbroken base64 runs of at least B64_MIN chars with the character mix of
 * random bytes: some '+' or '/' (hex, words and base58/62 tokens have none)
 * and a fair share of digits, capitals and small letters (identifiers glued
 * together in binaries don't). Line-wrapped base64 (PEM, MIME) never gets
 * this long, and data: URIs are skipped. JSON's escaped "\/" is kept as part
 * of the run.
 *
 * Any run that long covers one of every B64_MIN'th byte, so only those are
 * looked at and runs are grown out from there.
 */
/* Read on from off (up to end) while the base64 run continues. */
static size_t read_run_tail(uint64_t off, uint64_t end, uint8_t *dst, size_t cap)
{
    size_t n = 0;
    while (n < cap && off + n < end) {
        size_t want = cap - n < 65536 ? cap - n : 65536;
        if (want > end - off - n) want = end - off - n;
        ssize_t r = read_at(dst + n, want, off + n);
        if (r <= 0) break;
        for (ssize_t k = 0; k < r; k++)
            if (!b64ok[dst[n + k]] && dst[n + k] != '=' && dst[n + k] != '\\') return n + k;
        n += r;
    }
    return n;
}

static void scan_b64(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi, uint64_t end)
{
    int last = base + len >= end;
    for (size_t p = B64_MIN - 1; p < len; ) {
        if (!b64ok[buf[p]]) { p += B64_MIN; continue; }
        size_t s = p, i;
        while (s > 0 && (b64ok[buf[s - 1]] || (buf[s - 1] == '\\' && buf[s] == '/'))) s--;
        i = s;
        size_t special = 0, digit = 0, upper = 0, lower = 0;
        for (; i < len; i++) {
            uint8_t c = buf[i];
            if (!b64ok[c] && !(c == '\\' && i + 1 < len && buf[i + 1] == '/')) break;
            if (c == '\\') c = buf[++i];
            special += c == '+' || c == '/';
            digit += c >= '0' && c <= '9';
            upper += c >= 'A' && c <= 'Z';
            lower += c >= 'a' && c <= 'z';
        }
        size_t e = i;
        while (e < len && e - i < 2 && buf[e] == '=') e++;
        p = i + B64_MIN;
        uint64_t off = base + s;
        size_t n = special + digit + upper + lower;   /* random: 3%, 16%, 41%, 41% */
        if (n < B64_MIN || !special || digit * 12 < n || upper * 4 < n || lower * 4 < n) continue;
        if (off < own_lo || off >= own_hi) continue;
        if (i == len && !last && e - s < B64_MAX) continue;   /* cut by the look-ahead: can't tell */
        if (s >= 7 && !memcmp(buf + s - 7, "base64,", 7)) continue;
        size_t a = s > B64_BEFORE ? s - B64_BEFORE : 0;
        int bie1 = !memcmp(buf + s, "QklFMQ", 6);   /* base64("BIE1"): keep it all */
        size_t b = e - s > B64_MAX && !bie1 ? s + B64_MAX : e;
        char *d;
        if (bie1 && i == len && !last) {
            uint8_t *whole = malloc(len - a + BIE1_MAX);
            memcpy(whole, buf + a, len - a);
            size_t more = read_run_tail(base + len, end, whole + len - a, BIE1_MAX);
            d = textdump(whole, 0, len - a + more);
            free(whole);
        } else {
            d = textdump(buf, a, b);
        }
        char *pl = malloc(strlen(d) + 32);
        sprintf(pl, "%zu\t%s", s - a, d);
        emit(off, "base64_blob", pl);
        free(pl);
        free(d);
    }
}

/* ---- seed words -------------------------------------------------------- */

#define WSET_SIZE 32768
#define WORD_MAX  16
static char wset[WSET_SIZE][WORD_MAX];
static size_t nwords;

static uint32_t whash(const char *w, int n)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < n; i++) h = (h ^ (uint8_t)w[i]) * 16777619u;
    return h;
}

static int wset_has(const char *w, int n)
{
    uint32_t h = whash(w, n) & (WSET_SIZE - 1);
    while (wset[h][0]) {
        if (strlen(wset[h]) == (size_t)n && !memcmp(wset[h], w, n)) return 1;
        h = (h + 1) & (WSET_SIZE - 1);
    }
    return 0;
}

static void wset_add(const char *w, int n)
{
    if (wset_has(w, n)) return;
    if (nwords >= WSET_SIZE / 2) { fprintf(stderr, "Error: too many seed words (max %d)\n", WSET_SIZE / 2); exit(1); }
    uint32_t h = whash(w, n) & (WSET_SIZE - 1);
    while (wset[h][0]) h = (h + 1) & (WSET_SIZE - 1);
    memcpy(wset[h], w, n);
    wset[h][n] = 0;
    nwords++;
}

/* Add every lowercase a-z word (one per line) from a newline separated list. */
static void add_words(const char *text, const char *src)
{
    while (*text) {
        int n = (int)strcspn(text, "\r\n");
        int ok = n > 0 && n < WORD_MAX;
        for (int i = 0; ok && i < n; i++) ok = text[i] >= 'a' && text[i] <= 'z';
        if (ok) wset_add(text, n);
        else if (n > 0) fprintf(stderr, "Warning: skipping word \"%.*s\" from %s (only a-z words are supported)\n", n, text, src);
        text += n;
        text += strspn(text, "\r\n");
    }
}

static void load_words(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    rewind(f);
    char *text = calloc(size + 1, 1);
    if (fread(text, 1, size, f) != (size_t)size) { perror(path); exit(1); }
    fclose(f);
    add_words(text, path);
    free(text);
}

/*
 * What may sit between two seed words: spaces, line breaks, commas and list
 * numbering ("1. palm\n2. crash", "1) palm  2) crash"), but no letters. It
 * must include a space or line break, so "border-left-color" isn't a run.
 */
#define SEP_MAX 12

static int sep_char(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == '.' || c == ')' ||
           c == ':' || c == '-' || c == '#' || (c >= '0' && c <= '9');
}

/* Length of the separator at buf[i] if a word follows it, else 0. */
static size_t sep_len(const uint8_t *buf, size_t i, size_t len)
{
    size_t j = i, lines = 0, space = 0;
    for (; j < len && j - i < SEP_MAX && sep_char(buf[j]); j++) {
        lines += buf[j] == '\n';
        space |= buf[j] == ' ' || buf[j] == '\t' || buf[j] == '\n';
    }
    if (!space || j >= len || lines > 2 || buf[j] < 'a' || buf[j] > 'z') return 0;
    return j - i;
}

/* Bit k: p[k] is a-z, for 64 bytes. */
#if defined(__aarch64__)
static inline uint64_t lower_mask64(const uint8_t *p)
{
    static const uint8_t bitv[16] = { 1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128 };
    const uint8x16_t bits = vld1q_u8(bitv), a = vdupq_n_u8('a'), z = vdupq_n_u8('z');
    uint8x16_t c[4];
    for (int q = 0; q < 4; q++) {
        uint8x16_t v = vld1q_u8(p + 16 * q);
        c[q] = vandq_u8(vandq_u8(vcgeq_u8(v, a), vcleq_u8(v, z)), bits);
    }
    uint8x16_t m = vpaddq_u8(vpaddq_u8(c[0], c[1]), vpaddq_u8(c[2], c[3]));
    return vgetq_lane_u64(vreinterpretq_u64_u8(vpaddq_u8(m, m)), 0);
}
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
static inline uint64_t lower_mask64(const uint8_t *p)   /* SSE2, always there on x86-64 */
{
    const __m128i a = _mm_set1_epi8('a'), span = _mm_set1_epi8('z' - 'a');
    uint64_t m = 0;
    for (int q = 0; q < 4; q++) {
        __m128i t = _mm_sub_epi8(_mm_loadu_si128((const __m128i *)(p + 16 * q)), a);
        m |= (uint64_t)(_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_min_epu8(t, span), t)) & 0xffff) << (16 * q);
    }
    return m;
}
#else
static inline uint64_t lower_mask64(const uint8_t *p)
{
    uint64_t m = 0;
    for (int k = 0; k < 64; k++) m |= (uint64_t)(p[k] >= 'a' && p[k] <= 'z') << k;
    return m;
}
#endif

static inline uint64_t lower_mask_at(const uint8_t *buf, size_t b, size_t len)
{
    if (b + 64 <= len) return lower_mask64(buf + b);
    uint64_t m = 0;
    for (size_t k = b; k < len && k < b + 64; k++) m |= (uint64_t)(buf[k] >= 'a' && buf[k] <= 'z') << (k - b);
    return m;
}

/* Runs of >= min_seed_words list words, with separators as above, in buf[from, to]. */
static void scan_seed_span(const uint8_t *buf, size_t from, size_t to, size_t len, uint64_t base,
                           uint64_t own_lo, uint64_t own_hi)
{
    size_t run_start = 0, run_end = 0, sep, i = from, mb = (size_t)-1;
    uint64_t m = 0;
    int count = 0;
    for (;;) {
        /* the next word: first a-z at or after i, then the first non a-z after that */
        size_t ws = i;
        for (;;) {
            if (ws > to) goto done;
            size_t b = ws & ~(size_t)63;
            if (b != mb) { mb = b; m = lower_mask_at(buf, b, len); }
            uint64_t x = m >> (ws - b);
            if (x) { ws += (size_t)__builtin_ctzll(x); break; }
            ws = b + 64;
        }
        if (ws > to) break;
        size_t i2 = ws;
        for (;;) {
            size_t b = i2 & ~(size_t)63;
            if (b != mb) { mb = b; m = lower_mask_at(buf, b, len); }
            uint64_t x = ~m >> (i2 - b);   /* zero: letters to the end of the block */
            if (x) { i2 += (size_t)__builtin_ctzll(x); break; }
            i2 = b + 64;
        }
        size_t wstart = ws;
        int wlen = (int)(i2 - ws);
        i = i2;
        uint8_t c = i < len ? buf[i] : 0;
        {
            int clean_left = wstart == 0 || !((buf[wstart - 1] >= 'A' && buf[wstart - 1] <= 'Z') ||
                                              (buf[wstart - 1] >= '0' && buf[wstart - 1] <= '9'));
            int clean_right = !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'));
            if (wlen < WORD_MAX && clean_left && clean_right && wset_has((const char *)buf + wstart, wlen)) {
                if (count == 0) run_start = wstart;
                count++;
                run_end = i;
                if ((sep = sep_len(buf, i, len))) {
                    i += sep;
                    continue;
                }
            }
        }
        if (count >= min_seed_words) {
            /* include the first word's number ("1. ") so a list can be put in order */
            size_t a = run_start;
            while (a > 0 && run_start - a < 6 && sep_char(buf[a - 1]) && buf[a - 1] != '\n') a--;
            while (a < run_start && (buf[a] < '0' || buf[a] > '9')) a++;
            size_t one = a + (buf[a] == '0');   /* "1" or "01", on its own */
            uint8_t prev = a ? buf[a - 1] | 32 : ' ';   /* not part of a longer number or word */
            int alone = !((prev >= '0' && prev <= '9') || (prev >= 'a' && prev <= 'z'));
            if (a == run_start || !alone || buf[one] != '1' || (buf[one + 1] >= '0' && buf[one + 1] <= '9'))
                a = run_start;
            uint64_t off = base + a;
            if (off >= own_lo && off < own_hi && run_end - a < 4096) {
                char *d = textdump(buf, a, run_end);
                char name[32];
                snprintf(name, sizeof(name), "seed_words_%d", count);
                emit(off, name, d);
                free(d);
            }
        }
        count = 0;
        i++;
    }
done:
    ;
}

/*
 * A seed run is made only of a-z and separator chars and is at least
 * seed_span_min bytes long, so it covers one of every seed_span_min'th byte.
 * Only those are looked at; around each one that could be part of a run, the
 * whole stretch of a-z and separator chars is scanned. The char either side
 * of a stretch ends any run, so this finds exactly what scanning every byte
 * does.
 */
static size_t seed_span_min;
static uint8_t seed_char[256];

static void seeds_init(void)
{
    size_t shortest = WORD_MAX;
    for (size_t h = 0; h < WSET_SIZE; h++)
        if (wset[h][0] && strlen(wset[h]) < shortest) shortest = strlen(wset[h]);
    seed_span_min = (size_t)min_seed_words * shortest + (size_t)(min_seed_words - 1);
    for (int c = 0; c < 256; c++) seed_char[c] = (c >= 'a' && c <= 'z') || sep_char((uint8_t)c);
}

static void scan_seeds(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi)
{
    size_t step = seed_span_min;
    for (size_t p = step - 1; p < len; ) {
        if (!seed_char[buf[p]]) { p += step; continue; }
        size_t s = p, e = p + 1;
        while (s > 0 && seed_char[buf[s - 1]]) s--;
        while (e < len && seed_char[buf[e]]) e++;
        if (e - s >= step) scan_seed_span(buf, s, e, len, base, own_lo, own_hi);
        p = e + step;
    }
}

/* ---- hibernation files ------------------------------------------------- */

/*
 * Windows XP - 7 compress RAM into hiberfil.sys as Xpress blocks: the magic
 * below, a 32 byte header (byte 8 = pages - 1, bytes 9..11 = compressed size)
 * then up to 16 pages of plain LZ77 Xpress (MS-XCA 2.4.4). Old hibernation
 * files leave thousands of them in free space, and a wallet open at the time
 * is in there but invisible until decompressed. Each block found is
 * decompressed and its RAM scanned like any other data, with its hits
 * reported at the block's offset (and a hiberfil_block line saying so).
 */
#define PAGE      4096u
#define XPRESS_IN (32 + 16 * PAGE)   /* header and compressed data read for a block */
static const signature_t xpress_sig = { "hiber_xpress", "\x81\x81xpress", 8, 0, 0, XPRESS };
static atomic_uint_fast64_t hiber_blocks, hiber_bytes;
static _Thread_local uint64_t *xpress_offs;   /* blocks found in the current chunk */
static _Thread_local size_t nxpress, cxpress;
static _Thread_local uint8_t *xpress_in, *xpress_ram;

static void xpress_found(uint64_t off)
{
    if (nxpress == cxpress) xpress_offs = realloc(xpress_offs, (cxpress = cxpress * 2 + 16) * sizeof(*xpress_offs));
    xpress_offs[nxpress++] = off;
}

static unsigned rd16(const uint8_t *p) { return p[0] | p[1] << 8; }
static uint32_t rd32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

/* Plain LZ77 Xpress of src[0, n) into dst, up to cap bytes. Stops at the end of the input; -1 if it isn't valid. */
static ssize_t xpress_decompress(const uint8_t *src, size_t n, uint8_t *dst, size_t cap)
{
    size_t ip = 0, op = 0, half = 0;
    uint32_t flags = 0;
    int nflags = 0;
    while (op < cap) {
        if (nflags == 0) {
            if (ip + 4 > n) break;
            flags = rd32(src + ip);
            ip += 4;
            nflags = 32;
        }
        if (!(flags >> --nflags & 1)) {   /* a literal byte */
            if (ip >= n) break;
            dst[op++] = src[ip++];
            continue;
        }
        if (ip + 2 > n) break;
        size_t match = rd16(src + ip), length = match & 7, offset = (match >> 3) + 1;
        ip += 2;
        if (length == 7) {   /* longer: a nibble (two matches share a byte), then a byte, then 16 or 32 bits */
            if (half == 0) {
                if (ip >= n) break;
                length = src[ip] & 15;
                half = ip++;
            } else {
                length = src[half] >> 4;
                half = 0;
            }
            if (length == 15) {
                if (ip >= n) break;
                length = src[ip++];
                if (length == 255) {
                    if (ip + 2 > n) break;
                    length = rd16(src + ip);
                    ip += 2;
                    if (length == 0) {
                        if (ip + 4 > n) break;
                        length = rd32(src + ip);
                        ip += 4;
                    }
                    if (length < 15 + 7) return -1;
                    length -= 15 + 7;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        if (offset > op) return -1;   /* before the start of the output */
        for (size_t k = 0; k < length && op < cap; k++, op++) dst[op] = dst[op - offset];
    }
    return (ssize_t)op;
}

static void scan_all(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi, uint64_t end);

/* Decompress the blocks found in a chunk (buf holds the input from lo) and scan their RAM. */
static void scan_xpress_blocks(const uint8_t *buf, size_t len, uint64_t lo)
{
    if (!nxpress) return;
    if (!xpress_ram) {
        xpress_in = malloc(XPRESS_IN);
        xpress_ram = malloc(256 * PAGE);
    }
    uint8_t *in = xpress_in, *ram = xpress_ram;
    for (size_t b = 0; b < nxpress; b++) {
        uint64_t off = xpress_offs[b];
        const uint8_t *blk;
        size_t got;
        if (off - lo + XPRESS_IN <= len) {
            blk = buf + (off - lo);
            got = XPRESS_IN;
        } else {   /* runs past the chunk */
            ssize_t r = read_at(in, XPRESS_IN, off);
            if (r < 32) continue;
            blk = in;
            got = (size_t)r;
        }
        size_t pages = blk[8] + 1u, want = pages * PAGE;
        size_t size = (((size_t)blk[11] << 24 | (size_t)blk[10] << 16 | (size_t)blk[9] << 8) >> 10) + 1;
        size = (size + 7) & ~(size_t)7;
        size_t avail = got - 32 < size ? got - 32 : size;
        ssize_t n;
        if (size == want) {   /* stored uncompressed */
            memcpy(ram, blk + 32, avail);
            n = (ssize_t)avail;
        } else {
            n = xpress_decompress(blk + 32, avail, ram, want);
        }
        if (n < 0) continue;   /* the magic appearing inside some program, not a real block */
        atomic_fetch_add(&hiber_blocks, 1);
        atomic_fetch_add(&hiber_bytes, (uint64_t)n);
        in_ram = 1;
        ram_off = off;
        ram_hits = 0;
        scan_all(ram, (size_t)n, 0, 0, UINT64_MAX, (uint64_t)n);
        in_ram = 0;
        if (ram_hits) {
            char pl[64];
            snprintf(pl, sizeof(pl), "%zu pages, %zd bytes of RAM, %llu hits", pages, n, (unsigned long long)ram_hits);
            emit(off, "hiberfil_block", pl);
        }
    }
    nxpress = 0;
}

/* ---- driver ------------------------------------------------------------ */

/* Every detector over buf, which starts at base; hits are reported if they start in [own_lo, own_hi). */
static void scan_all(const uint8_t *buf, size_t len, uint64_t base, uint64_t own_lo, uint64_t own_hi, uint64_t end)
{
    scan_sigs(buf, len, base, own_lo, own_hi);
    if (!patterns_only) {
        scan_b58(buf, len, base, own_lo, own_hi);
        scan_b64(buf, len, base, own_lo, own_hi, end);
        scan_seeds(buf, len, base, own_lo, own_hi);
    }
}

static void *worker(void *arg)
{
    (void)arg;
    uint8_t *buf = malloc(PRE + CHUNK + OVERLAP);
    for (;;) {
        size_t w = atomic_fetch_add(&next_work, 1);
        if (w >= nwork || atomic_load(&read_failed)) break;
        work_t *it = &work[w];
        size_t want = it->hi - it->lo, got = 0;
        while (got < want) {
            ssize_t r = read_at(buf + got, want - got, it->lo + got);
            if (r <= 0) {
                fprintf(stderr, "Error: read failed at byte %llu, stopping\n", (unsigned long long)(it->lo + got));
                atomic_store(&read_failed, 1);
                break;
            }
            got += r;
        }
        if (atomic_load(&read_failed)) break;
        scan_all(buf, got, it->lo, it->own_lo, it->own_hi, it->end);
        scan_xpress_blocks(buf, got, it->lo);
        out_flush();
        atomic_fetch_add(&bytes_done, it->own_hi - it->own_lo);
    }
    out_flush();
    free(buf);
    free(obuf);
    free(xpress_offs);
    free(xpress_in);
    free(xpress_ram);
    atomic_fetch_add(&workers_done, 1);
    return NULL;
}

/* Size of a regular file or block/character device, 0 if unknown. */
static uint64_t input_size(int fd)
{
    struct stat st;
    if (fstat(fd, &st) < 0) return 0;
    if (S_ISREG(st.st_mode)) return (uint64_t)st.st_size;
#ifdef BLKGETSIZE64
    uint64_t bytes;
    if (ioctl(fd, BLKGETSIZE64, &bytes) == 0) return bytes;
#endif
#ifdef DKIOCGETBLOCKCOUNT
    uint64_t count;
    uint32_t bsize;
    if (ioctl(fd, DKIOCGETBLOCKCOUNT, &count) == 0 && ioctl(fd, DKIOCGETBLOCKSIZE, &bsize) == 0)
        return count * bsize;
#endif
    off_t end = lseek(fd, 0, SEEK_END);
    return end > 0 ? (uint64_t)end : 0;
}

/*
 * Whether the input is a spinning disk (Linux only; the kernel's guess, which
 * also says yes for most virtual disks). Threads reading different parts of it
 * at once make it seek, and one thread keeps up with any spinning disk.
 */
static int is_rotational(int fd)
{
#ifdef __linux__
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISBLK(st.st_mode)) return 0;
    char path[96];
    for (int part = 0; part < 2; part++) {   /* a partition's flag is on its disk */
        snprintf(path, sizeof(path), "/sys/dev/block/%u:%u/%squeue/rotational", major(st.st_rdev),
                 minor(st.st_rdev), part ? "../" : "");
        FILE *f = fopen(path, "r");
        if (!f) continue;
        int c = fgetc(f);
        fclose(f);
        return c == '1';
    }
#endif
    (void)fd;
    return 0;
}

static void add_range(uint64_t a, uint64_t b)
{
    static size_t cap;
    if (b <= a) return;
    bytes_total += b - a;
    for (uint64_t s = a; s < b; s += CHUNK) {
        uint64_t e = s + CHUNK < b ? s + CHUNK : b;
        if (nwork == cap) work = realloc(work, (cap = cap ? cap * 2 : 1024) * sizeof(*work));
        work[nwork++] = (work_t){
            .lo = s - a >= PRE ? s - PRE : a,
            .hi = e + OVERLAP < b ? e + OVERLAP : b,
            .own_lo = s, .own_hi = e,
            .end = b,
        };
    }
}

/*
 * A sparse file's holes read as zeros, which hold no hits, so only its data
 * is scanned, padded by HOLE_PAD on each side so hits near a hole keep the
 * same context. Returns 0 (scan everything) if the file has no holes, the
 * filesystem can't say, or a pattern is all zero bytes.
 */
#define HOLE_PAD (64u << 10)

static int add_data_ranges(int fd, uint64_t size)
{
#ifdef SEEK_DATA
    for (size_t k = 0; k < nsigs; k++) {
        size_t z = 0;
        while (z < sigs[k].len && !sigs[k].pat[z]) z++;
        if (z == sigs[k].len) return 0;
    }
    off_t d = lseek(fd, 0, SEEK_DATA), h;
    if (d < 0 || (h = lseek(fd, d, SEEK_HOLE)) < 0 || (d == 0 && (uint64_t)h >= size)) return 0;
    uint64_t a = 0, b = 0;
    int have = 0;
    while (d >= 0 && (uint64_t)d < size && (h = lseek(fd, d, SEEK_HOLE)) > d) {
        uint64_t na = (uint64_t)d > HOLE_PAD ? (uint64_t)d - HOLE_PAD : 0;
        uint64_t nb = (uint64_t)h + HOLE_PAD < size ? (uint64_t)h + HOLE_PAD : size;
        if (have && na <= b) {
            b = nb > b ? nb : b;
        } else {
            if (have) add_range(a, b);
            a = na, b = nb, have = 1;
        }
        d = lseek(fd, h, SEEK_DATA);
    }
    if (have) add_range(a, b);
    return 1;
#else
    (void)fd; (void)size;
    return 0;
#endif
}

static void show_help(void)
{
    printf("walletscan " VERSION "\n"
           "\n"
           "Usage: walletscan [options] <input>\n"
           "\n"
           "Scans a disk, disk image, partition or file byte by byte for Bitcoin wallets,\n"
           "private keys and seed phrases. The input is only ever opened read-only.\n"
           "\n"
           "Options:\n"
           "  -o   Write hits to a file instead of stdout\n"
           "  -j   Number of scan threads [number of CPUs, 1 for spinning disks]\n"
           "  -r   Only scan the byte ranges listed in a file (\"start end\" per line)\n"
           "  -p   Also search for the patterns in a file (can be repeated)\n"
           "  -P   Only search for -p patterns, disable the built-in detectors\n"
           "  -w   Extra seed word list, one word per line (can be repeated)\n"
           "  -m   Minimum words in a row to report as a seed phrase [12]\n"
           "  -q   Don't print progress\n"
           "  -h   Display this help and exit\n"
           "\n"
           "Examples:\n"
           "  $ walletscan -o hits.tsv /dev/sdb\n"
           "  $ walletscan -o hits.tsv old-laptop.img\n"
           "  $ walletscan -j 1 -p patterns/footprint.txt -o hits.tsv /dev/disk4\n"
           "  $ walletscan -P -p patterns/hiberfil.txt -o hiberfil.tsv disk.img\n");
}

/* "12.3 GiB", "456.7 MiB", ... */
static const char *human(uint64_t bytes, char *buf)
{
    static const char *units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    double v = (double)bytes;
    int u = 0;
    while (v >= 1024 && u < 4) { v /= 1024; u++; }
    sprintf(buf, u ? "%.1f %s" : "%.0f %s", v, units[u]);
    return buf;
}

static double elapsed(const struct timespec *t0)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) + (t.tv_nsec - t0->tv_nsec) / 1e9;
}

int main(int argc, char **argv)
{
    const char *out_path = NULL, *ranges_path = NULL;
    const char **pattern_files = calloc(argc, sizeof(char *));
    const char **word_files = calloc(argc, sizeof(char *));
    int npattern_files = 0, nword_files = 0, quiet = 0, threads_set = 0, opt;
    long nthreads = sysconf(_SC_NPROCESSORS_ONLN);

    while ((opt = getopt(argc, argv, "ho:j:r:p:Pw:m:q")) != -1) {
        switch (opt) {
        case 'o': out_path = optarg; break;
        case 'j': nthreads = atol(optarg); threads_set = 1; break;
        case 'r': ranges_path = optarg; break;
        case 'p': pattern_files[npattern_files++] = optarg; break;
        case 'P': patterns_only = 1; break;
        case 'w': word_files[nword_files++] = optarg; break;
        case 'm': min_seed_words = atoi(optarg); break;
        case 'q': quiet = 1; break;
        case 'h': show_help(); return 0;
        default: show_help(); return 2;
        }
    }
    if (optind != argc - 1) {
        show_help();
        return 2;
    }
    const char *input = argv[optind];
    if (nthreads < 1) nthreads = 1;
    if (min_seed_words < 2) min_seed_words = 2;
    if (patterns_only && !npattern_files) {
        fprintf(stderr, "Error: -P needs at least one -p pattern file\n");
        return 2;
    }

    simd = getenv("WALLETSCAN_NO_SIMD") ? 0 : simd_available();
    b58_init();
    b64_init();
    add_words(wordlist_bip39_english, "built-in BIP39 list");
    add_words(wordlist_electrum_old, "built-in old Electrum list");
    for (int i = 0; i < nword_files; i++) load_words(word_files[i]);
    seeds_init();
    if (!patterns_only) {
        nsigs = sizeof(builtin_sigs) / sizeof(builtin_sigs[0]);
        sigs = malloc(sizeof(builtin_sigs));
        memcpy(sigs, builtin_sigs, sizeof(builtin_sigs));
    }
    for (int i = 0; i < npattern_files; i++) load_patterns(pattern_files[i]);
    sigs = realloc(sigs, (nsigs + 1) * sizeof(*sigs));
    sigs[nsigs++] = xpress_sig;   /* hibernation blocks are always decompressed and scanned */
    index_sigs();
    teddy_init();

    in_fd = open(input, O_RDONLY);
    if (in_fd < 0) { perror(input); return 1; }
#ifdef __APPLE__
    /* macOS reads /dev/diskN through its buffer cache, slowly, and very slowly from several threads
       at once; /dev/rdiskN is the same disk without it. */
    struct stat dst;
    if (!strncmp(input, "/dev/disk", 9) && fstat(in_fd, &dst) == 0 && S_ISBLK(dst.st_mode)) {
        char raw[256];
        snprintf(raw, sizeof(raw), "/dev/r%s", input + 5);
        int rfd = open(raw, O_RDONLY);
        if (rfd >= 0) {
            close(in_fd);
            in_fd = rfd;
            if (!quiet) fprintf(stderr, "Reading %s through %s, which is faster\n", input, raw);
        } else if (!threads_set) {
            nthreads = 1;
        }
    }
#endif
    if (!threads_set && nthreads > 1 && is_rotational(in_fd)) {
        nthreads = 1;
        if (!quiet) fprintf(stderr, "Spinning disk: reading it front to back with one thread (-j to change)\n");
    }

    if (ranges_path) {
        FILE *rf = fopen(ranges_path, "r");
        if (!rf) { perror(ranges_path); return 1; }
        unsigned long long a, b;
        while (fscanf(rf, "%llu %llu", &a, &b) == 2) add_range(a, b);
        fclose(rf);
    } else {
        uint64_t size = input_size(in_fd);
        if (!size) {
            fprintf(stderr, "Error: can't tell how big %s is, pass its byte ranges with -r\n", input);
            return 1;
        }
        if (!add_data_ranges(in_fd, size)) add_range(0, size);
        else if (!quiet && bytes_total < size) {
            char a[32], b[32];
            fprintf(stderr, "Sparse file: scanning its %s of data, skipping %s of holes\n", human(bytes_total, a),
                    human(size - bytes_total, b));
        }
    }

    out = out_path ? fopen(out_path, "w") : stdout;
    if (!out) { perror(out_path); return 1; }
    setvbuf(out, NULL, _IOFBF, 1 << 20);

    pthread_t *th = calloc(nthreads, sizeof(*th));
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (long i = 0; i < nthreads; i++) pthread_create(&th[i], NULL, worker, NULL);

    for (int tick = 1; atomic_load(&workers_done) < nthreads; tick++) {
        usleep(100000);
        if (quiet || tick % (PROGRESS_SECS * 10)) continue;
        double secs = elapsed(&t0);
        uint64_t d = atomic_load(&bytes_done);
        char a[32], b[32];
        fprintf(stderr, "%6.0fs  %10s / %s  %5.1f%%  %6.0f MiB/s  %llu hits\n", secs, human(d, a),
                human(bytes_total, b), 100.0 * d / bytes_total, d / 1048576.0 / secs,
                (unsigned long long)atomic_load(&nhits));
    }
    for (long i = 0; i < nthreads; i++) pthread_join(th[i], NULL);
    if (out != stdout) fclose(out);
    else fflush(out);
    if (!quiet) {
        char a[32];
        fprintf(stderr, "Done: scanned %s in %.0fs, %llu hits\n", human(bytes_total, a),
                elapsed(&t0), (unsigned long long)atomic_load(&nhits));
        if (atomic_load(&hiber_blocks))
            fprintf(stderr, "Including %s of RAM from %llu hibernation file blocks\n", human(atomic_load(&hiber_bytes), a),
                    (unsigned long long)atomic_load(&hiber_blocks));
    }
    if (atomic_load(&read_failed)) {
        fprintf(stderr, "Error: scan incomplete, stopped after a read error\n");
        return 3;
    }
    return 0;
}
