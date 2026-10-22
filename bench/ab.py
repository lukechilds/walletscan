#!/usr/bin/env python3
"""Time two walletscan builds against each other, without Docker.

Usage: bench/ab.py <walletscan A> <walletscan B> <file>...

Runs A and B in turn on each file, single-threaded and with every CPU, ROUNDS
times each (default 5), from the page cache, and prints the fastest run of
each: on a busy machine the slower ones mostly measure the other work. Checks
both report exactly the same hits. ENV_B adds environment variables for B only,
e.g. ENV_B=WALLETSCAN_NO_SIMD=1 to compare against the plain C code."""
import os, resource, subprocess, sys, tempfile, time

a, b, files = sys.argv[1], sys.argv[2], sys.argv[3:]
rounds = int(os.environ.get("ROUNDS", 5))
env_b = dict(os.environ, **dict(kv.split("=", 1) for kv in os.environ.get("ENV_B", "").split() if kv))
tmp = tempfile.mkdtemp()


def run(binary, path, threads, out, env):
    args = [binary, "-q", "-o", out] + (["-j", "1"] if threads == 1 else []) + [path]
    r0, t0 = resource.getrusage(resource.RUSAGE_CHILDREN), time.perf_counter()
    subprocess.run(args, check=True, env=env)
    wall, r1 = time.perf_counter() - t0, resource.getrusage(resource.RUSAGE_CHILDREN)
    return wall, (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)


def hits(path):
    with open(path, "rb") as f:
        return sorted(f.read().split(b"\n"))


print("| File | Threads | A | B | Speed-up | CPU A | CPU B |")
print("|---|---|---|---|---|---|---|")
for path in files:
    subprocess.run(["cat", path], stdout=subprocess.DEVNULL)
    for threads in (1, 0):
        res = {"a": [], "b": []}
        for r in range(rounds):
            for v in ("ab" if r % 2 == 0 else "ba"):
                binary, env = (a, os.environ) if v == "a" else (b, env_b)
                res[v].append(run(binary, path, threads, f"{tmp}/{v}.tsv", env))
        same = hits(f"{tmp}/a.tsv") == hits(f"{tmp}/b.tsv")
        wa, wb = min(x[0] for x in res["a"]), min(x[0] for x in res["b"])
        ca, cb = min(x[1] for x in res["a"]), min(x[1] for x in res["b"])
        print(f"| {os.path.basename(path)} | {threads or 'all'} | {wa:.2f} s | {wb:.2f} s | {wa / wb:.2f}x "
              f"| {ca:.1f} s | {cb:.1f} s |{'' if same else ' **HITS DIFFER**'}", flush=True)
