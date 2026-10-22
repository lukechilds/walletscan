#!/bin/sh
# A/B speed test: the working tree against a git ref (default main).
#
# Usage: bench/perf.sh [ref]
#
# Runs both builds in turn on each corpus, single-threaded and with every CPU,
# from the page cache, and checks they report exactly the same hits. Needs the
# Ubuntu disk from "bench/run.sh speed" in the walletscan-bench volume; the
# text, random and fuzz (bench/make-fuzz.py) corpora are made on first use.
# ROUNDS (default 5) sets how many times each run is repeated. The fastest run
# is shown: on a busy machine the others mostly measure the other work.
set -e
cd "$(dirname "$0")/.."
REF=${1:-main}
ROUNDS=${ROUNDS:-5}
CORPORA=${CORPORA:-"ubuntu/disk.raw perf/text.bin perf/random.bin perf/fuzz.bin"}

docker build -q -t walletscan-bench-tools -f bench/tools.Dockerfile bench > /dev/null
git archive --format=tar "$REF" | docker run --rm -i -v walletscan-bench:/w walletscan-bench-tools \
  sh -c 'rm -rf /w/perf-a && mkdir -p /w/perf-a && tar -x -C /w/perf-a && make -s -C /w/perf-a walletscan'

docker run --rm --network none -v walletscan-bench:/w -v "$PWD":/repo:ro \
  -e ROUNDS="$ROUNDS" -e CORPORA="$CORPORA" -e REF="$REF" walletscan-bench-tools sh -c '
set -e
rm -rf /w/perf-b && cp -r /repo /w/perf-b && make -s -C /w/perf-b clean walletscan
mkdir -p /w/perf && cd /w/perf
[ -f text.bin ] || { find /w/ubuntu/fs/root -type f \( -name "*.py" -o -name "*.h" -o -name "*.txt" -o -name "*.html" \
  -o -name "*.json" -o -name "*.xml" -o -name "*.sh" -o -name "*.js" -o -name "*.css" \) -size -4M -print0 \
  | sort -z | xargs -0 cat > t1; while :; do cat t1; done | head -c 536870912 > text.bin; rm t1; }
[ -f random.bin ] || head -c 1073741824 /dev/urandom > random.bin
[ -f fuzz.bin ] || python3 /repo/bench/make-fuzz.py fuzz.bin /repo/wordlists/bip39-english.txt
rm -f times.txt
for c in $CORPORA; do
  f=/w/$c
  for r in $(seq $ROUNDS); do
    order="a b"; [ $((r % 2)) = 0 ] && order="b a"
    for v in $order; do
      for j in 1 0; do
        cat $f > /dev/null
        jo=$([ $j = 1 ] && echo "-j 1" || true)
        /usr/bin/time -f "%e %U %S %M" -o t /w/perf-$v/walletscan -q $jo -o hits-$v-$j.tsv $f
        echo "$c $v $j $(cat t)" >> times.txt
      done
    done
  done
  for j in 1 0; do
    sort hits-a-$j.tsv > sa; sort hits-b-$j.tsv > sb
    cmp -s sa sb || { echo "HITS DIFFER on $c (j=$j): $(wc -l < sa) vs $(wc -l < sb)"; diff sa sb | head -5 | cut -c1-200; }
  done
done
python3 - <<EOF
import collections
t = collections.defaultdict(list)
for line in open("times.txt"):
    c, v, j, e, u, s, m = line.split()
    t[c, j, v].append((float(e), float(u) + float(s), int(m)))
print(f"| Corpus | Threads | $REF | this branch | Speed-up | CPU time $REF | CPU time branch |")
print("|---|---|---|---|---|---|---|")
for c in "$CORPORA".split():
    for j in "10":
        a, b = t[c, j, "a"], t[c, j, "b"]
        ea, eb = min(x[0] for x in a), min(x[0] for x in b)
        ca, cb = min(x[1] for x in a), min(x[1] for x in b)
        name, threads = c.split("/")[-1], "1" if j == "1" else "all"
        print(f"| {name} | {threads} | {ea:.2f} s | {eb:.2f} s | {ea / eb:.2f}x | {ca:.1f} s | {cb:.1f} s |")
EOF
'
