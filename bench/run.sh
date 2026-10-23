#!/bin/sh
# Compare walletscan with pywallet, keyhunter and BTCRecover's walletfinder.
#
# Usage: bench/run.sh [detection|speed|all]
#
# Everything runs in Docker. Tools run one at a time with no network access.
# Work files live in the "walletscan-bench" volume; remove it with
# "docker volume rm walletscan-bench" when done.
set -e
cd "$(dirname "$0")/.."
REPO=$PWD
VOL=walletscan-bench
WHAT=${1:-all}
ROUNDS=${ROUNDS:-3}
UBUNTU=https://cloud-images.ubuntu.com/releases/noble/release
TIME='/usr/bin/time -f "%e %M" -o'

for image in tools py2 walletfinder; do
  echo "Building $image image..."
  docker build -q -t walletscan-bench-$image -f bench/$image.Dockerfile bench > /dev/null
done

run() {    # run <image> <command...>: no network, work volume at /w, repo at /repo
  image=$1; shift
  docker run --rm --network none -v $VOL:/w -v "$REPO":/repo:ro walletscan-bench-$image "$@"
}

run tools sh -c 'rm -rf /w/walletscan && cp -r /repo /w/walletscan && make -s -C /w/walletscan walletscan'

corpus() {
  echo "Building test disks..."
  run tools sh -c 'rm -rf /w/corpus && python3 /repo/bench/make-secrets.py /w/corpus /repo/wordlists/bip39-english.txt'
  for kind in uncompressed compressed; do
    name=$([ $kind = uncompressed ] && echo bitcoin-0.3-wallet.dat || echo bitcoin-0.6-wallet.dat)
    run py2 sh -c "mkdir /tmp/w && echo /tmp/w | python /repo/bench/make-wallet.py \
      && while read k; do python /opt/pywallet/pywallet.py --wallet=/tmp/w/wallet.dat --importprivkey=\$k > /dev/null 2>&1; done < /w/corpus/core-$kind.txt \
      && cp /tmp/w/wallet.dat /w/corpus/files/$name"
  done
  run walletfinder sh -c 'cd btcrecover/test/test-wallets && f=/w/corpus/files \
    && cp bitcoincore-wallet.dat $f/bitcoin-core-encrypted-wallet.dat \
    && cp electrum-wallet $f/electrum1-wallet && cp electrum27-wallet $f/electrum27-wallet \
    && cp electrum4_4_3_unencrypted $f/electrum4-wallet && cp multibit-wallet.key $f/multibit-wallet.key \
    && cp blockchain-v0.0-march2012-uncompressed-wallet.aes.json $f/blockchain-2012-wallet.aes.json \
    && cp blockchain-v0.0-wallet.aes.json $f/blockchain-wallet.aes.json'
  # live.img holds every file; deleted.img is the same disk after deleting them all
  run tools sh -c 'cd /w/corpus && mkfs.ext4 -q -F -b 4096 -E root_owner=0:0 -d files live.img 64M \
    && mkdir deleted && cp live.img deleted/deleted.img \
    && for f in $(ls files); do debugfs -w -R "rm /$f" deleted/deleted.img > /dev/null 2>&1; done'
}

detection() {
  corpus
  echo "Running tools on the test disks..."
  run tools sh -c 'rm -rf /w/results && mkdir /w/results'
  for disk in live deleted/deleted; do
    s=$(basename $disk)
    run tools sh -c "o=/w/results/walletscan-$s && mkdir \$o && cd /w/walletscan \
      && ./walletscan -q -o \$o/hits.tsv /w/corpus/$disk.img \
      && ./walletscan-analyze -p btcr-test-password -p inmydreams -o \$o/report \$o/hits.tsv > /dev/null"
    # pywallet drops the unencrypted keys it found when every encrypted key decrypts,
    # so it also runs without passwords and gets credit for its best result
    for mode in pass nopass; do
      pws=$([ $mode = pass ] && printf 'btcr-test-password\\ninmydreams\\n' || true)
      run py2 sh -c "o=/w/results/pywallet-$s-$mode && mkdir \$o \
        && printf \"%s\\n$pws\\n\" \"I don't want to put a password on the recovered wallet and I know what can be the consequences.\" \
        | python /opt/pywallet/pywallet.py --recover --recov_device=/w/corpus/$disk.img --recov_size=67108864 --recov_outputdir=\$o > \$o/console.txt 2>&1 \
        && python /opt/pywallet/pywallet.py --wallet=\$(ls \$o/recovered_wallet_*.dat) --dumpwallet > \$o/dump.txt 2> /dev/null || true"
    done
    run py2 sh -c "python /opt/keyhunter/keyhunter.py /w/corpus/$disk.img > /w/results/keyhunter-$s.txt"
  done
  # walletfinder reads files: the live files, and a folder holding the deleted disk image
  run walletfinder sh -c 'python3 walletfinder.py --folder /w/corpus/files --no-statusbar > /w/results/walletfinder-live.txt 2>&1'
  run walletfinder sh -c 'python3 walletfinder.py --folder /w/corpus/deleted --no-statusbar > /w/results/walletfinder-deleted.txt 2>&1'
  o=/w/results/walletscan-live-archives
  run tools sh -c "mkdir $o && cd /w/walletscan && extras/unpack-archives -o $o/unpacked /w/corpus/files > /dev/null \
    && ./walletscan -q -o $o/hits.tsv $o/unpacked/blob.bin && ./walletscan-analyze -o $o/report $o/hits.tsv > /dev/null"
}

speed() {
  # the disk is written out in full: walletscan skips the holes in sparse files and the other tools don't
  if ! run tools test -f /w/ubuntu/disk.raw; then
    echo "Downloading the Ubuntu 24.04 cloud image..."
    docker run --rm -v $VOL:/w walletscan-bench-tools sh -c "mkdir -p /w/ubuntu && cd /w/ubuntu \
      && curl -sSfLO $UBUNTU/SHA256SUMS && curl -sSfLO $UBUNTU/ubuntu-24.04-server-cloudimg-amd64.img \
      && grep ' \*ubuntu-24.04-server-cloudimg-amd64.img\$' SHA256SUMS | sha256sum -c \
      && qemu-img convert -O raw ubuntu-24.04-server-cloudimg-amd64.img sparse.raw \
      && cp --sparse=never sparse.raw disk.raw && rm sparse.raw \
      && 7z x -y -oparts disk.raw 0.img 3.img > /dev/null && mkdir -p fs/root fs/boot \
      && (7z x -y -ofs/root parts/0.img; 7z x -y -ofs/boot parts/3.img) > /dev/null 2>&1; rm -rf parts"
  fi
  size=$(run tools stat -c %s /w/ubuntu/disk.raw)
  for n in $(seq "$ROUNDS"); do
    echo "Timing round $n of $ROUNDS..."
    o=/w/speed/$n
    run tools sh -c "rm -rf $o && mkdir -p $o"
    warm() { run tools sh -c 'cat /w/ubuntu/disk.raw > /dev/null'; }
    warm; run tools sh -c "$TIME $o/walletscan /w/walletscan/walletscan -q -o $o/hits.tsv /w/ubuntu/disk.raw"
    run tools sh -c "$TIME $o/walletscan-analyze /w/walletscan/walletscan-analyze -o /tmp/r $o/hits.tsv > /dev/null"
    warm; run py2 sh -c "mkdir /tmp/o && printf '%s\n\n' \"I don't want to put a password on the recovered wallet and I know what can be the consequences.\" \
      | $TIME $o/pywallet python /opt/pywallet/pywallet.py --recover --recov_device=/w/ubuntu/disk.raw --recov_size=$size --recov_outputdir=/tmp/o > /dev/null 2>&1"
    warm; run py2 sh -c "$TIME $o/keyhunter python /opt/keyhunter/keyhunter.py /w/ubuntu/disk.raw > /dev/null"
    run walletfinder sh -c "$TIME $o/walletfinder python3 walletfinder.py --folder /w/ubuntu/fs --no-statusbar > /dev/null 2>&1"
  done
}

case $WHAT in
  detection) detection ;;
  speed) speed ;;
  all) detection; speed ;;
  *) echo "Usage: bench/run.sh [detection|speed|all]" >&2; exit 2 ;;
esac
run tools python3 /repo/bench/score.py /w
