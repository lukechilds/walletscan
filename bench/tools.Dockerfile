# walletscan itself plus what the benchmark needs to build disk images
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev make python3 python3-pycryptodome \
       7zip unar e2fsprogs qemu-utils curl ca-certificates time \
    && rm -rf /var/lib/apt/lists/*
