FROM debian:bookworm-slim AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make walletscan

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pycryptodome 7zip unar \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/walletscan /usr/local/bin/
COPY walletscan-analyze extras/carve-hiberfil extras/unpack-archives /usr/local/bin/
COPY wordlists /usr/local/share/walletscan/wordlists
COPY patterns /usr/local/share/walletscan/patterns
WORKDIR /usr/local/share/walletscan
ENTRYPOINT ["walletscan"]
