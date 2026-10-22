# BTCRecover's walletfinder.py (also the source of the real test wallets)
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv time \
    && rm -rf /var/lib/apt/lists/*
ADD https://github.com/3rdIteration/btcrecover/archive/1457088acf17630eb12a5b53989982ac34e55f2a.tar.gz /tmp/btcrecover.tgz
RUN mkdir /opt/btcrecover \
    && tar xzf /tmp/btcrecover.tgz --strip-components=1 -C /opt/btcrecover \
    && rm /tmp/btcrecover.tgz \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install -q -r /opt/btcrecover/requirements.txt shamir-mnemonic==0.3.0 pypdf==6.21.2
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /opt/btcrecover
