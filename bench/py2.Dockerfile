# pywallet and keyhunter are Python 2 tools
FROM debian:buster-slim
RUN printf 'deb http://archive.debian.org/debian buster main\n' > /etc/apt/sources.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends python python-bsddb3 python-ecdsa python-crypto time \
    && rm -rf /var/lib/apt/lists/*
ADD https://github.com/jackjack-jj/pywallet/archive/811c6bee054657783e7c2683bdfded5700241e17.tar.gz /tmp/pywallet.tgz
ADD https://github.com/pierce403/keyhunter/archive/381afa28b2b843c53e5aba7d74f5335a7cee3c09.tar.gz /tmp/keyhunter.tgz
RUN mkdir /opt/pywallet /opt/keyhunter \
    && tar xzf /tmp/pywallet.tgz --strip-components=1 -C /opt/pywallet \
    && tar xzf /tmp/keyhunter.tgz --strip-components=1 -C /opt/keyhunter \
    && rm /tmp/*.tgz
