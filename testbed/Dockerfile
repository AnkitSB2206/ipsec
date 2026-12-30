# Lab gateway image: strongSwan built from source so the save-keys plugin is available
# (Ubuntu's package does not include it). save-keys exports IKE/ESP keys for Wireshark. LAB ONLY.

# ---- Stage 1: build strongSwan ----
FROM ubuntu:24.04 AS build
ARG SS_VERSION=5.9.14
ARG SS_SHA256=728027ddda4cb34c67c4cec97d3ddb8c274edfbabdaeecf7e74693b54fc33678
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential pkg-config libgmp-dev libssl-dev curl ca-certificates bzip2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLO "https://download.strongswan.org/strongswan-${SS_VERSION}.tar.bz2" \
    && echo "${SS_SHA256}  strongswan-${SS_VERSION}.tar.bz2" | sha256sum -c - \
    && tar xjf "strongswan-${SS_VERSION}.tar.bz2"
WORKDIR /src/strongswan-${SS_VERSION}
RUN ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/lib \
      --enable-swanctl --enable-openssl --enable-save-keys --disable-stroke \
    && make -j"$(nproc)" \
    && make install DESTDIR=/out

# ---- Stage 2: runtime ----
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      libgmp10 libssl3t64 iproute2 iputils-ping tcpdump curl python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ /

# A page for the HTTP test traffic (gw-b serves it, gw-a fetches it).
RUN mkdir /srv/www && head -c 20000 /dev/zero | tr '\0' 'x' > /srv/www/index.html

COPY strongswan.conf /etc/strongswan.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
