# Build from repository root: docker build -f tools/firmware/Dockerfile -t skyshield-firmware-worker:1.0 .
FROM node:24.22.1-bookworm-slim AS node
FROM rust:1.94-slim-bookworm AS binwalk
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config libfontconfig1-dev liblzma-dev libssl-dev && rm -rf /var/lib/apt/lists/*
RUN cargo install binwalk --version 3.1.0 --locked
FROM anchore/syft:v1.57.2 AS syft
FROM anchore/grype:v0.122.1 AS grype
FROM eclipse-temurin:25-jdk-noble
ENV DEBIAN_FRONTEND=noninteractive PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 \
    GHIDRA_INSTALL_DIR=/opt/ghidra_12.2_PUBLIC HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache \
    GRYPE_DB_CACHE_DIR=/opt/grype-db GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv python3-dev \
    build-essential pkg-config libssl-dev liblzma-dev zlib1g-dev libmagic1 libfontconfig1 file binutils \
    squashfs-tools e2fsprogs p7zip-full lzip lz4 lzop zstd cabextract unar device-tree-compiler \
    openssl git curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
COPY --from=binwalk /usr/local/cargo/bin/binwalk /usr/local/bin/binwalk
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
RUN python3 -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
RUN pip install --no-cache-dir unblob==26.6.4 ubi-reader==0.8.16 jefferson==0.4.8 yara-x==1.24.0
RUN npm install -g rea-agents@6.10.1 && npm cache clean --force
RUN curl -fL --retry 3 -o /tmp/ghidra.zip https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip \
    && echo '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67  /tmp/ghidra.zip' | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt && rm /tmp/ghidra.zip
# Bake a dated offline CVE database into the image. Runtime never downloads it.
RUN GRYPE_DB_AUTO_UPDATE=true grype db update && chmod -R a+rX /opt/grype-db
# Unblob's Python package does not install all external filesystem extractors.
# Keep a verified Sasquatch release (both normal and v4 big-endian binaries).
RUN set -eu; arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) checksum=efbc92bd27594e01211e1b582f105a463a0017360a0746a93de3f283906ade95 ;; \
      arm64) checksum=28e57a4ff545da32a65c3e061ff8a51e5ebaa5d170985c49f0b3eef08923476e ;; \
      *) exit 1 ;; \
    esac; \
    curl -fL --retry 3 -o /tmp/sasquatch.deb "https://github.com/onekey-sec/sasquatch/releases/download/sasquatch-v4.5.1-6/sasquatch_1.0_${arch}.deb"; \
    echo "$checksum  /tmp/sasquatch.deb" | sha256sum -c -; \
    apt-get update && apt-get install -y --no-install-recommends \
      erofs-utils lziprecover partclone android-sdk-libsparse-utils /tmp/sasquatch.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/sasquatch.deb
COPY tools/firmware/worker.py tools/firmware/triage.py tools/firmware/reverse_result.py tools/firmware/firmware_formats.py tools/firmware/program_image.py tools/firmware/ghidra_backend.py tools/firmware/ghidra_profiles.py tools/firmware/static.yar /opt/firmware/
COPY tools/firmware/ghidra/ /opt/firmware/ghidra/
WORKDIR /work
ENTRYPOINT ["python3", "/opt/firmware/worker.py"]
