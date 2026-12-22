# Memory worker image (#516 spike): pinned MemProcFS + LeechCore Linux binaries
# for amd64 and arm64. Python API only — no FUSE mount, no /dev/fuse, no SYS_ADMIN.
#
# Spec allows a pinned upstream binary with checksum (preferred here over a
# full source rebuild so Pilot arm64 matches release aarch64 artifacts).
#
# Separated from backend/Dockerfile so disk-image / API image work can land
# without rebuilding MemProcFS, and so we do not pull memprocfs via pip
# (PyPI wheels are x86_64-only; --uploaded-prior-to=P5D would not help arm64).

ARG MEMPROCFS_VERSION=5.19.6
ARG MEMPROCFS_DATE=20261213
ARG MEMPROCFS_X64_SHA256=d8ee83075dd357bceb796d46ec63898a81181a6f1183e06267fd6255b50b4525
ARG MEMPROCFS_AARCH64_SHA256=56ddc3bd052732371a56217bc621f70b7bd61a227e0095265f2874ee2a4b8c17
# MemProcFS v5.19 source tag archive. Used only to rebuild arm64 vmmpyc.so.
ARG MEMPROCFS_SRC_SHA256=2720188562896abf26d46559c5646a41175de1fec18cb80ba664908c1909fdb4

FROM python:3.12-slim-bookworm AS memprocfs-fetch

ARG MEMPROCFS_VERSION
ARG MEMPROCFS_DATE
ARG MEMPROCFS_X64_SHA256
ARG MEMPROCFS_AARCH64_SHA256
ARG MEMPROCFS_SRC_SHA256
ARG TARGETARCH

# bash is required: Debian slim /bin/sh is dash, which rejects `set -o pipefail`.
# gcc/make/pkg-config are fetch-stage only (arm64 vmmpyc rebuild).
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates curl tar \
    && if [ "${TARGETARCH}" = "arm64" ]; then \
         apt-get install -y --no-install-recommends gcc make pkg-config libc6-dev; \
       fi \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/fetch
COPY scripts/memory/fetch_memprocfs.sh /tmp/fetch/fetch_memprocfs.sh
COPY scripts/memory/rebuild_vmmpyc_arm64.sh /tmp/fetch/rebuild_vmmpyc_arm64.sh
RUN chmod +x /tmp/fetch/fetch_memprocfs.sh /tmp/fetch/rebuild_vmmpyc_arm64.sh \
    && MEMPROCFS_VERSION="${MEMPROCFS_VERSION}" \
       MEMPROCFS_DATE="${MEMPROCFS_DATE}" \
       MEMPROCFS_X64_SHA256="${MEMPROCFS_X64_SHA256}" \
       MEMPROCFS_AARCH64_SHA256="${MEMPROCFS_AARCH64_SHA256}" \
       TARGETARCH="${TARGETARCH}" \
       bash /tmp/fetch/fetch_memprocfs.sh \
    && MEMPROCFS_SRC_SHA256="${MEMPROCFS_SRC_SHA256}" \
       TARGETARCH="${TARGETARCH}" \
       bash /tmp/fetch/rebuild_vmmpyc_arm64.sh

FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    MEMPROCFS_HOME=/opt/memprocfs \
    LD_LIBRARY_PATH=/opt/memprocfs \
    PYTHONPATH=/opt/memprocfs:/app

# Runtime libs from MemProcFS Linux wiki. libfuse is NOT installed: ldd on the
# release vmm.so/vmmpyc.so does not require it when using the Python API only.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libusb-1.0-0 \
        liblz4-1 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=memprocfs-fetch /opt/memprocfs /opt/memprocfs

# Allowlist helper (no Django import required for smoke).
RUN mkdir -p /app/processor && printf '' > /app/processor/__init__.py
COPY backend/processor/memory_engine /app/processor/memory_engine
COPY scripts/memory/smoke_memprocfs.py /opt/fe-memory/smoke_memprocfs.py

WORKDIR /opt/memprocfs

# Default: prove the engine imports. CI mounts the public sample and runs smoke.
CMD ["python", "-c", "import memprocfs; print('memprocfs ok', memprocfs)"]
