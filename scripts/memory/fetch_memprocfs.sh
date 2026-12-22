#!/usr/bin/env bash
# Fetch pinned MemProcFS Linux release tarball into /opt/memprocfs for #516.
# Usage (inside Docker fetch stage):
#   TARGETARCH=amd64|arm64 MEMPROCFS_VERSION=... MEMPROCFS_DATE=... \
#   MEMPROCFS_X64_SHA256=... MEMPROCFS_AARCH64_SHA256=... \
#   bash scripts/memory/fetch_memprocfs.sh

set -euo pipefail

TARGETARCH="${TARGETARCH:-}"
VERSION="${MEMPROCFS_VERSION:?}"
DATE="${MEMPROCFS_DATE:?}"

case "${TARGETARCH}" in
  amd64)
    ARCH_LABEL=x64
    EXPECT_SHA="${MEMPROCFS_X64_SHA256:?}"
    ;;
  arm64)
    ARCH_LABEL=aarch64
    EXPECT_SHA="${MEMPROCFS_AARCH64_SHA256:?}"
    ;;
  *)
    echo "unsupported TARGETARCH=${TARGETARCH}" >&2
    exit 1
    ;;
esac

# Current v5.19 assets are replaced when a patch build is published. The same
# pinned filename stays on the upstream v5 release archive.
PRIMARY_URL="https://github.com/ufrisk/MemProcFS/releases/download/v5.19/MemProcFS_files_and_binaries_v${VERSION}-linux_${ARCH_LABEL}-${DATE}.tar.gz"
ARCHIVE_URL="https://github.com/ufrisk/MemProcFS/releases/download/v5_archive/MemProcFS_files_and_binaries_v${VERSION}-linux_${ARCH_LABEL}-${DATE}.tar.gz"

download_tarball() {
  local url="$1"
  echo "fetching ${url}"
  curl -fsSL --retry 4 --retry-delay 2 -o /tmp/fetch/memprocfs.tar.gz "${url}"
}

if ! download_tarball "${PRIMARY_URL}"; then
  echo "current release asset unavailable; using pinned MemProcFS archive"
  download_tarball "${ARCHIVE_URL}"
fi
echo "${EXPECT_SHA}  /tmp/fetch/memprocfs.tar.gz" | sha256sum -c -

mkdir -p /opt/memprocfs
tar -xzf /tmp/fetch/memprocfs.tar.gz -C /opt/memprocfs

# Closed-source ZDMA driver — must not ship (license_info_all.txt).
rm -f /opt/memprocfs/leechcore_driver.so
# FPGA / live-device plugins unused for file-backed dumps.
rm -f /opt/memprocfs/leechcore_device_*.so \
      /opt/memprocfs/leechcore_ft601_driver_linux.so
# FUSE CLI binary unused (Python API only).
rm -f /opt/memprocfs/memprocfs
# Optional Yara shared libs unused while -disable-yara is set; keep license text.
rm -f /opt/memprocfs/vmmyara.so /opt/memprocfs/vmmyara2.so
rm -rf /opt/memprocfs/plugins /opt/memprocfs/Symbols
# Headers / examples are not required at runtime.
rm -f /opt/memprocfs/*.h \
      /opt/memprocfs/memprocfs_example.py \
      /opt/memprocfs/memprocfs_pythonexec_example.py \
      /opt/memprocfs/vmmpyplugin.py

test -f /opt/memprocfs/vmm.so
test -f /opt/memprocfs/vmmpyc.so
test -f /opt/memprocfs/leechcore.so
test -f /opt/memprocfs/info.db
test -f /opt/memprocfs/memprocfs.py
test ! -e /opt/memprocfs/leechcore_driver.so
ls -la /opt/memprocfs
