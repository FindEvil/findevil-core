#!/usr/bin/env bash
# Rebuild MemProcFS vmmpyc.so for linux/arm64 against the image Python.
#
# Upstream aarch64 vmmpyc.so (v5.19.5 / 20261123) has DT_NEEDED
# libpython3.7m.so.1.0, so `import memprocfs` fails on Python 3.12.
# The x64 module leaves CPython symbols undefined and loads in-process.
# Engine libraries stay the checksum-pinned aarch64 release; only the
# Python binding is rebuilt from the matching v5.19 source tag.
#
# No-op on other architectures.
#
# Usage (Docker fetch stage, after fetch_memprocfs.sh):
#   TARGETARCH=arm64 MEMPROCFS_SRC_SHA256=... bash scripts/memory/rebuild_vmmpyc_arm64.sh

set -euo pipefail

TARGETARCH="${TARGETARCH:-}"
if [[ "${TARGETARCH}" != "arm64" ]]; then
  echo "vmmpyc rebuild skipped for TARGETARCH=${TARGETARCH:-unset}"
  exit 0
fi

SRC_SHA="${MEMPROCFS_SRC_SHA256:?}"
SRC_URL="${MEMPROCFS_SRC_URL:-https://github.com/ufrisk/MemProcFS/archive/refs/tags/v5.19.tar.gz}"
ENGINE_HOME="${MEMPROCFS_HOME:-/opt/memprocfs}"
WORKDIR_REBUILD="${VMMPYC_BUILD_DIR:-/tmp/fetch/vmmpyc-src}"

command -v gcc >/dev/null
command -v make >/dev/null
command -v pkg-config >/dev/null
command -v python3-config >/dev/null

mkdir -p "${WORKDIR_REBUILD}"
curl -fsSL --retry 4 --retry-delay 2 -o "${WORKDIR_REBUILD}/memprocfs-src.tar.gz" "${SRC_URL}"
echo "${SRC_SHA}  ${WORKDIR_REBUILD}/memprocfs-src.tar.gz" | sha256sum -c -

tar -xzf "${WORKDIR_REBUILD}/memprocfs-src.tar.gz" -C "${WORKDIR_REBUILD}"
SRC_ROOT="${WORKDIR_REBUILD}/MemProcFS-5.19"
test -f "${SRC_ROOT}/vmmpyc/Makefile"
test -f "${SRC_ROOT}/includes/vmmdll.h"
test -f "${ENGINE_HOME}/vmm.so"

mkdir -p "${SRC_ROOT}/files"
cp -f "${ENGINE_HOME}/vmm.so" "${SRC_ROOT}/files/vmm.so"

# Upstream Makefile appends `pkg-config python3 --libs`. On some aarch64
# build hosts that pulls in libpython3.7m, which Python 3.12 cannot load.
# The working x64 vmmpyc.so leaves CPython symbols undefined and does not
# DT_NEEDED libpython. Strip that link flag and keep the rest of the recipe.
sed -i 's/`pkg-config python3 --libs`//' "${SRC_ROOT}/vmmpyc/Makefile"
make -C "${SRC_ROOT}/vmmpyc"

test -f "${SRC_ROOT}/files/vmmpyc.so"
install -m 0755 "${SRC_ROOT}/files/vmmpyc.so" "${ENGINE_HOME}/vmmpyc.so"

python3 - "${ENGINE_HOME}/vmmpyc.so" <<'PY'
import struct
import sys

path = sys.argv[1]
data = open(path, "rb").read()
if data[:4] != b"\x7fELF":
    raise SystemExit(f"{path} is not ELF")
ei_class = data[4]
ei_data = data[5]
endian = "<" if ei_data == 1 else ">"
if ei_class != 2:
    raise SystemExit(f"{path} is not ELF64")
e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
e_shentsize = struct.unpack_from(endian + "H", data, 58)[0]
e_shnum = struct.unpack_from(endian + "H", data, 60)[0]
e_shstrndx = struct.unpack_from(endian + "H", data, 62)[0]

def shdr(i):
    off = e_shoff + i * e_shentsize
    name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
        endian + "IIQQQQIIQQ", data, off
    )
    return {
        "name": name,
        "type": sh_type,
        "offset": sh_offset,
        "size": sh_size,
        "link": sh_link,
        "entsize": sh_entsize,
    }

shstr = shdr(e_shstrndx)
shstrtab = data[shstr["offset"] : shstr["offset"] + shstr["size"]]

def section_name(name_off):
    end = shstrtab.find(b"\x00", name_off)
    return shstrtab[name_off:end].decode()

dynamic = None
for i in range(e_shnum):
    sec = shdr(i)
    if section_name(sec["name"]) == ".dynamic":
        dynamic = sec
        break
if dynamic is None:
    raise SystemExit(f"{path} has no .dynamic section")

dynstr = shdr(dynamic["link"])
strtab = data[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
needed = []
off = dynamic["offset"]
end = off + dynamic["size"]
while off + 16 <= end:
    tag, val = struct.unpack_from(endian + "QQ", data, off)
    off += 16
    if tag == 0:
        break
    if tag == 1:  # DT_NEEDED
        z = strtab.find(b"\x00", val)
        needed.append(strtab[val:z].decode())

print("vmmpyc DT_NEEDED:", ", ".join(needed))
blocked = [name for name in needed if "libpython" in name]
if blocked:
    raise SystemExit(f"rebuilt vmmpyc.so still links {blocked}")
if "vmm.so" not in needed:
    raise SystemExit("rebuilt vmmpyc.so does not link vmm.so")
PY

rm -rf "${WORKDIR_REBUILD}"
echo "rebuilt ${ENGINE_HOME}/vmmpyc.so for arm64"
