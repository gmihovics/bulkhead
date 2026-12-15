#!/usr/bin/env bash
# Builds the guest kernel in a container and installs it into $BULKHEAD_HOME.
#
#   kernel/build.sh            # host architecture
#   ARCH=arm64 kernel/build.sh
#
# Output: x86_64 -> vmlinux (ELF, booted directly by Cloud Hypervisor)
#         arm64  -> Image   (uncompressed, required by Virtualization.framework)
set -euo pipefail

KERNEL_VERSION="${KERNEL_VERSION:-6.12.30}"
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/out"
mkdir -p "$out"

case "${ARCH:-$(uname -m)}" in
  x86_64|amd64)  karch=x86_64; image=vmlinux;               platform=linux/amd64 ;;
  arm64|aarch64) karch=arm64;  image=arch/arm64/boot/Image; platform=linux/arm64 ;;
  *) echo "unsupported architecture: ${ARCH:-$(uname -m)}" >&2; exit 1 ;;
esac

docker run --rm --platform "$platform" \
  -v "$here:/cfg:ro" -v "$out:/out" \
  -e KERNEL_VERSION="$KERNEL_VERSION" -e karch="$karch" -e image="$image" \
  debian:bookworm bash -euo pipefail -c '
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
      build-essential bc bison flex libelf-dev libssl-dev curl xz-utils ca-certificates cpio >/dev/null
    cd /tmp
    curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_VERSION%%.*}.x/linux-${KERNEL_VERSION}.tar.xz" | tar -xJ
    cd "linux-${KERNEL_VERSION}"
    make ARCH="$karch" defconfig >/dev/null
    scripts/kconfig/merge_config.sh -m .config /cfg/bulkhead.config >/dev/null
    make ARCH="$karch" olddefconfig >/dev/null
    make ARCH="$karch" -j"$(nproc)" "$(basename "$image")"
    cp "$image" "/out/vmlinux-$karch"
    cp .config "/out/config-$karch"
  '

dest="${BULKHEAD_HOME:-$HOME/.bulkhead}/kernel/vmlinux"
mkdir -p "$(dirname "$dest")"
cp "$out/vmlinux-$karch" "$dest"
echo "installed $dest (linux $KERNEL_VERSION, $karch)"
