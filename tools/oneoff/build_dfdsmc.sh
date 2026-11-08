#!/bin/sh
# build_dfdsmc.sh v1.0 -- U-AU: DFD SMC probe module (zig cc, same chain as healthdog.ko)
set -e
D=$(cd "$(dirname "$0")/.." && pwd)
K=${KTREE:-$D/../_local/legacy/linux-5.15.134}
Z=${ZIG:-$D/../_local/toolchains/zig-windows-x86_64-0.13.0/zig.exe}
cd "$D"
"$Z" cc -target aarch64-freestanding \
    -DMODULE -DKBUILD_MODNAME='"dfdsmc"' -DKBUILD_BASENAME='"dfdsmc"' -D__KERNEL__ \
    -nostdinc \
    -I$K/arch/arm64/include -I$K/arch/arm64/include/generated \
    -I$K/include -I$K/include/generated \
    -I$K/arch/arm64/include/uapi -I$K/arch/arm64/include/generated/uapi \
    -I$K/include/uapi -I$K/include/generated/uapi \
    -include $K/include/generated/autoconf.h \
    -include $K/include/linux/kconfig.h \
    -ffreestanding -fno-stack-protector -fno-pie -fno-pic -mcmodel=small \
    -mgeneral-regs-only -O2 -fno-asynchronous-unwind-tables \
    -c tools/oneoff/dfdsmc.c -o ../tmpfiles/uz/dfdsmc.ko
python tools/ko_check.py ../tmpfiles/uz/dfdsmc.ko | grep -E "text|vermagic|name"
echo "built: ../tmpfiles/uz/dfdsmc.ko ($(stat -c%s ../tmpfiles/uz/dfdsmc.ko) bytes)"
