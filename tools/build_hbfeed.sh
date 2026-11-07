#!/bin/sh
# build_hbfeed.sh v1.0 -- hbfeed (kernel healthdog heartbeat feeder) build
# v1.0 (2026-11-08 U-AL): 心跳从 healthdog.sh(busybox ash) 迁到独立静态二进制。
#   关键编译开关 -mno-implicit-float (实测有效; -mgeneral-regs-only 在本
#   zig/clang 的 aarch64 后端被静默忽略 —— 20 行测试程序照样发出 stp q0,q1):
#   编译器不得用 FP/SIMD 寄存器做隐式拷贝/清零, 加上源码里所有 syscall 走
#   inline asm (musl 的 open/execl/poll 各自带 4x stp-q 变参序言), 帧内 q
#   候选 13 -> 1 (仅剩 musl __init_libc 的启动期一帧, main 之前就消失)。
#   **构建后必须用帧普查复核**, 不看开关看结果。
set -e
D=$(cd "$(dirname "$0")/.." && pwd)
Z=${ZIG:-../_local/toolchains/zig-windows-x86_64-0.13.0/zig.exe}
"$Z" cc -target aarch64-linux-musl -O2 -static -s \
    -mno-implicit-float -fno-tree-vectorize \
    "$D/gw/src/hbfeed.c" -o "$D/gw/bin/hbfeed"
echo "built: $(ls -la "$D/gw/bin/hbfeed" | awk '{print $5}') bytes"
