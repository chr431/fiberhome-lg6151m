# U-AU（2026-11-08）· 判别实验：SMC 通道探测与 DFD 排除

> 授权：本轮放弃设备可用性做判别实验。结论：**DFD 在这台设备的 ATF 里不存在，可以排除。**

## §1 建立了可用的内核探针通道

新增 `gw/src/dfdsmc.c` + `tools/build_dfdsmc.sh`（zig cc，aarch64-freestanding，不走 kbuild）。
要让厂商内核接受这个模块，绕开 kbuild 后必须自己补 **modpost 等价物**：

```c
MODULE_INFO(vermagic, "5.15.134 SMP mod_unload aarch64");
MODULE_INFO(name, KBUILD_MODNAME);
__visible struct module __this_module
__section(".gnu.linkonce.this_module") = { .name = KBUILD_MODNAME, .init = init_module, ... };
static const u64 __plt_entries[16] __section(".plt") __attribute__((used)) = {0};
```

缺 `.modinfo` → `insmod: missing .modinfo section`；缺 `.gnu.linkonce.this_module` →
`insmod: No module found in object`。补全后加载成功（`init_module ... returned 0`）。

## §2 探针结果（dmesg 原文）

| 调用 | 返回 |
|---|---|
| `0xC200050B` MTK_SIP_EMIDBG_CONTROL, sub 4 (DUMP) | **0x0  ← 通道正常** |
| `0xC600050B` 同函数（AArch64 CC 位） | 0xffffffffffffffff |
| `0xC2000205` DFD READ(off=0) | 0xffffffffffffffff |
| `0xC6000205` DFD SETUP / READ / WRITE | 全部 0xffffffffffffffff |

**判读**：MTK SIP 服务在这台设备上**是注册的**（EMIDBG 返回成功），但 **DFD 的 SMC 入口不存在**
（不论 A32/A64 编码、不论哪个子命令，一律 -1）。按公开 TF-A 源码，`MTK_DFD_SUPPORT=0` 时
正是"不注册该 SMC、返回 not-supported"。

⇒ **DFD 排除**。DFD 不是我们的写入者。

## §3 另一条被内核配置挡死的路

`/proc/<pid>/pagemap` 与 `/proc/kpageflags` **都不存在** ⇒ 内核未开 `CONFIG_PROC_PAGE_MONITOR`，
所以"被写坏栈槽的 PFN 是否固定"这条判据**无法用用户态完成**。
现在有模块通道了，下一步可以在模块里用 `virt_to_phys()` 代替 pagemap（同一判据，另一条实现）。

## §4 设备状态

模块已 `rmmod`（`lsmod` 计数 0）。心跳 `armed=1 heartbeat_age_s=1 heartbeats=1764 firings=0`。
