# U-AV（2026-11-08）· 假设检验轮：总线跟踪器 / 保留区 / ccci / 活动度

> 授权：放弃设备可用性做判别实验。本轮把公开检索提出的假设逐条打到"能证实或证伪"为止。

## §1 结论表

| 假设 | 结论 | 依据 |
|---|---|---|
| H1 MTK DFD 是写入者 | **已证伪**（C-414） | SMC 探针：EMIDBG 正对照返回 0，DFD 全部子命令返回 −1 |
| H4 总线跟踪器（bus_tracer/systracker）可观察写入者 | **证伪（作为观测点）** | DT 有 `mediatek,bus_tracer-v1`，`num_tracer=3`、`enabled_tracer=<1 1 1>`，但**无驱动绑定**，两个窗口（0x0d040000 / 0x0d01a000）寄存器**读出全 0** |
| H5 "每 rank 末 64KB" 固定物理写（TX-tracking 型） | **证伪** | 见 §3：命中地址随进程 ASLR 变化；且 reserved-memory 里没有该形态的预留 |
| H3 ccci/DPMAIF 是写入者 | **未证实**（通道存在、有 debug 面，但无异常证据、无相关性数据） | `/proc/ccci_dump|log|lp_mem|sib` 存在且持续记录，未见 OOB/异常记录 |
| H2 物理页 vs 虚拟地址（PFN 判别） | **未执行** | `/proc/*/pagemap` 不存在（CONFIG_PROC_PAGE_MONITOR 关），需要内核 GUP 模块 |

## §2 新发现（公开检索没给、只有设备上能看到的）

1. **`bus_tracer@0d040000`**：`compatible = mediatek,bus_tracer-v1`，reg 两段
   `<0 0x0d040000 0 0x100>` 与 `<0 0x0d01a000 0 0x1000>`，`num_tracer=3`、`enabled_tracer=<1 1 1>`、
   `err_flag`/`at_id` 属性齐全——**硬件被 DT 使能了，但没有驱动读它**。
   我写了模块读它：控制块 + AR/AW track 数组 + TID **全部 0x00000000**（两个实例都是）。
   ⇒ 要么该 IP 未上电/未时钟，要么这份 v1 布局不适用。无论哪种，**它现在不能当观测点**。
2. **`15f52000-15f52fff : 15d00000.medmcu scp_bus_tracker`** —— 协处理器（medmcu/RV33）**自己有一份总线跟踪器**。
   这与"协处理器能往 AP DRAM 写"的机制同源，但目前**不可读**（属于 medmcu 的窗口）。
3. **`dfd_mcu@0c530000`** 设备节点 + reserved-memory 的 `mblock-15-platform-debug_dfdmcu_dump`
   —— AP 侧 SMC 没有 DFD，但 **MCU 侧有一块 DFD dump 预留区**。两者不矛盾：DFD 在 MCU 域存在，AP 不可达。
4. `/proc/ccci_dump` 从 0.86 s 起就在记录（ccci util init），说明 modem 通道有完整的自记录面。

## §3 写入者活动度：同一 boot 内就不稳定

| 时刻（同 boot，uptime 12.7k→18.5k s） | 仪器 | 结果 |
|---|---|---|
| 04:24 | vam13 natfp, 150 s | **64 EV** |
| 04:31 | vam13 natfp, 120 s | **52 EV** |
| 09:11 | vam13 natfp, **45 s** | **0 HIT** |

同一条命令、同一 boot，4.5 小时后完全不投递。这**推翻了"强度只随 boot 变"（C-288）的简化说法**：
活动度在 boot 内也会消失/恢复。这一条直接影响所有 A/B 实验的窗口选择纪律。

## §4 下一步（明确的、可执行的）

- **H2**：写 GUP 模块（`get_user_pages_remote` + `page_to_phys`），对 vam13 的命中 VA 求 PA，跨多次运行比较
  "PA 恒定 / PA 随 VA 变"。这是唯一能把"外部物理引擎"与"同地址空间写"切开的判据。
- **H3**：在活动窗口内做 modem 空闲 vs 大流量对比，看命中率是否随之变化；并读 `/proc/ccci_dump` 的异常段。
- **活动度**：先把"活动度探测器"（vam13 60 s 计数）做成常驻探针，A/B 只在 probe>0 的窗口里做。
