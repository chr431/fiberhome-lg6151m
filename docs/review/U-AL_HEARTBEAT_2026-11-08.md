# U-AL（2026-11-08 凌晨）· 心跳去 shell 化 + 重扫有界化 + 进程级判决实验（第一轮）

> 设备 boot 1794067832（00:10:45 内核 healthdog 复位后的新 boot）。
> 本轮三件事：① 把内核心跳从 busybox shell 里搬出来；② 给 nerepair 的全量重扫加上界；
> ③ 做「进程级零候选 ⇒ 零崩溃」判决实验的第一轮。

## §0 结论

| 项 | 结果 |
|---|---|
| **1 心跳去 shell 化** | ✅ **完成并上线**。`/data/gw/hbfeed` v1.0 接管心跳，帧内 q 候选 **13 → 1**（仅 musl 启动帧）；`healthdog.sh` v1.7 只做武装/监督，实测 `owner=hbfeed`、`firings=0`、负载 8.7 下 `heartbeat_age_s=6` |
| **2 重扫有界化** | ✅ **完成并上线**（v2.4 → v2.4a）。可续游标 + 每 tick 上界 + `nerepair.skip`；期间发现并修掉一个**自己引入的缺陷**（失败 attach 计入配额，被内核线程吃光），覆盖 1 → 20 → 39 |
| **3 判决实验** | ⚠️ **窗口无信息，不能下结论**。双臂 600 s / 各 1.56M 次迭代，**对照组 0 事件** → 阳性对照沉默，按纪律只能记「本轮窗口无写入者活动」，不能当作「零候选有效」的证据 |

## §1 00:10:45 的整机复位：心跳归属才是那条路径

- `console-ramoops` 末行：`[15100.245] swapper/1: healthdog: heartbeat stale >90s (hbs=1201) → EMERGENCY RESTART`（与 C-388 同签名）。
- 同 boot 时间线：`00:09:04` nerepair 重启（`START`+`MODE` 已写），**该实例此后再无 `SCAN` 行**——对标旧实例启动 2 s 内必有的 `ATTACH/SCAN` 突发，说明它卡死在当时的**无界 /proc 全量走查**里；约 100 s 后内核复位。
- 机制判读（C-398）：心跳当时由 `healthdog.sh` 这个 busybox ash 循环（每 10 s 跑 `ping`/`cut`/`date`）写 `/proc/healthdog`。**这个 shell 死一次、或被 ptrace 冻一次 = 90 s 后整机复位**。这是比「某守护崩了」高一个量级的放大器，而它此前完全裸露。
- 因果度：**只到相关**。另一种解释是系统先楔死、shell 只是跑不动。两条都指向同一个修法——把 shell 从关键路径上拿掉。

## §2 hbfeed v1.0：让心跳进程「按构造不可被杀」

判据原样保留（削弱楔死保护是不可接受的）：

```
beat  ⇔  回环 UDP 往返成功  AND  /tmp/watchdog.beat 新鲜
         （watchdog.sh 经 cmdline 精确确证存活 → 300 s；否则 120 s；两次宽恕重启）
```

**做成零候选是量出来的，不是设想的**：

| 步骤 | 手段 | 帧内 q 站 |
|---|---|---|
| 起点 | 普通 C，-O2 | — |
| ① `-mgeneral-regs-only` | **无效**：zig 的 clang 对 aarch64 **静默忽略**该开关（20 行测试程序照发 `stp q0,q1,[x8]`） | 13 |
| ② `-mno-implicit-float` | 有效 | 13 → 5 |
| ③ 去掉变参 libc：musl 的 `open()`/`execl()` 各带 **4×stp-q 变参序言** | inline-asm `openat`/`ppoll`，`execl`→`execv` | 5 → 2 |
| ④ 去掉 `poll()`（其内部给 timespec 建帧，`str q0,[sp]`） | inline-asm `ppoll` | 2 → **1**（仅 `__init_libc`，main 之前即消失） |

上线实证：

- `/proc/healthdog` → `armed=1 heartbeat_age_s=4..6 heartbeats=181+ firings=0`；
- `/tmp/healthdog.log` → `heartbeat owner: hbfeed`；
- `hbfeed` 的 `TracerPid=0`（nerepair 的跳过表生效，**不会被 ptrace 冻**）；
- 2400 pps 洪水 + load 8.68 期间心跳未断（这正是旧 shell 路径最脆的场景）。

兜底：hbfeed 缺失 → `healthdog.sh` 回退旧版 shell 心跳（部署安全）；hbfeed 死 → shell 10 s 内重启并打 bridge beat。

## §3 nerepair v2.4 / v2.4a：重扫有界化，以及被上界暴露出来的缺陷

改动：

- 扫描改为 **pid 有序 + 可续游标**，每 tick 有**墙上预算与 attach 配额**（启动期 400 ms/32，常态 150 ms/4），跑不完下 tick 续；
- `/data/gw/nerepair.skip`（精确 comm 匹配，**hbfeed 内置**）——心跳进程永不被 ptrace 停止；
- `RESCAN` 行补 `ms/seen/try/skip/traced/cur` 六个计量字段，`>10 s` 记 `SLOW`。

**自证伪**：第一版把「attach 尝试」计入配额。设备实测 `SCAN attached_total=1 ms=3 seen=263 try=16`——pid 序列最低端 ~15 个内核线程全部 attach 失败，却把 16 的配额吃光，**覆盖卡在 1 个进程两个 tick**。改为「只有成功 attach 才计配额」后：`attached 1 → 20 → 39`，且 dnsmasq / dropbear / hostapd / v3httpd 的 `TracerPid` 全部重新指向 nerepair。

教训（已入 C-400）：**当大多数尝试预期会失败时，「尝试次数上限」不是「工作量上限」。**

## §4 判决实验的设计（U-AM）

同一份源码两个构建，唯一差别是进程里有没有 32 B 的 q 寄存器帧存储：

| 臂 | 构建 | 帧内 q 站（capstone 普查） |
|---|---|---|
| `vsent_cand` | `-DARM_CAND`：一个真正吃 `double` 的变参函数 | **4 × `stp qN,qN+1`**（变参 FP 序言，正是 C-283 的签名成分） |
| `vsent_zero` | 同源去掉该函数，`-mno-implicit-float` + 无变参 libc + 无 printf | **0**（运行期；仅剩 musl `__init_libc` 启动帧） |

每轮迭代：先在栈上手工格式化一个缓冲区，再走各自的调用路径，然后扫描自己栈窗口 `[sp-8K, sp)` 找 32 B 记录 `{A,0,{len,ip},0}`。

## §5 判决实验第一轮：**窗口无信息**

- 双臂并发 600 s（00:52:43–01:02:43），各 **1,559,858 / 1,563,200** 次迭代；
- 同时 PC 侧 3×800 pps UDP 洪水（600 s，与历史 ug1 同规格）；
- 结果：**cand 0 事件 / zero 0 事件**。

按本项目纪律，**阳性对照（cand）沉默 ⇒ 该窗口的写入者没有对本进程投递**，因此这一轮**既不能证实也不能证伪**「零候选 ⇒ 零崩溃」。可能原因（未区分）：

1. boot 相关强度（C-288：同一台机器跨 boot 的 λ 可差 12–50×），本 boot 对「单候选、每 0.4 ms 重写一次」的进程不投递；
2. 候选形态：本受害者的 4×stp q 是**连续 run**，按候选律只贡献 run 末 1 个候选，且地址恒定，强度远低于 vam13 的 `stride 16` 多地址流；
3. 探测器/窗口问题未排除（需一次「人为埋记录」的自检）。

下一轮（已明确，未执行）：先做探测器自检 → 用 vam13 式多地址散列流把 cand 臂的候选数抬到 8–32 → 只在 cand 臂出事件的窗口里比 zero 臂；功率按 C-387 预算（2× 差异需 ~250k 次调用/臂）。

## §6 本轮教训

1. **编译开关要验不要信**：`-mgeneral-regs-only` 在 zig 的 aarch64 后端是静默 no-op；判据永远是 capstone 普查结果。
2. **变参 libc 是隐藏的候选源**：`open`/`execl`/`poll`/`usleep` 这类平凡封装各自带 4×stp-q 序言，谁在关键路径上谁就是候选。
3. **上限要按「成功」计**：按尝试计的上限，在预期大量失败时会退化成 0 覆盖。
4. **0/0 不是结论**：没有阳性对照的窗口，任何「零事件」都不构成证据。
