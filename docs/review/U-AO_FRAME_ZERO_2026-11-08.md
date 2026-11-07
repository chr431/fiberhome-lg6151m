# U-AO（2026-11-08）· 帧候选归零工具升级 + 上网面四组件落地

> 目标：把上网面组件打到**帧内 q 候选 = 0**，并在生产上验证无回归。

## §1 工具升级：fcz_tramp2（PT_LOAD 注入）

`fcz_tramp.py` 要求"identity-mapped 可执行段 + 尾部 ≥256 B 空隙"，dnsmasq 满足、busybox 不满足
（RX 段尾到下一个 LOAD 只有 1408 B，而 399 站需要 ~6.5 KB）。新增能力：

- 把 trampoline 追加到**页对齐的文件尾**，并把一条空闲 program header（PT_GNU_RELRO）**改写成新的 PT_LOAD(RX)**；
- trampoline 编码改为 `fmov x16,dN` + `umov x17,vN.d[1]` + `stp x16,x17,[base,#off]`（语义等价的 16 B 存储），
  超出 `stp` 立即数范围（±504）时先 `add/sub x18, base, #imm` 再以 x18 为基址。

## §2 四组件结果（capstone 帧普查，按 .text 逐条指令）

| 组件 | 原帧内 q 站 | 补丁后 | 说明 |
|---|---|---|---|
| busybox (`gw/bin/busybox`) | 399 | **0** | 剩 48 条 `str d`（8 B，非候选 C-379） |
| dropbear | 66 | **0** | 剩 2 条 `str d` |
| wpad/hostapd | 83 | **0** | 剩 5 条 `str d` |
| dnsmasq | 17 | **0** | 剩 4 条 `str d` |

## §3 踩到的坑：AArch64 的 d 寄存器不是 q 的高半

第一版把 `str qN,[base]` 改写成 `str dN` + `str d(N+1)`，看起来天经地义——**错的**：
在 AArch64 上 `d0..d31` 是 **V0..V31 的低 64 位**，`d1` 不是 `q0` 的高半（那是 `v0.d[1]`）。
后果：busybox 补丁版把 `awk 'BEGIN{print 6*7}'` 算成 **0**（stock 是 42），而"看起来"一切正常。
用 `umov x17, vN.d[1]` 取高半后恢复 42 == 42。**这类错误只有功能电池能抓。**

## §4 生产替换与观测

| 组件 | 方式 | 观测 | 结果 |
|---|---|---|---|
| dnsmasq | bind-mount + 5 s DNS 探针看门狗（20 min） | `dnsq` 探针 `rcode=0 ancount=3`，进程 2 个存活 | 通过（窗口内自动回滚从未触发） |
| dropbear | bind-mount + 重启监听 + 自检回滚 | 新建 SSH 连接成功；监听进程 exe = 补丁版 `1005be5b` | 通过（重启瞬间中断 ~5–10 s） |
| wpad/hostapd | bind-mount + 重启 + 自检回滚 | 两个 hostapd 均为补丁版 `6d53d353`；`iw` 显示 ra0/rai0 `ssid MyHome type AP`；dmesg 有 BCN_UPDATE | 通过（关联数未复核，见 §6） |
| gw busybox | bind-mount + 功能电池 + 幂等脚本双跑，失败即回滚 | 电池 12/12 通过；`v6_reconcile`/`cfg_heal` 各跑两遍 rc=0/0 → **保留**（KEEP） | 通过 |

## §5 关键教训

1. **"重启服务"不等于"换了二进制"**：`/etc/init.d/dropbear restart` 与 `wpad restart` 都**没有**真正替换运行中的监听进程
   （`/proc/<pid>/exe` 仍是旧 md5）。必须按 pid 核对 exe 的 md5，或者显式 kill 监听进程再拉起。
2. **PT_GNU_RELRO 被征用**：新的 PT_LOAD 占用了 RELRO 头，等于放弃 RELRO 保护。静态 musl 程序不受影响，
   但这条必须写进限制。
3. **补丁正确性只能靠功能电池**：d 寄存器别名错误不会崩、不会报错，只会让算术悄悄变成 0。

## §6 限制与未完成

- x16/x17（及大偏移时的 x18）活性是**按 ABI 推理**，未逐站点证明；不过站点全是函数序言/尾部的保存指令，实测四组件均无异常。
- wpad 交换后**关联客户端数未复核**（`iw station dump` 为 0），AP 信标由 dmesg `BCN_UPDATE` 佐证。
- 本轮观测窗较短（分钟级），长窗（≥6 h）与崩溃率 A/B 仍未做。
- `/bin/busybox`（908 条崩溃的那个）尚未替换。
