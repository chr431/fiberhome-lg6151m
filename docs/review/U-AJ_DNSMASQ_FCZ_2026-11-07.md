# U-AJ（2026-11-07 深夜）· trampoline 工具落地 + dnsmasq 帧内候选归零（第一阶段第 3 步）

> 目标：把 dnsmasq 做到"帧内 q 候选 = 0"，并验证功能等价。第 1/2/4 步（守护加固、脚本幂等复核、wpad/dropbear）本轮**未做**。

## §0 结果

1. **工具打通**：`fcz_tramp.py` —— 在可执行 PT_LOAD 的尾部空隙（本机 dnsmasq: 0x3cf08 起 1,704 B）写入 trampoline，
   把每个 `str q` / `stp q` 改成 `b` 跳转，trampoline 用 **语义等价** 的 `fmov x16,dN` + `mov x17,vN.d[1]` + `stp x16,x17`
   完成原写入，再 `b` 回原位+4。不新增段、不改 shdr、文件大小不变（只扩 p_filesz/p_memsz）。
2. **dnsmasq 帧内 q 候选 17 → 0**（`frame_census`：帧内 SIMD 21 → 4，剩下的 4 条是 `str d`，按 C-379 不构成候选）。
3. **功能等价**：`--test` 语法检查两版都 OK；最小 DNS A 查询（自建 `/data/repro/dnsq`）两版结果逐字节一致
   （`rcode=0 ancount=1 A=10.9.9.9`，400/400 次）；两版进程在负载后均存活；**生产 dnsmasq 全程未受影响**（pid 数不变）。

## §1 改动清单（可复现）

| 件 | 说明 | md5 |
|---|---|---|
| `tmpfiles/uz/fcz_tramp.py` | 工具：定位站点→生成 trampoline→扩段→打补丁 | — |
| `tmpfiles/uz/enc_check.py` | 指令编码自检（capstone 反汇编回读） | — |
| `tmpfiles/uz/dnsmasq_stock` | 原版（rp103_rootfs） | b69fd3a8 |
| `tmpfiles/uz/dnsmasq_fcz` | 补丁版（17 站 trampoline，288 B） | 64525439 |
| `tmpfiles/uz/dnsq.c` | 最小 DNS 客户端（功能电池用） | — |
| 设备 | `/data/repro/dnsmasq_fcz`、`/data/repro/dnsq`、`/data/repro/dm_test.conf` | — |

## §2 风险与未验证面

- **x16/x17 占用**：trampoline 用 x16/x17（IP0/IP1）做中转，**未做逐站点活跃性证明**。
  dnsmasq 的 17 个站点全在变参序言（`sub sp` 之后、首个 `bl` 之前），实测功能无异常；但这是**未证明的假设**。
- 覆盖测试只做了 DNS A 查询与语法检查；**DHCP/TFTP/其他记录类型未测**。
- 因此**暂不替换生产 dnsmasq**。替换时须带**自动回滚看门狗**（新实例 X 秒内死亡 2 次 → 立即回退原版并解除）。

## §3 下一步（按序）

1. **生产替换 + 看门狗**：`dnsmasq_fcz` 顶替 30–60 min，观察 DNS/DHCP 客户端报错与 NE 台账；异常即回滚（预计中断 <2 s）。
2. 用同一工具做 **wpad(107 站) / dropbear(66 站)**；wpad 需先准备 WiFi 关联回归测试。
3. 第 1 步（nerepair 重扫缺陷）与第 2 步（脚本幂等复核）仍待做——它们覆盖 95% 的崩溃面，性价比高于继续扩大隐身面。