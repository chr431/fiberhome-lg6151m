#!/usr/bin/env python3
"""deploy.py v2.46 -- single source of truth for PC<->CPE deployment + drift guard.

v2.46 (2026-11-08 U-AL 心跳去 shell 化): MANIFEST +gw/bin/hbfeed(/data/gw/hbfeed)
  —— 内核 healthdog 心跳改由该静态二进制写, 旧的 healthdog.sh 里 shell 心跳只在
  hbfeed 缺席时回退。部署顺序: hbfeed 二进制 → healthdog.sh(v1.7)。
v2.45 (2026-11-03 收束轮): EXTRA_KEEP +slotguard.arm +nerepair.xrep —— 双钥匙布防的
  运行期标记(设备侧创建, 非部署件)。rc.extend v3.9 注释引用 slotguard.arm, 未收录时
  doctor 报 dispatcher UNKNOWN => DRIFT(1) 误报; 本行修复。PC 侧工具, 无设备部署。
v2.44 (2026-11-03 兜底加固轮; 注记追平): MANIFEST +gw/bin/slotguard +gw/slotguard_launch.sh
  +gw/slotguard.conf(热槽消毒器; 部署顺序=二进制→launcher/conf→svc_lib/rc.extend)。
v2.43 (B4 消融轮): MANIFEST +gw/mod_mask.sh(boot 期模块加载遮罩 enabler; 由 babysit
  v3.1 于 preinit 阶段调用, 读 /data/gw/ablation.mask 决定遮罩集; 遮罩文件本身为
  运行态实验变量走 put 通道不入库)。
v2.42 (A1 far-infra 轮): MANIFEST +gw/bin/coreaddr(ELF core note 头 FAR/PC 解析件,
  core_meta.sh v1.13+ 的运行时依赖, 助手失败回退空列) +gw/bin/kmsglog(/dev/kmsg
  持久镜像守护: 写前水位守卫/8MBx2 轮转/写失败游标回卷; rc.extend v3.8+ 自启)。
  (登记列此前停在 2.40 而文件注记已有 v2.41, 本轮追平。)
v2.41 (M4 G2 配置漂移自愈轮): MANIFEST +gw/cfg_heal.sh(配置漂移自愈器 —— 只做
  "发现漂移 + 调度既有施加器重建": 聚合/NAT/FORWARD 走 wan_agg.sh --reapply,
  端口映射/WAN 纵深守卫走 fw_apply.sh apply, br-lan 成员走 brctl addif; 自身不持
  netcfg 写锁、无新守护、正常态 0 次重建; 台账 /data/gw/logs/cfg_heal.tsv)。
v2.40 (M1 台账轮): MANIFEST +gw/incident_ledger.sh(事故台账归一+分级留存 seal; 由
  log_keeper 5min 块 fork, 无新守护) +gw/retention_audit.sh(留存审计: 完整性/seq
  缺口对账/各 tier 最老龄 vs 合同阈值, 只读可反复跑)。
v2.39 (M2 状态真值总线轮): MANIFEST +gw/fast_watch.sh(唯一 1s 高频循环) +gw/state_edge_lib.sh
  (边缘台账契约单一实现: 字段位置+id 常量+解析/写入) +gw/www/api_state.sh(state/render/lag/state_ev);
  -gw/avail_watch.sh(被取代。实测: 其边缘行格式与 sampler 的字段位置假设不匹配, 防假绿机制静默失效)。
v2.38 (M3 服务中断轮): MANIFEST +gw/svc_outage.sh(设备侧服务中断台账消费者: 读
  fast_facts.tsv 1s 事实流 -> svc_outages.tsv/svc_daily.tsv; 不采样、非常驻)。
v2.37 (M4 soak 轮): MANIFEST +gw/soak_checkpoint.sh(30d soak 每日 checkpoint; 由
  log_keeper 5min 块 fork 驱动, 非常驻守护)。
v2.36 (判据审计轮): MANIFEST +gw/avail_watch.sh(秒级边缘侦测器)。
v2.35 (vaguard 退役轮): +ssh_write_file 分块写(900KB/块, 首块 cat> 后续 cat>>),
     push/put 两通道同换 —— busybox 级 1.6MB 大件免疫 dropbear >1.2MB 单次
     stdin 写入杀会话陷阱(AGENTS 陷阱表, 1.03MB 实测可过)。
v2.34 (时间源统一轮): EXTRA_KEEP +logs(doctor 对 rc.extend 引用 /data/gw/logs
     目录的误报)。[台账追平: 当时 bump 脚本漏写版本列, 注记先行版本列停在
     2.33 —— vercheck v1.7 的注记-版本一致性护栏即为此类而设]
v2.33 (质量轮, 审计 P0/P1): (1) push() REFUSED/MD5-MISMATCH 计入退出码 —— 原实现
     部分失败甚至全部拒送仍 exit 0, CI 把失败部署判成功(正是本工具要消灭的
     "fix experiments silently never run" 形态); (2) post-deploy selftest 超时
     120s→900s 且捕获 TimeoutExpired(103 测试/296 次 SSH exec 常态远超 120s,
     原实现部署成功却以 traceback 收场); (3) push_serial 目标侧改 tmp+md5 门禁
     +原子 mv(与 push/put 同款; 原直写最终路径, 串口弱网重试窗口内设备上是
     已 chmod +x 的残件); (4) connect() 指纹不匹配(PinPolicy 检出中间人)不再
     被裸 except 吞成 "no mgmt path" —— 立即中止并给出真实告警; (5) put()
     校验 --mode 八进制与 remote 字符集, attic() 对设备侧文件名 shlex.quote
     (strays 数据源是设备 ls 输出, 属不可信输入); (6) MANIFEST +gw/bin/stackdump
     (core_meta v1.7+ 的运行时依赖, 原靠手工推送 = 部署不可重现点);
     (7) MANIFEST -gw/udhcpc_eth1.script -gw/wedge_watch.sh -gw/night_report.sh
     (零消费方死件; 详见提交说明)。
v2.32 (LAN v6 轮, 台账先行/头注本次追平): MANIFEST +gw/v6_reconcile.sh +gw/www/api_v6.sh。
v2.31 (SIGSEGV §8.13): MANIFEST -gw/bin/dpquar.ko -gw/bin/dpclamp.ko —— 旧内核
     修复栈整体退役(源码/产物/构建脚本同批删除, 可经 git 历史取回)。
v2.30 (avail round): MANIFEST +gw/avail_sampler.sh +gw/www/api_avail.sh
     (component availability system P1; AVAILABILITY_DESIGN).
v2.29 (USB round): MANIFEST +gw/usb_mgr.sh +gw/www/api_usb.sh (USB-C
de   device-mode service layer).
# v2.28 (stale-list drain round): MANIFEST +gw/bin/dpclamp.ko (MOVABLE-page
clamp; complements dpquar).

v2.27 (SIGSEGV root-fix round): MANIFEST +gw/bin/dpquar.ko (dpmaif released-page
quarantine; see docs/SIGSEGV_ANALYSIS.md section 8). Manual insmod until the
7-day two-arm acceptance passes.
v2.26 (census round): MANIFEST +gw/bin/procmatch (pidof/pgrep drop-in).
v2.25 (SIGSEGV family round): MANIFEST +gw/bin/logcut (log_keeper delta()
replaces busybox awk arrays; see docs/SIGSEGV_ANALYSIS.md section 11).
v2.24 (batch3): MANIFEST +svc_lib.sh/netlock.sh (the shared supervision and
netcfg libraries must land before the daemons that source them).

Kills the version-drift failure class (2026-10-01 lesson: dispatcher script-name
drift made three fix experiments silently never run; /data/gw accumulated
rc_v3/v6/v7/min + wan_policy.sh.v5/.v6 corpses).

Rules:
  1. MANIFEST below is the ONLY deployment truth. Device files not in it go to
     attic/ on `attic`. Dispatcher (rc.extend.sh) may only reference manifest
     names.
  2. `push` refuses files that are tracked-but-dirty or untracked: only
     committed states deploy (git ls-files / git status enforced).
  3. Every deployed .sh gets a '#DEPLOY <git-short> <utc>' provenance stamp
     injected under the shebang (device-side self-identification: "did my fix
     even run" becomes one grep).
  4. `doctor` compares md5 both sides for every manifest entry, checks
     dispatcher references, reports drift. Exit 1 on drift (CI-able).
  5. Version registry (tools/VERSIONS.tsv) gates everything: every command
     runs `vercheck check` first (fail closed), `push` injects
     '#DEPLOY <name>:<ver> <hash> <utc>' so device copies self-identify,
     `snapshot` writes /data/gw/VERSIONS, `doctor` diffs it vs registry.

Usage:
  python tools/deploy.py doctor            # full drift report (md5 + versions)
  python tools/deploy.py push [name ...]   # deploy (default: all drifted)
  python tools/deploy.py attic             # move non-manifest /data/gw/*.sh to attic/
  python tools/deploy.py snapshot          # write /data/gw/{DEPLOY_MANIFEST,VERSIONS}
"""
import sys, os, re, hashlib, subprocess
import datetime
import shlex

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 凭证外置: _local/secrets/device_local.py (LG_SECRETS_DIR 可覆盖)
SECRETS = os.path.abspath(os.environ.get("LG_SECRETS_DIR")
                          or os.path.join(REPO, "..", "_local", "secrets"))
sys.path.insert(0, SECRETS)
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import device_local as D  # noqa: E402  (from _local/secrets/)
import paramiko           # noqa: E402
import vercheck           # noqa: E402  (pure-stdlib; registry single source)
import lgssh              # noqa: E402  (v2.11: PinPolicy 主机密钥指纹钉死复用)

MGMT_CANDIDATES = ["192.168.9.1", "192.168.1.1", "192.168.8.1", "192.168.3.75"]
# 9.1 = v3 br-lan (current), 1.1 = v2 factory LAN, 8.1/3.75 = legacy fallbacks

# local (relative to repo) -> device path. Order = boot-time order.
MANIFEST = [
    ("gw/rc.extend.sh", "/data/rc.extend.sh"),         # slot dispatcher (boot entry)
    ("gw/toolchain_init.sh", "/data/gw/toolchain_init.sh"),  # static userland bootstrap (P2)
    ("gw/svc_lib.sh", "/data/gw/svc_lib.sh"),           # batch3: shared supervision/lock/hb/parsers
    ("gw/netlock.sh", "/data/gw/netlock.sh"),           # batch3: route/firewall writer serialization
    ("gw/bin/busybox", "/data/gw/bin/busybox"),         # static busybox 1.36.1 applets (P2)
    ("gw/bin/ip", "/data/gw/bin/ip"),                   # static iproute2 6.3.0 (P2)
    ("gw/bin/logc", "/data/gw/bin/logc"),               # static syslog collector (P1)
    ("gw/bin/logcut", "/data/gw/bin/logcut"),           # static anchor-tail cutter (replaces awk arrays)
    ("gw/bin/procmatch", "/data/gw/bin/procmatch"),     # static pidof/pgrep (printf-free /proc scan)
    ("gw/v3_rc10.extend.sh", "/data/gw/rc19.sh"),         # rc19v2: br-lan+wifi+wan stack
    ("gw/usb_mgr.sh", "/data/gw/usb_mgr.sh"),             # USB-C device-mode service mgr (rndis0->br-lan + switches)
    ("gw/avail_sampler.sh", "/data/gw/avail_sampler.sh"), # component availability sampler (log_keeper-driven; avail round)
    ("gw/fast_watch.sh", "/data/gw/fast_watch.sh"),     # 1s state-truth bus (M2 sensor / M3 facts / GUI+LED source)
    ("gw/state_edge_lib.sh", "/data/gw/state_edge_lib.sh"), # edge ledger contract (single impl shared by producer+consumer)
    ("gw/bin/tcpok", "/data/gw/bin/tcpok"),             # connect-only liveness probe (avail_watch gui.serve; log-free)
    ("gw/wifi_macplan.sh", "/data/gw/wifi_macplan.sh"),  # factory MAC plan (wifi_up BSSIDs + api uplink native-MAC restore; v1.29 split)
    ("gw/wifi_autoch.sh", "/data/gw/wifi_autoch.sh"),    # auto-channel scanner (wifi_up CH=0 path; v1.29 split)
    ("gw/wifi_up.sh", "/data/gw/wifi_up.sh"),      # AP bring-up (factory recipe)
    ("gw/guest_fw.sh", "/data/gw/guest_fw.sh"),    # guest-net L2/L3 isolation (vendor wifiguest.sh recipe)
    ("gw/wan_agg_lib.sh", "/data/gw/wan_agg_lib.sh"),  # aggregation engine+conf library (sourced by wan_agg; v3.0 split)
    ("gw/wan_eth.sh", "/data/gw/wan_eth.sh"),  # wired-WAN iface keeper (lease/NAT watchdog; split from wan_agg ensure_lease)
    ("gw/wan_agg.sh", "/data/gw/wan_agg.sh"),       # dual-uplink aggregation supervisor (v3.0+, supersedes wan_policy2)
    ("gw/agg_pins.default", "/data/gw/agg_pins.default"),  # MAC-pin table factory baseline (read-only, NO MACs);
                                                          #   live /data/gw/agg_pins.conf is device-side (EXTRA_KEEP),
                                                          #   seeded from this baseline only when absent (wan_agg v2.34)
    ("gw/bin/multiwan_ctl", "/data/gw/multiwan_ctl"),     # vendor multiwan ioctl control (zig, links libfhdrv_net_api)
    ("gw/bin/fhstub.so", "/data/gw/fhstub.so"),        # FH symbol stubs: load libfhdrv_net_api standalone
    ("gw/udhcpc_wan.script", "/data/gw/udhcpc_wan.script"), # WAN udhcpc event hook (iface-agnostic)
    ("gw/healthdog.sh", "/data/gw/healthdog.sh"),    # userspace heartbeat (v1.7: arming/supervision only)
    ("gw/bin/hbfeed", "/data/gw/hbfeed"),            # kernel healthdog heartbeat feeder (v1.0: crash-immune by construction; must deploy BEFORE healthdog.sh v1.7)
    # v2.23 (P0-2): preinit runs /data/rescue/babysit.sh — the old target
    # /data/gw/babysit_v2.sh was never executed, so babysitter fixes could not
    # reach the device through deploy.py at all.
    ("gw/v3_babysit_v2.sh", "/data/rescue/babysit.sh"),   # boot babysitter (preinit)
    ("gw/mod_mask.sh", "/data/gw/mod_mask.sh"),      # B4 module-load mask enabler (babysit v3.1 hook)
    ("gw/boot_gate.sh", "/data/gw/boot_gate.sh"),      # boot health gate (P0-2; boot.done/healthy/TRY_A)
    ("gw/core_meta.sh", "/data/gw/core_meta.sh"),      # core_pattern metadata wrapper (P1-2/P1-5)
    ("gw/wifi_guard.sh", "/data/gw/wifi_guard.sh"),   # BA-stall auto-recovery
    ("gw/bin/wpapmk", "/data/gw/wpapmk"),          # WPA passphrase->PMK (fh hostapd only eats wpa_psk)
    ("gw/bin/mipc_cellular", "/data/gw/mipc_cellular"),  # cellular MIPC direct CLI (P1 engine base)
    ("gw/mipc_dial_trace.sh", "/data/gw/mipc_dial_trace.sh"),  # 5G dial forensics
    ("gw/dial_5g.sh", "/data/gw/dial_5g.sh"),      # production 5G dialer
    ("gw/ccmni_up.sh", "/data/gw/ccmni_up.sh"),    # MIPC dial+ccmni landing (netagent-lite; shared by dial_5g/dial_keeper)
    ("gw/v2_access.sh", "/data/gw/v2_access.sh"),    # slot-B serial/SSH hardening
    ("gw/consfeed.sh", "/data/gw/consfeed.sh"),      # v2 console feeder (spawned by v2_access)
    ("gw/dial_variant.sh", "/data/gw/dial_variant.sh"),   # 5G dial param experiments (iptype/apn/plmn)
    ("gw/capture_ubus.sh", "/data/gw/capture_ubus.sh"),   # one-shot stock-dial ubus monitor capture
    ("gw/rc_netfh.sh", "/data/gw/rc_netfh.sh"),       # route A: FH modem-stack env (minimal army)
    ("gw/radvd.conf", "/data/gw/radvd.conf"),        # IPv6 SLAAC+RDNSS advert (FH radvd 1.6)
    ("gw/v6_reconcile.sh", "/data/gw/v6_reconcile.sh"),  # LAN v6 reconcile (ULA/NAT66/radvd; idempotent, any uplink with global v6)
    ("gw/led_mgr.sh", "/data/gw/led_mgr.sh"),        # stock-style LED state supervisor (visual-mapped GPIOs)
    ("gw/bin/v3httpd", "/data/gw/v3httpd"),           # gateway GUI http server (:80)
    ("gw/www/api_sys.sh", "/data/gw/www/api_sys.sh"),   # API system-domain module (lazy-loaded; v2.75 split)
    ("gw/www/api_wifi.sh", "/data/gw/www/api_wifi.sh"), # API wifi-domain module (lazy-loaded; v2.75 split)
    ("gw/www/api_lan.sh", "/data/gw/www/api_lan.sh"),   # API LAN/DHCP/fw-domain module (lazy-loaded; v2.75 split)
    ("gw/www/api_agg.sh", "/data/gw/www/api_agg.sh"),   # API agg+uplink-domain module (lazy-loaded; v2.75 split)
    ("gw/www/api_cell.sh", "/data/gw/www/api_cell.sh"), # API cellular-domain module (lazy-loaded; v2.75 split)
    ("gw/www/api_sms.sh", "/data/gw/www/api_sms.sh"),   # API sms-domain module (lazy-loaded; v2.75 split)
    ("gw/www/api_usb.sh", "/data/gw/www/api_usb.sh"),   # API usb-domain module (USB-C device-mode switches; USB round)
    ("gw/www/api_avail.sh", "/data/gw/www/api_avail.sh"), # API avail-domain module (90d bars/incidents/coverage; avail round)
    ("gw/www/api_state.sh", "/data/gw/www/api_state.sh"), # API state-bus module (state/render/lag/state_ev; M2 round)
    ("gw/www/api_v6.sh", "/data/gw/www/api_v6.sh"),   # API IPv6 LAN module (v6 status/v6_set; LAN v6 round)
    ("gw/www/api.sh", "/data/gw/www/api.sh"),        # JSON endpoints (core router; sources domain modules)
    ("gw/www/index.html", "/data/gw/www/index.html"),    # console page
    ("gw/www/style.css", "/data/gw/www/style.css"),     # theme
    ("gw/www/app.js", "/data/gw/www/app.js"),        # SPA router+pages (v2.0)
    ("gw/fw_apply.sh", "/data/gw/fw_apply.sh"),       # port-fwd/DMZ/block installer (boot+api)
    ("gw/cellular_replay.sh", "/data/gw/cellular_replay.sh"),# cellular band/cell-lock boot replay
    ("gw/dial_keeper.sh", "/data/gw/dial_keeper.sh"),        # P2: fallback dial keeper (mobilenetwork-independent)
    ("gw/bin/shmsnap", "/data/gw/shmsnap"),          # cfgmgr tree shm snapshot tool
    ("gw/ntp_keeper.sh", "/data/gw/ntp_keeper.sh"),    # hourly NTP keeper (no RTC battery)
    ("gw/reboot_sched.sh", "/data/gw/reboot_sched.sh"),  # scheduled reboot (default daily 04:00)
    ("gw/traffic_logger.sh", "/data/gw/traffic_logger.sh"),  # 流量采样器(5min 增量, 周/月图表数据源)
    ("gw/webs_revive.sh", "/data/gw/webs_revive.sh"),   # stock GUI revival (manual, self-contained)
    ("gw/fan_mgr.sh", "/data/gw/fan_mgr.sh"),        # stock-ladder thermal fan supervisor
    ("gw/fan_mode.conf", "/data/gw/fan_mode.conf"),     # performance | silent
    ("gw/bin/healthdog.ko", "/data/gw/healthdog.ko"),
    ("gw/bin/nerepair", "/data/gw/bin/nerepair"),
    ("gw/bin/stackdump", "/data/gw/bin/stackdump"),   # fault-time stack window (core_meta v1.7+ dep; v2.32 manifest member)
    ("gw/bin/coreaddr", "/data/gw/bin/coreaddr"),   # ELF core note-head FAR/PC parser (core_meta v1.13+ dep; A1 far-infra)
    ("gw/bin/kmsglog", "/data/gw/bin/kmsglog"),     # persistent /dev/kmsg mirror (8MBx2, write-guard, cursor-safe; rc.extend v3.8+ autostart)
    ("gw/nerepair_launch.sh", "/data/gw/nerepair_launch.sh"),
    ("gw/bin/slotguard", "/data/gw/bin/slotguard"),        # hot-slot sanitizer (fallback-hardening round)
    ("gw/slotguard_launch.sh", "/data/gw/slotguard_launch.sh"),  # svc_lock single-instance launcher
    ("gw/slotguard.conf", "/data/gw/slotguard.conf"),      # slot whitelist; ships observe-only
    ("gw/bin/v3_fix.ko", "/data/gw/v3_fix.ko"),
    ("gw/bin/v3_steth.ko", "/data/gw/v3_steth.ko"),
    ("gw/defaults.conf", "/data/gw/defaults.conf"),
    ("gw/watchdog.sh", "/data/gw/watchdog.sh"),  # L13: continuous invariant monitor
    ("gw/log_keeper.sh", "/data/gw/log_keeper.sh"),  # log persistence daemon (syslog/dmesg mirror + /tmp snapshots)
    ("gw/soak_checkpoint.sh", "/data/gw/soak_checkpoint.sh"),  # 30d soak 每日 checkpoint + 开机台账 (R4.2/R4.3; log_keeper fork-driven, 非常驻)
    ("gw/svc_outage.sh", "/data/gw/svc_outage.sh"),  # 服务中断台账消费者 (M3/R3.3-R3.5; 读 fast_facts.tsv, 不采样非常驻)
    ("gw/incident_ledger.sh", "/data/gw/incident_ledger.sh"),  # 事故台账归一+分级留存 (M1/R1.1-R1.6; log_keeper 5min fork, 无新守护)
    ("gw/retention_audit.sh", "/data/gw/retention_audit.sh"),  # 留存审计/证明 (M1/R1.3-R1.5; 只读, 一条命令可反复跑)
    ("gw/cfg_heal.sh", "/data/gw/cfg_heal.sh"),  # 配置漂移自愈 (M4 G2/R4.1; 只发现+调度既有施加器, 无新守护, 不持 netcfg 锁)
    ("gw/core_trap.sh", "/data/gw/core_trap.sh"),  # daily user-space core capture window (P3)
    ("gw/diag_dump.sh", "/data/gw/diag_dump.sh"),  # one-shot redacted diagnostics bundle
    ("gw/zz_data_hook", "/data/build/rootfs/etc/init.d/zz_data_hook"),     # hook-slot watchdog (stethoscope)
]

DEVICE_SET = {remote for _, remote in MANIFEST}
# runtime tools that live in /data/gw but are not part of the deploy set
EXTRA_KEEP = ["DEPLOY_MANIFEST", "ppe_reg",
              "portal_auth", "restore_wan.sh",
              "bin", "sbin",       # static toolchain dirs (P2; toolchain_init.sh owns them)
              "settings.conf",   # device-side sparse override of defaults.conf (api gw_set; not deployed)
              "agg_pins.conf",   # 含用户MAC的钉死表: 设备侧自管(模板见 agg_pins.conf.example)
              "dropbear_keys",   # rc.extend v1.8 唯一属主启动的宿主密钥目录(设备侧生成)
              "shadow.override", # rc.extend v1.9 bind 的 shadow 覆盖(rotate_toor 生成的运行态)
              "shadow.override.bak",  # rc.extend v2.1 回退存档(rotate_toor v1.4 维护)
              "DO_UBUS_CAP", "MODE.fh",  # rc.extend.sh 运行时模式标记(dispatcher引用, 非脚本)
              "boot_attempts.tsv",       # rc.extend v2.6 boot 尝试台账(运行时追加)
              "healthdog.forensic",      # v2.6 healthdog FORENSIC 打印 opt-in marker
              "slotguard.arm",   # v2.45: slotguard 布防第二钥匙(设备侧创建; rc.extend v3.9 注释引用)
              "nerepair.xrep",   # v2.45: nerepair X1/X2/X3 布防钥匙(设备侧创建)
              "logs"]                    # /data/gw/logs 目录(rc.extend/watchdog 台账落点, dispatcher 引用)
MD5_LINE = re.compile(r"^([0-9a-f]{32})  (.*)$", re.M)


def sh(cmd, timeout=30):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                          timeout=timeout, cwd=REPO).stdout.strip()


def connect(tries=2):
    import time
    # v2.10: env 覆盖支持(与 lgssh 凭证链对齐) — 轮换窗口期 device_local 已是新
    # 口令而设备仍是旧口令, rotate_toor 经 LG_TOOR_PASS 注入旧口令调用本工具
    hosts = [os.environ["LG_HOST"]] if os.environ.get("LG_HOST") else MGMT_CANDIDATES
    user = os.environ.get("LG_TOOR_USER") or D.TOOR_USER
    pw = os.environ.get("LG_TOOR_PASS") or D.TOOR_PASS
    for _ in range(tries):
        for ip in hosts:
            try:
                c = paramiko.SSHClient()
                # v2.11: 指纹钉死(lgssh.PinPolicy, 见 lgssh v1.3); 未配置指纹时兼容旧行为
                c.set_missing_host_key_policy(
                    lgssh.PinPolicy() if lgssh.PIN else paramiko.AutoAddPolicy())
                c.connect(ip, port=22, username=user, password=pw,
                          timeout=10, allow_agent=False, look_for_keys=False,
                          banner_timeout=20)
                return c, ip
            except paramiko.SSHException as e:
                # v2.32: 指纹钉死检出中间人时不静默轮换候选地址重试 —— 立即中止。
                # 其余 SSHException(banner 超时等)与旧式不可达同路 continue。
                if "fingerprint mismatch" in str(e):
                    sys.exit("!! %s host key fingerprint mismatch -- possible MITM, "
                             "refusing to continue: %s" % (ip, e))
                continue
            except Exception:
                continue
        time.sleep(2)
    sys.exit("!! no mgmt path to CPE (tried %s)" % hosts)


def ssh_cmd(c, cmd, timeout=25, stdin_data=None):
    si, so, se = c.exec_command(cmd, timeout=timeout)
    if stdin_data is not None:
        si.write(stdin_data)
        si.flush()
        si.channel.shutdown_write()
    return so.read().decode(errors="replace")


def ssh_write_file(c, remote, data, chunk=900 * 1024):
    """v2.35: 分块写入远端文件(首块 cat >, 后续 cat >>)。
    >1.2MB 的单次 stdin 写入会杀 dropbear 会话(AGENTS 陷阱表, 1.03MB 实测可过)
    —— busybox(1.6MB)级别的大件必须分块。返回 True=全部块写完。"""
    off, first = 0, True
    while off < len(data):
        part = data[off:off + chunk]
        cmd = ("cat > %s" if first else "cat >> %s") % remote
        si, so, se = c.exec_command(cmd, timeout=300)
        si.write(part)
        si.flush()
        si.channel.shutdown_write()
        if so.channel.recv_exit_status() != 0:
            return False
        first = False
        off += chunk
    return True


def remote_exists(c, path):
    return ssh_cmd(c, "[ -e %s ] && echo y" % path).strip() == "y"


def git_state(local):
    """('clean'|"DIRTY", 'tracked'|'UNTRACKED') for a manifest member."""
    rel = local.replace("/", "\\") if os.name == "nt" else local
    tracked = sh('git ls-files --error-unmatch "%s" 2>nul' % rel if os.name == "nt"
                 else 'git ls-files --error-unmatch "%s" 2>/dev/null' % rel) != ""
    dirty = sh('git status --porcelain -- "%s"' % local) != ""
    return ("DIRTY" if dirty else "clean"), ("tracked" if tracked else "UNTRACKED")


def stamp(local, data):
    """Inject/refresh '#DEPLOY <name>:<ver> <hash> <utc>' under the shebang
    (device copy only). Version comes from tools/VERSIONS.tsv -- registry
    misses are fatal (fail closed)."""
    if not local.endswith(".sh"):
        return data
    try:
        ver = vercheck.version_of(local)
    except KeyError:
        sys.exit("!! %s 无版本注册行(tools/VERSIONS.tsv) -- 先登记再部署" % local)
    hash_ = sh("git log -1 --format=%%h -- %s" % local) or "no-git"
    line = "#DEPLOY %s:v%s %s %s" % (local, ver, hash_,
                                     datetime.datetime.utcnow().strftime("%Y%m%dT%H%MZ"))
    text = data.decode("utf-8")
    lines = text.split("\n")
    if lines and lines[0].startswith("#!"):
        if len(lines) > 1 and lines[1].startswith("#DEPLOY"):
            lines[1] = line
        else:
            lines.insert(1, line)
    else:
        lines.insert(0, line)
    return "\n".join(lines).encode("utf-8")


def local_md5(path):
    try:
        return hashlib.md5(open(path, "rb").read()).hexdigest()
    except OSError:
        return None


def remote_md5s(c):
    out = ssh_cmd(c, "md5sum %s 2>/dev/null" % " ".join(r for _, r in MANIFEST))
    return {m.group(2): m.group(1) for m in MD5_LINE.finditer(out)}


def doctor():
    c, ip = connect()
    print("mgmt via %s   (UTC %s)\n" % (ip, datetime.datetime.utcnow().strftime("%F %T")))
    rem = remote_md5s(c)
    drift = []
    for local, remote in MANIFEST:
        lp = os.path.join(REPO, local)
        lm = local_md5(lp)
        rm = rem.get(remote)
        st, tr = git_state(local)
        # stamped copy differs from local by design; compare content minus stamp
        if lm is None:
            flag = "LOCAL-MISSING"
        elif rm is None:
            flag = "device-missing"
        elif local.endswith(".sh"):
            # running ash scripts must NOT be rewritten just for a stamp
            # (busybox reads scripts incrementally) -> compare content only
            dev_txt = ssh_cmd(c, "grep -v '^#DEPLOY ' %s 2>/dev/null | md5sum" % remote).split()[0]
            flag = "OK" if lm == dev_txt else "DRIFT"
        else:
            flag = "OK" if lm == rm else "DRIFT"
        marks = [x for x in (st, tr) if x not in ("clean", "tracked")]
        print("%-22s %-28s %-8s %-10s %s" % (local, remote, flag, st[:5], " ".join(marks)))
        if flag != "OK" or marks:
            drift.append((local, flag, marks))
    # dispatcher sanity: only manifest names referenced
    disp = ssh_cmd(c, "grep -oE '/data/gw/[A-Za-z0-9_.-]+' /data/rc.extend.sh | sort -u")
    allowed_refs = DEVICE_SET | {"/data/gw/" + k for k in EXTRA_KEEP}
    bad_refs = [r for r in disp.split() if r not in allowed_refs]
    print("\ndispatcher refs: %s%s" % (disp.replace("\n", " "), ("  !! UNKNOWN: %s" % bad_refs) if bad_refs else ""))
    # stray device scripts
    keep_base = {os.path.basename(r) for r in DEVICE_SET} | set(EXTRA_KEEP)
    strays = [s for s in ssh_cmd(c, "ls /data/gw/*.sh 2>/dev/null").split()
              if os.path.basename(s) not in keep_base]
    if strays:
        print("stray device scripts (attic candidates): %s" % " ".join(strays))
    # device VERSIONS vs registry (version-level drift, complements md5)
    reg = {r[0]: r[1] for r in vercheck.load_registry()}
    vout = ssh_cmd(c, "cat /data/gw/VERSIONS 2>/dev/null")
    stale = []
    for line in vout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] in reg and parts[1] != reg[parts[0]]:
            stale.append("%s device=v%s local=v%s" % (parts[0], parts[1], reg[parts[0]]))
    if stale:
        print("VERSIONS stale (%d): %s" % (len(stale), "; ".join(stale)))
        drift.extend(stale)
    c.close()
    if drift or bad_refs:
        print("\nVERDICT: DRIFT (%d issues)" % (len(drift) + len(bad_refs)))
        return 1
    print("\nVERDICT: CLEAN")
    return 0


def push(names=None):
    targets = MANIFEST
    if names:
        targets = [t for t in MANIFEST if t[0] in names or os.path.basename(t[1]) in names]
        if not targets:
            sys.exit("!! no manifest entry matches %s" % names)
    c, ip = connect()
    print("pushing via %s" % ip)
    refused = mismatch = 0
    for local, remote in targets:
        lp = os.path.join(REPO, local)
        st, tr = git_state(local)
        if st == "DIRTY" or tr == "UNTRACKED":
            print("REFUSED %-22s %s/%s -- commit it first" % (local, st, tr))
            refused += 1
            continue
        data = open(lp, "rb").read()
        if local.endswith(".sh"):
            assert b"\r\n" not in data, "CRLF in %s" % local
            # never rewrite a script whose content already matches (stamps are
            # deployed only alongside real changes; running ash reads lazily)
            dev_txt = ssh_cmd(c, "grep -v '^#DEPLOY ' %s 2>/dev/null | md5sum" % remote).split()[0] if remote_exists(c, remote) else None
            if dev_txt == hashlib.md5(data).hexdigest():
                print("%-22s -> %-26s SKIP (content equal, stamp-only)" % (local, remote))
                continue
        elif remote_exists(c, remote) and ssh_cmd(c, "md5sum %s" % remote).split()[0] == hashlib.md5(data).hexdigest():
            print("%-22s -> %-26s SKIP (identical)" % (local, remote))
            continue
        data = stamp(local, data)
        ssh_cmd(c, "mkdir -p %s" % os.path.dirname(remote))
        # v2.13(P2/PC-M1): 原子写 — tmp+md5门禁+mv(与 put() 同款)。原实现直写最终
        # 路径: 传输中断即留半截脚本, 开机 dispatcher 执行残件(弱网/串口噪声下实发过);
        # >1.2MB 单通道死亡时目标不再被触碰, 残件止于 .pushing(doctor 可见)。
        tmp = remote + ".pushing"
        want = hashlib.md5(data).hexdigest()
        try:
            got = "ABSENT"
            for attempt in range(1, 4):
                ssh_cmd(c, "rm -f %s" % tmp)
                ssh_write_file(c, tmp, data)   # v2.35: 分块写(大件免疫 dropbear 单写上限)
                got_out = ssh_cmd(c, "md5sum %s 2>/dev/null" % tmp).split()
                got = got_out[0] if got_out else "ABSENT"
                if got == want:
                    break
                print("  attempt %d: tmp md5 %s, retry" % (attempt, got))
            if got == want:
                ssh_cmd(c, "chmod +x %s && mv -f %s %s" % (tmp, tmp, remote))
                got_out = ssh_cmd(c, "md5sum %s 2>/dev/null" % remote).split()
                got = got_out[0] if got_out else "ABSENT"
        finally:
            ssh_cmd(c, "rm -f %s" % tmp)
        print("%-22s -> %-26s %s" % (local, remote, "OK" if got == want else "MD5-MISMATCH"))
        if got != want:
            mismatch += 1
    c.close()
    # v2.32: 部分失败必须反映在退出码(原实现隐式 return None -> exit 0 假成功)
    if refused or mismatch:
        print("!! push incomplete: %d refused, %d md5-mismatch" % (refused, mismatch))
        return 1
    return 0


def push_serial(names=None):
    """Deploy via the serial console daemon (serial_cmd.py) -- the only path
    when no network route to the CPE exists. b64 line-by-line + on-device
    decode + md5 verify. Text (.sh) files only."""
    import base64, subprocess as sp
    targets = [t for t in MANIFEST if t[0].endswith(".sh")]
    if names:
        picks = []
        for n in names:
            for t in targets:
                if t[0] == n or os.path.basename(t[1]) == n or t[0].startswith(n) or os.path.basename(t[1]).startswith(n):
                    picks.append(t)
        targets = picks
    def scmd(cmd, t=60):
        r = sp.run([sys.executable, os.path.join(REPO, "tools", "serial_cmd.py"), "--t", str(t), cmd],
                   capture_output=True, text=True, timeout=t + 40)
        return r.stdout
    for local, remote in targets:
        lp = os.path.join(REPO, local)
        data = open(lp, "rb").read()
        assert b"\r\n" not in data, "CRLF in %s" % local
        b64 = base64.encodebytes(data).decode().splitlines()
        scmd("rm -f /tmp/dp.b64")
        for i, chunk in enumerate(b64):
            out = scmd("echo %s >>/tmp/dp.b64" % chunk, 20)
            if i % 20 == 0:
                print("  %s: %d/%d" % (local, i + 1, len(b64)))
        want = hashlib.md5(data).hexdigest()
        # v2.1 (2026-10-03 教训: 串口噪声打坏 b64 行, 首推 v6.0 损坏上设备):
        # md5 失配自动整文件重推, 最多 3 次; 仍失配则醒目报错退出非零
        # v2.32 (P0): 目标侧 tmp+md5 门禁+原子 mv(与网络通道 push()/put() 同款)。
        #   原实现 `> %s` 直写最终路径: 重试窗口内设备上的目标文件一直是损坏
        #   内容且已 chmod +x —— 开机 dispatcher 执行残件正是 v2.13 修掉的事故
        #   形态, 而串口恰是弱网高发路径。失败分支的 .dp 未 chmod, 无残件风险。
        for attempt in range(1, 4):
            out = scmd("openssl base64 -d </tmp/dp.b64 > %s.dp 2>/tmp/dp.err; md5sum %s.dp" % (remote, remote), 30)
            got = [l for l in out.splitlines() if want in l]
            if got:
                scmd("chmod +x %s.dp; mv -f %s.dp %s" % (remote, remote, remote), 30)
                out = scmd("md5sum %s" % remote, 30)
                got = [l for l in out.splitlines() if want in l]
                if got:
                    break
                print("%-22s attempt %d post-mv MD5-MISMATCH -- rewriting whole file" % (local, attempt))
                continue
            print("%-22s attempt %d MD5-MISMATCH -- rewriting whole file" % (local, attempt))
            scmd("rm -f /tmp/dp.b64")
            for chunk in b64:
                scmd("echo %s >>/tmp/dp.b64" % chunk, 20)
        print("%-22s -> %-26s %s" % (local, remote, "OK" if got else "MD5-MISMATCH"))
        if not got:
            print(out[-200:])
            sys.exit(5)


def attic():
    c, ip = connect()
    keep_names = {os.path.basename(r) for _, r in MANIFEST}
    extra = EXTRA_KEEP   # runtime tools kept in place
    strays = [s for s in ssh_cmd(c, "ls /data/gw/ 2>/dev/null").split()
              if s not in keep_names and s not in extra and s.endswith(".sh")]
    if not strays:
        print("nothing to attic"); c.close(); return
    print("attic: %s" % " ".join(strays))
    # v2.32: strays 来自设备 ls 输出(不可信输入)—— 逐个 shlex.quote 再拼接
    ssh_cmd(c, "mkdir -p /data/gw/attic && cd /data/gw && mv %s attic/ 2>/dev/null"
            % " ".join(shlex.quote(s) for s in strays))
    print("kept in place: manifest + %s" % " ".join(sorted(extra)))
    c.close()


def snapshot():
    c, ip = connect()
    lines = ["# DEPLOY_MANIFEST written %s UTC" % datetime.datetime.utcnow().isoformat()]
    vlines = ["# VERSIONS (name<TAB>ver<TAB>device_md5<TAB>local_md5) written %s UTC"
              % datetime.datetime.utcnow().isoformat()]
    reg = {r[0]: r for r in vercheck.load_registry()}
    for local, remote in MANIFEST:
        lp = os.path.join(REPO, local)
        lm = local_md5(lp)
        rm = ssh_cmd(c, "md5sum %s 2>/dev/null" % remote).split()
        lines.append("%s  %s  local=%s" % (rm[0] if rm else "-", remote, lm or "-"))
        row = reg.get(local)
        vlines.append("%s\t%s\t%s\t%s" % (local, row[1] if row else "?",
                                          rm[0] if rm else "-", lm or "-"))
    body = "\n".join(lines) + "\n"
    ssh_cmd(c, "cat > /data/gw/DEPLOY_MANIFEST", stdin_data=body)
    ssh_cmd(c, "cat > /data/gw/VERSIONS", stdin_data="\n".join(vlines) + "\n")
    print(body)
    print("(device /data/gw/VERSIONS written; local diff via: vercheck.py device)")
    c.close()


def put():
    """标准文件推送接口: put <local> <remote> [--mode 755]
    二进制安全(ssh stdin 管道) + 原子替换(临时文件 + mv) + md5 强校验
    (写后即校验, mv 后复核, 3 次重试; 任何失败保持设备原文件不动).
    字节精确: 不注入 #DEPLOY 戳 -- 需要溯源戳的 manifest 文件走 push."""
    import time as _t
    argv = sys.argv[2:]
    mode = None
    if "--mode" in argv:
        i = argv.index("--mode")
        mode = argv[i + 1]
        del argv[i:i + 2]
    if len(argv) != 2:
        sys.exit("usage: deploy.py put <local> <remote> [--mode 755]")
    local, remote = argv
    if not os.path.isfile(local):
        sys.exit("!! 本地文件不存在: %s" % local)
    if mode is not None and not re.fullmatch(r"[0-7]{3,4}", mode):
        sys.exit("!! --mode 必须是八进制权限位(如 755), 得到 %r" % mode)
    if not remote.startswith("/"):
        sys.exit("!! remote 必须是以 / 开头的绝对路径(得到 %r)。"
                 "Git-Bash/MSYS 会把 /xx 转成 Windows 路径——调用时加 MSYS_NO_PATHCONV=1" % remote)
    # v2.32: remote 会以字符串拼接进远端 shell 命令 —— 只放行无元字符的绝对路径
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]*", remote):
        sys.exit("!! remote 含空格/shell 元字符(得到 %r) —— 拒绝拼接注入面" % remote)
    data = open(local, "rb").read()
    want = hashlib.md5(data).hexdigest()
    c, ip = connect()
    print("put %s -> %s:%s (%d bytes, md5 %s)" % (local, ip, remote, len(data), want))
    tmp = remote + ".putting"
    try:
        for attempt in range(1, 4):
            ssh_cmd(c, "rm -f %s" % tmp, timeout=10)
            try:
                rc = 0 if ssh_write_file(c, tmp, data) else 1   # v2.35: 分块写(>1.2MB 单写杀 dropbear)
            except Exception as e:
                print("  attempt %d: 通道异常 %r" % (attempt, e))
                _t.sleep(1)
                continue
            if rc != 0:
                print("  attempt %d: cat rc=%d err=%s" % (attempt, rc, se.read()[:120]))
                _t.sleep(1)
                continue
            if mode:
                ssh_cmd(c, "chmod %s %s" % (mode, tmp), timeout=10)
            out = ssh_cmd(c, "md5sum %s" % tmp, timeout=30)
            got = out.split()[0] if out.split() else None
            if got != want:
                print("  attempt %d: md5 %s != %s (损坏, 重推)" % (attempt, got, want))
                _t.sleep(1)
                continue
            ssh_cmd(c, "mv -f %s %s" % (tmp, remote), timeout=15)
            out2 = ssh_cmd(c, "md5sum %s" % remote, timeout=30)
            verify = out2.split()[0] if out2.split() else None
            if verify == want:
                print("put OK (双次 md5 一致): %s" % remote)
                return 0
            print("  attempt %d: mv 后复核失败 %s" % (attempt, verify))
            _t.sleep(1)
        sys.exit("!! put FAILED: 3 次尝试 md5 均不一致, 设备原文件未改动")
    finally:
        ssh_cmd(c, "rm -f %s" % tmp, timeout=10)
        c.close()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "doctor"
    # 版本注册表预检: 注册表/MANIFEST/磁盘/架构图任何不一致 -> 拒绝一切操作
    if not vercheck.check():
        sys.exit("!! 版本注册表不一致, 先修复再操作")
    # 文档结论审计 (L16): 结论/代码版本绑定漂移 -> 拒绝 push (防"修了代码忘了翻案")
    import doc_audit
    if cmd in ("push", "put", "snapshot") and not doc_audit.audit(verbose=True):
        sys.exit("!! 文档结论台账有违规(STALE-CODE/未登记断言), 复审后 "
                 "`doc_audit.py refresh <id>` 或修正文档")
    if cmd == "push" and "--serial" in sys.argv:
        sys.argv.remove("--serial")
        names = [a for a in sys.argv[2:] if not a.startswith("-")]
        push_serial(names or None)
        sys.exit(0)
    fn = {"doctor": doctor, "push": push, "put": put,
          "attic": attic, "snapshot": snapshot}[cmd]
    if cmd == "push":
        names = [a for a in sys.argv[2:] if not a.startswith("-")]
        rc = fn(names or None)
        # post-deploy selftest (L13: 部署后自动验证, 非 push 之外的操作)
        # v2.32: 超时 120s→900s(selftest 103 项/296 次 SSH exec 常态远超 120s)
        #   并捕获 TimeoutExpired —— 原实现部署成功却以未捕获异常 traceback 收场
        if rc == 0 and "--no-test" not in sys.argv:
            print("\n--- post-deploy selftest ---")
            try:
                st = subprocess.run(
                    [sys.executable, os.path.join(REPO, "tools", "selftest.py")],
                    cwd=REPO, timeout=900)
            except subprocess.TimeoutExpired:
                print("!! selftest 超时(900s) -- 部署本身已成功, 验证未完成;"
                      "请手动运行 selftest 后再信任本次部署")
                rc = 1
            else:
                if st.returncode != 0:
                    print("!! selftest FAILURES after deploy -- check above")
                    rc = 1
        sys.exit(rc)
    sys.exit(fn())
