#!/bin/sh
# healthdog.sh v1.7 -- userspace half of healthdog + second-level supervisor.
#
# v1.7 (2026-11-08 U-AL): THE HEARTBEAT IS NO LONGER WRITTEN HERE.
#   A busybox ash loop used to be the thing that kept the kernel watchdog fed,
#   which made one SIGSEGV (or one ptrace stop) in a shell equal to a full
#   emergency restart 90 s later -- field 2026-11-08 00:10:45, "healthdog:
#   heartbeat stale >90s (hbs=1201) EMERGENCY RESTART".  The beat now belongs
#   to /data/gw/hbfeed: a static binary built to carry ONE frame q-store in
#   musl's pre-main init and none after (census-verified), so the 32B-record
#   writer has no candidate in it.  This script keeps its real duties --
#   load/arm the module, honour the disarm marker, collect pstore, supervise
#   the supervisors -- and now also restarts hbfeed if it ever stops beating.
#   If hbfeed is absent the legacy in-shell beat is kept (deploy safety).
# v1.6 (2026-10-25 守护面加固): ① beacon 监视不再依赖 ARMED —— 未武装窗口
#   (arm 被防环拒绝/稳定窗前)里 watchdog 死亡原先无人复活, 现在与武装路径
#   同款判据(仅修"锁 pid 确证死亡", 不碰活而慢的实例), 300s 限频;
#   ② 宽恕重启 1→2 次 —— 连续两次 NE 打死新拉起的 watchdog 不再直接升级为
#   90s 内核复位(D-storm 场景 lo 死仍走 WBAD 立即复位, 楔死保护不削弱)。
# v1.4: 内核 armed 标志跨守护重启保持 — 新实例必须先恢复心跳再谈 arm 判定
#   (现场实测: 重启 healthdog 后 90s 内内核会复位；temp heartbeat loop 应急)。
#
# v1.3 (2026-10-20): loopback was measured DOWN on this image (state DOWN,
#   ping 127.0.0.1 fails, on-device connects to 192.168.9.1 time out).  Bring
#   lo up here as well: the heartbeat predicate below requires loopback, and an
#   armed kernel watchdog with a dead lo would reset the box every 90s.
# v1.2 (2026-10-20 stability P0-1): the kernel module used to be armed only by
#   a manual marker, so in practice `armed=0 / heartbeats=0` (no kernel-level
#   wedge reset at all).  This version is a supervisor:
#     * waits for boot_gate to stamp boot.healthy with stable=1 (a 10-minute
#       observation window) — the same boot_id, not a stale file;
#     * watches watchdog's own beacon (/tmp/watchdog.beat).  Stale >120s:
#       restart watchdog once, dump tasks (sysrq-t) for forensics, and if it
#       is still stale after another 60s, ARM the kernel module so a D-state
#       wedge that kills every userspace loop still forces a reset;
#     * refuses to arm when the last boots were unhealthy or the previous arm
#       happened <10 min ago (reboot-loop guard);
#     * copies /sys/fs/pstore/console-ramoops-0 to /data/gw/logs/pstore/ once
#       per boot (P1-5: the only crash record that survives a hard reset).
# HEARTBEAT = loopback answers AND the watchdog beacon is fresh.  External
# reachability is logged but deliberately NOT part of the predicate: an ISP
# outage must never trigger a kernel reset.  If the loop itself stalls
# (D-storm), heartbeats stop naturally -> kernel resets.
# Manual override: /data/gw/healthdog.disarmed disables arming entirely.
PATH=/data/gw/sbin:/data/gw/bin:$PATH
export PATH
[ -z "${TZ:-}" ] && [ -r /etc/TZ ] && TZ=$(cat /etc/TZ 2>/dev/null) && export TZ
LOG=/tmp/healthdog.log
HB=/tmp/healthdog.hb
HEALTHY=/data/gw/boot.healthy
BEAT=/tmp/watchdog.beat
ATTEMPTS=/data/gw/boot_attempts.tsv
ARM_LOG=/data/gw/healthdog.armlog
DISARM=/data/gw/healthdog.disarmed
PSDIR=/data/gw/logs/pstore
hd() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> $LOG; }
up() { cut -d. -f1 /proc/uptime; }
now() { date +%s; }
bid() { cat /proc/sys/kernel/random/boot_id 2>/dev/null; }

if [ ! -e /proc/healthdog ]; then
    MOD=/data/gw/healthdog.ko
    [ -f "$MOD" ] && insmod "$MOD" forensic=0 armed=0 2>/dev/null
    [ -e /proc/healthdog ] || { hd "module not loaded"; exit 1; }
fi
if [ -r /data/gw/svc_lib.sh ]; then . /data/gw/svc_lib.sh; else echo "healthdog: svc_lib.sh missing" >&2; exit 1; fi
_rc=0; svc_lock healthdog /data/gw/healthdog.sh || _rc=$?
if [ "$_rc" != 0 ]; then
    [ "$_rc" = 1 ] && echo "healthdog: already running" >&2 || echo "healthdog: lost lock race" >&2
    exit 0
fi
# v1.3: loopback is required by the heartbeat predicate (and was DOWN)
ip link set lo up 2>/dev/null
hd "start v1.7 pid=$$ boot_id=$(bid) up=$(up)s lo=$(ip link show lo 2>/dev/null | head -1)"

# ---- pstore: rescue the previous boot's console log (P1-5) ---------------
collect_pstore() {
    P=/sys/fs/pstore/console-ramoops-0
    [ -s "$P" ] || return 0
    # v1.4: name by boot_id — btime shifts when NTP corrects the clock, which
    # produced duplicate saves of the same pstore (…495/…496).
    _id=$(bid)
    mkdir -p "$PSDIR" 2>/dev/null
    O=$PSDIR/console-ramoops.${_id:-$(awk '/^btime/{print $2; exit}' /proc/stat 2>/dev/null)}.txt
    [ -s "$O" ] && return 0
    cp "$P" "$O" 2>/dev/null && hd "pstore saved: $O ($(wc -c < "$O" 2>/dev/null) bytes)"
}

# ---- boot-loop guard ----------------------------------------------------
recent_unhealthy() { # 0 when the last 3 attempts contain no healthy
    [ -r "$ATTEMPTS" ] || return 1
    _tail=$(tail -n 3 "$ATTEMPTS" 2>/dev/null)
    case "$_tail" in *result=healthy*) return 1 ;; esac
    [ -n "$_tail" ] && return 0
    return 1
}
arm_recent() { # 0 when an arm happened <600s ago IN THIS BOOT
    # v1.4: the guard exists to stop arm/disarm/arm loops inside one boot; a
    # legitimate reboot must not delay arming by another 10 minutes.
    [ -r "$ARM_LOG" ] || return 1
    _l=$(tail -n 1 "$ARM_LOG" 2>/dev/null)
    _t=$(echo "$_l" | awk '{print $1}')
    _b=$(echo "$_l" | sed -n 's/.*btime=\([0-9]*\).*/\1/p')
    case "$_t" in ''|*[!0-9]*) return 1 ;; esac
    _cur=$(awk '/^btime/{print $2; exit}' /proc/stat 2>/dev/null)
    [ -n "$_b" ] && [ "$_b" != "$_cur" ] && return 1
    [ $(( $(now) - _t )) -lt 600 ]
}
healthy_ok() { # 0 when boot.healthy is for THIS boot and stable=1
    [ -r "$HEALTHY" ] || return 1
    _id=$(sed -n 's/^boot_id=//p' "$HEALTHY" 2>/dev/null | tail -1)
    _st=$(sed -n 's/^stable=//p' "$HEALTHY" 2>/dev/null | tail -1)
    [ -n "$_id" ] && [ "$_id" = "$(bid)" ] && [ "$_st" = 1 ]
}

collect_pstore

# ---- v1.7: hbfeed ownership of the kernel heartbeat ----------------------
HBFEED=/data/gw/hbfeed
hbfeed_pid() { cat /tmp/hbfeed.pid 2>/dev/null; }
hbfeed_alive() {
    _p=$(hbfeed_pid)
    case "$_p" in ''|*[!0-9]*) return 1 ;; esac
    kill -0 "$_p" 2>/dev/null || return 1
    grep -qa 'hbfeed' "/proc/$_p/cmdline" 2>/dev/null || return 1
    return 0
}
hbfeed_fresh() {
    _u=$(up); _h=$(cat /tmp/hbfeed.hb 2>/dev/null)
    case "$_h" in ''|*[!0-9]*) return 1 ;; esac
    [ $((_u - _h)) -le 60 ]
}
hbfeed_start() {
    [ -x "$HBFEED" ] || return 1
    nohup "$HBFEED" >/dev/null 2>&1 </dev/null &
    return 0
}
HB_OWN=0
if [ -x "$HBFEED" ]; then
    hbfeed_alive || hbfeed_start
    sleep 1
    hbfeed_alive && HB_OWN=1
fi
hd "heartbeat owner: $([ "$HB_OWN" = 1 ] && echo hbfeed || echo shell-legacy)"

ARMED=0
# v1.3a: the kernel keeps its armed flag across a healthdog restart. If this
# process is restarted while the module is armed, it MUST resume heartbeats
# immediately — otherwise the kernel resets the box 90s later (observed live).
case "$(cat /proc/healthdog 2>/dev/null)" in
*armed=1*) ARMED=1; hd "resuming supervision of an already-armed kernel watchdog" ;;
esac
WATCHDOG_TRIES=0
LAST_RESTART=0
while :; do
    svc_hb healthdog
    u=$(up)

    if [ -f "$DISARM" ]; then
        [ "$ARMED" = 1 ] && { echo disarm > /proc/healthdog 2>/dev/null; ARMED=0; }
        hd "disarmed by marker ($(cat "$DISARM" 2>/dev/null | head -c 80))"
        sleep 30
        continue
    fi

    # kernel-armed path: heartbeat while the loop itself and the primary
    # supervisor answer.  Deliberately NOT gated on internet/WAN reachability:
    # an armed watchdog that withholds heartbeats when the ISP is down would
    # reboot a perfectly healthy box every 90s.  External reachability is
    # logged, never used to withhold.
    if [ "$ARMED" = 1 ]; then
        # v1.7: hbfeed owns the beat and the watchdog grace logic.  This loop
        # only keeps hbfeed alive; the bridge beat below covers the restart gap
        # (a dead hbfeed for >90s would otherwise reset the box).
        if [ "$HB_OWN" = 1 ]; then
            if ! hbfeed_alive || ! hbfeed_fresh; then
                _p=$(hbfeed_pid)
                [ -n "$_p" ] && kill -9 "$_p" 2>/dev/null
                hd "hbfeed stale or gone -- restarting (bridge beat)"
                hbfeed_start
                echo hb > /proc/healthdog 2>/dev/null
            fi
            sleep 10
            continue
        fi
        lo=0; ext=0
        ping -c1 -W2 127.0.0.1 >/dev/null 2>&1 && lo=1
        ping -c1 -W3 223.5.5.5 >/dev/null 2>&1 && ext=1
        ping -c1 -W2 192.168.9.101 >/dev/null 2>&1 && ext=1
        _ba=$(cat "$BEAT" 2>/dev/null)
        case "$_ba" in ''|*[!0-9]*) _wage=999999 ;; *) _wage=$((u - _ba)) ;; esac
        # a live-but-slow watchdog gets 300s (probes can time out); a watchdog
        # whose pid is gone gets 120s.
        _wpid=$(cat /tmp/watchdog.lock 2>/dev/null)
        _limit=120
        if [ -n "$_wpid" ] && kill -0 "$_wpid" 2>/dev/null && \
           grep -qa '/data/gw/watchdog.sh' /proc/$_wpid/cmdline 2>/dev/null; then
            _limit=300
        fi
        if [ "$lo" = 1 ] && [ "$_wage" -le "$_limit" ]; then
            echo hb > /proc/healthdog 2>/dev/null
            [ $(( $(now) % 300 )) -lt 10 ] && hd "armed heartbeat ok up=${u}s wd_age=${_wage}s ext=$ext"
            WBAD=0; WATCHDOG_TRIES=0
        elif [ "$lo" = 1 ] && [ "$_wage" -gt "$_limit" ] && [ "$WATCHDOG_TRIES" -lt 2 ]; then
            # grace restarts (v1.6: 1 -> 2): a freshly restarted watchdog hit by
            # a second NE used to fall straight into the withhold path = 90s
            # kernel reset. Two graces absorb the random-crash case; a real
            # D-storm wedge still trips lo=0 -> WBAD -> immediate reset.
            WATCHDOG_TRIES=$((WATCHDOG_TRIES + 1))
            hd "armed: watchdog stale ${_wage}s — restarting once (heartbeat kept)"
            _wp=$(cat /tmp/watchdog.lock 2>/dev/null)
            if [ -n "$_wp" ] && kill -0 "$_wp" 2>/dev/null && \
               grep -qa '/data/gw/watchdog.sh' /proc/$_wp/cmdline 2>/dev/null; then
                kill -9 "$_wp" 2>/dev/null
            fi
            nohup sh /data/gw/watchdog.sh >/dev/null 2>&1 </dev/null &
            echo hb > /proc/healthdog 2>/dev/null
            sleep 45
            echo hb > /proc/healthdog 2>/dev/null
        else
            if [ "${WBAD:-0}" = 0 ]; then
                WBAD=1
                hd "ARMED HEALTH FAIL up=${u}s lo=$lo wd_age=${_wage}s ext=$ext — heartbeat withheld (reset in 90s)"
                echo t > /proc/sysrq-trigger 2>/dev/null
            fi
        fi
        sleep 10
        continue
    fi

    # not armed: arm once the boot has been healthy and stable for the window,
    # then keep supervising from the armed branch above.  Arming proactively is
    # the point: a wedged userspace cannot arm itself later.
    # v1.6: beacon supervision independent of ARMED — while the module is
    # unarmed (arm refused / pre-stable window) a definitively dead watchdog
    # previously had no revival path at all. Same liveness predicate as the
    # armed branch; only act when the lock pid is verifiably gone (a
    # live-but-slow watchdog is none of our business here), 300s rate limit.
    if [ "$u" -gt 180 ]; then
        _ba=$(cat "$BEAT" 2>/dev/null)
        case "$_ba" in ''|*[!0-9]*) _wage=999999 ;; *) _wage=$((u - _ba)) ;; esac
        if [ "$_wage" -gt 120 ] && [ $(( $(now) - LAST_RESTART )) -ge 300 ]; then
            _wp=$(cat /tmp/watchdog.lock 2>/dev/null)
            _dead=1
            if [ -n "$_wp" ] && kill -0 "$_wp" 2>/dev/null && \
               grep -qa '/data/gw/watchdog.sh' /proc/$_wp/cmdline 2>/dev/null; then
                _dead=0
            fi
            if [ "$_dead" = 1 ]; then
                LAST_RESTART=$(now)
                hd "unarmed: watchdog stale ${_wage}s and not running -- restarting"
                nohup sh /data/gw/watchdog.sh >/dev/null 2>&1 </dev/null &
            fi
        fi
    fi
    if [ "$u" -lt 600 ]; then
        sleep 10
        continue
    fi
    if ! healthy_ok; then
        [ $((u % 300)) -lt 10 ] && hd "not arming: no stable boot.healthy for this boot (up=${u}s)"
        sleep 10
        continue
    fi
    if recent_unhealthy; then
        hd "ARM REFUSED: recent boot attempts are not healthy (reboot-loop guard)"
        sleep 60
        continue
    fi
    if arm_recent; then
        hd "ARM REFUSED: an arm happened <600s ago (reboot-loop guard)"
        sleep 60
        continue
    fi
    if echo arm > /proc/healthdog 2>/dev/null; then
        ARMED=1
        echo "$(now) btime=$(awk '/^btime/{print $2; exit}' /proc/stat 2>/dev/null) up=${u}s stable-healthy" >> "$ARM_LOG" 2>/dev/null
        hd "KERNEL ARMED after stable window (up=${u}s; timeout=$(sed -n 's/.*timeout_s=\([0-9]*\).*/\1/p' /proc/healthdog 2>/dev/null)s)"
        echo hb > /proc/healthdog 2>/dev/null
    else
        hd "ARM FAILED: /proc/healthdog not writable"
        sleep 30
    fi
    sleep 10
done
