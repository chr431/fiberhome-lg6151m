#!/bin/sh
# U-AY B: victim pinned to CPU3, 3 hogs pinned to CPU0-2 -> does the suppression persist?
rm -f /tmp/repb.log
T=""
command -v taskset >/dev/null 2>&1 && T="taskset -c 3"
nohup $T /data/repro/vam13 --mode natfp --fp-off 0 --ndec 0 --duration 240 --period-us 5000 \
  --stride 16 --writeback safe --selftest 0 --log /tmp/repb.log >/dev/null 2>&1 </dev/null &
V=$!
sleep 60
for i in 0 1 2; do ( while :; do :; done ) & eval "H$i=\$!"; done
for i in 0 1 2; do command -v taskset >/dev/null 2>&1 && taskset -pc $i $(eval echo \$H$i) >/dev/null 2>&1; done
sleep 120
for i in 0 1 2; do kill $(eval echo \$H$i) 2>/dev/null; done
wait $V 2>/dev/null
echo DONE > /tmp/repb_meta.log
