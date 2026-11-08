#!/bin/sh
# U-AY replication A: 60s pre / 120s hog / 60s post
rm -f /tmp/rep.log
nohup /data/repro/vam13 --mode natfp --fp-off 0 --ndec 0 --duration 240 --period-us 5000 \
  --stride 16 --writeback safe --selftest 0 --log /tmp/rep.log >/dev/null 2>&1 </dev/null &
V=$!
sleep 5
P=$(ps w | grep '[v]am13' | awk '{print $1}' | head -1)
echo "PID $P" > /tmp/rep_meta.log
grep -i '1c284' /proc/$P/maps >> /tmp/rep_meta.log 2>&1
sleep 55
for i in 1 2 3; do ( while :; do :; done ) & eval "H$i=\$!"; done
sleep 120
kill $H1 $H2 $H3 2>/dev/null
wait $V 2>/dev/null
echo DONE >> /tmp/rep_meta.log
