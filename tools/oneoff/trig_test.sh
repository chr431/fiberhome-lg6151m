#!/bin/sh
# U-AX: within-run trigger test. 300 s victim; CPU hog on for 120 s in the middle.
rm -f /tmp/trig.log
nohup /data/repro/vam13 --mode natfp --fp-off 0 --ndec 0 --duration 300 --period-us 5000   --stride 16 --writeback safe --selftest 0 --log /tmp/trig.log >/dev/null 2>&1 </dev/null &
V=$!
sleep 60
echo "PHASE hog_on $(date +%s)" >> /tmp/trig_phase.log
for i in 1 2 3; do
  ( while :; do :; done ) &
  eval "H$i=\$!"
done
sleep 120
kill $H1 $H2 $H3 2>/dev/null
echo "PHASE hog_off $(date +%s)" >> /tmp/trig_phase.log
wait $V 2>/dev/null
echo "DONE $(date +%s)" >> /tmp/trig_phase.log
