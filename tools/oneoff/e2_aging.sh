#!/bin/sh
# U-BD/E2: per-victim aging vs global state. A runs 0-300s; B starts at 60s; C starts at 180s.
V=/data/repro/vam13
R="--mode natfp --fp-off 0 --ndec 0 --period-us 5000 --stride 16 --writeback safe --selftest 0"
rm -f /tmp/e2a.log /tmp/e2b.log /tmp/e2c.log /tmp/e2_meta.log
echo "t0 $(cut -d' ' -f1 /proc/uptime)" > /tmp/e2_meta.log
$V $R --duration 300 --log /tmp/e2a.log >/dev/null 2>&1 &
A=$!
sleep 60
echo "tb $(cut -d' ' -f1 /proc/uptime)" >> /tmp/e2_meta.log
$V $R --duration 240 --log /tmp/e2b.log >/dev/null 2>&1 &
B=$!
sleep 120
echo "tc $(cut -d' ' -f1 /proc/uptime)" >> /tmp/e2_meta.log
$V $R --duration 120 --log /tmp/e2c.log >/dev/null 2>&1 &
C=$!
wait $A $B $C 2>/dev/null
echo done >> /tmp/e2_meta.log
