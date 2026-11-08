#!/bin/sh
# U-BC/E1: decay reversibility. Victim A runs 400 s; a fresh victim B starts at t=200 s.
# A system sampler records uptime/intr/softirq/cpu every 5 s.
V=/data/repro/vam13
rm -f /tmp/e1a.log /tmp/e1b.log /tmp/samp.log /tmp/e1_meta.log
U0=$(cut -d' ' -f1 /proc/uptime)
echo "start $U0" > /tmp/e1_meta.log
$V --mode natfp --fp-off 0 --ndec 0 --duration 400 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/e1a.log >/dev/null 2>&1 &
A=$!
( while :; do
    U=$(cut -d' ' -f1 /proc/uptime)
    I=$(awk '/^intr/{print $2}' /proc/stat)
    S=$(awk '/^softirq/{print $2}' /proc/stat)
    C=$(awk '/^cpu /{print $2+$3+$4+$6+$7+$8}' /proc/stat)
    echo "$U $I $S $C" >> /tmp/samp.log
    sleep 5
  done ) &
SMP=$!
sleep 200
U1=$(cut -d' ' -f1 /proc/uptime)
echo "b_start $U1" >> /tmp/e1_meta.log
$V --mode natfp --fp-off 0 --ndec 0 --duration 200 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/e1b.log >/dev/null 2>&1 &
B=$!
wait $A $B 2>/dev/null
kill $SMP 2>/dev/null
echo done >> /tmp/e1_meta.log
