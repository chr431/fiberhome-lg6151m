#!/bin/sh
# U-BB: baseline decay control -- identical to U-BA but with NO stimulus.
V=/data/repro/vam13
rm -f /tmp/ba.log /tmp/bb.log
$V --mode natfp --fp-off 0 --ndec 0 --duration 240 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/ba.log >/dev/null 2>&1 &
A=$!
$V --mode natfp --fp-off 0 --ndec 0 --duration 240 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/bb.log >/dev/null 2>&1 &
B=$!
wait $A $B 2>/dev/null
echo DONE > /tmp/bb_done
