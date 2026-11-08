#!/bin/sh
# U-BE: per-IRQ correlation with writer activity. Victim 300 s; /proc/interrupts snapshots every 30 s.
V=/data/repro/vam13
rm -f /tmp/irq_v.log /tmp/irq_snap.*.txt /tmp/irq_meta.log
echo "t0 $(cut -d' ' -f1 /proc/uptime)" > /tmp/irq_meta.log
$V --mode natfp --fp-off 0 --ndec 0 --duration 300 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/irq_v.log >/dev/null 2>&1 &
P=$!
i=0
while [ $i -lt 11 ]; do
  cp /proc/interrupts /tmp/irq_snap.$i.txt 2>/dev/null
  echo "snap $i $(cut -d' ' -f1 /proc/uptime)" >> /tmp/irq_meta.log
  i=$((i+1))
  sleep 30
done
wait $P 2>/dev/null
echo done >> /tmp/irq_meta.log
