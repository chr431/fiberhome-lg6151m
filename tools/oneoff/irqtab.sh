#!/bin/sh
# U-BE helper: compact per-IRQ totals per snapshot -> /tmp/irq_tab.txt
rm -f /tmp/irq_tab.txt
for i in 0 1 2 3 4 5 6 7 8 9 10; do
  [ -f /tmp/irq_snap.$i.txt ] || continue
  awk -v s=$i 'NR>1 && $1 ~ /^[0-9]+:$/ { n=$1; sub(/:/,"",n); t=0; for (j=2;j<=5;j++) t+=$j; print s, n, t }' /tmp/irq_snap.$i.txt >> /tmp/irq_tab.txt
done
wc -l < /tmp/irq_tab.txt
