#!/bin/sh
# U-BA v2: traffic dependence with a working stimulus (integer-interval pings +
# DNS query loop). 4 x 60 s blocks: OFF / ON / OFF / ON.
V=/data/repro/vam13
rm -f /tmp/ta.log /tmp/tb.log /tmp/phase.log /tmp/ping.log
$V --mode natfp --fp-off 0 --ndec 0 --duration 240 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/ta.log >/dev/null 2>&1 &
A=$!
$V --mode natfp --fp-off 0 --ndec 0 --duration 240 --period-us 5000 --stride 16 \
   --writeback safe --selftest 0 --log /tmp/tb.log >/dev/null 2>&1 &
B=$!
on() {
  for i in 1 2 3 4 5 6 7 8; do
    ping -q -s 1400 -i 1 -c 60 223.5.5.5 >>/tmp/ping.log 2>&1 &
  done
  ( i=0; while :; do i=$((i+1)); /data/repro/dnsq q$i.test.baidu.com 53 >/dev/null 2>&1; done ) &
  echo $! > /tmp/dnspid
}
off() { kill $1 2>/dev/null; for p in $(ps w | grep '[p]ing -q -s 1400' | awk '{print $1}'); do kill $p 2>/dev/null; done; }
sleep 60; echo "B1_off" >> /tmp/phase.log
D=$(on); sleep 60; off $D; echo "B2_on" >> /tmp/phase.log
sleep 60; echo "B3_off" >> /tmp/phase.log
D=$(on); sleep 60; off $D; echo "B4_on" >> /tmp/phase.log
wait $A $B 2>/dev/null
echo DONE >> /tmp/phase.log
