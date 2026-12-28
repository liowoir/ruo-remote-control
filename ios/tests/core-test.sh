#!/bin/bash
# The shared core's tests on macOS, groups side by side; a group that hangs shows where every thread stands.
cd "$(dirname "$0")/../.."
T=$(mktemp -d)
set -e
clang -O2 -g -c third_party/monocypher/monocypher.c -o "$T/monocypher.o"
clang++ -std=c++20 -O2 -g -Icore tests/core_test.cpp \
  core/{platform,crypto,fec,stream,video,transport,connection,host,client,transfer,trust,sysstats}.cpp "$T/monocypher.o" -o "$T/core_test"
set +e
run() {
  "$T/core_test" "$1" > "$T/$1.log" 2>&1 &
  local pid=$!
  for _ in $(seq 90); do kill -0 $pid 2>/dev/null || break; sleep 1; done
  if kill -0 $pid 2>/dev/null; then
    sample $pid 2 -file "$T/$1.sample" > /dev/null 2>&1
    kill -9 $pid
    { echo "HUNG after 90 s:"; sed -n '/Call graph/,/Total number/p' "$T/$1.sample" | head -120; } >> "$T/$1.log"
  fi
  wait $pid
  echo $? > "$T/$1.exit"
}
groups="basic session account pairing limits"
for g in $groups; do run $g & done
wait
failed=0
for g in $groups; do
  echo "== $g (exit $(cat "$T/$g.exit"))"
  tail -160 "$T/$g.log"
  [ "$(cat "$T/$g.exit")" = 0 ] || failed=1
done
exit $failed
