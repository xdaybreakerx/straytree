#!/bin/sh
set -eu
if [ "$(uname -s)" = Linux ]; then
    python3 bench/gate_a.py --trace-network
    python3 bench/linux_visibility.py
else
    python3 bench/gate_a.py
fi
for gate in b b1 b2 b3 b4 c; do
    python3 "bench/gate_$gate.py"
done
