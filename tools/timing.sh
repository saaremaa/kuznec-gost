#!/bin/sh
# Тест утечек по времени на реальном железе.
#
#   tools/timing.sh                 три прогона по 300000 выборок на цель
#   CPU=3 N=1000000 RUNS=5 tools/timing.sh
#
# Измерения времени имеют смысл, только если машина спокойна. Перед запуском
# для вердикта:
#   - закройте другие программы; на ноутбуке работайте от сети и включите план
#     питания «высокая производительность» (Windows) или performance governor
#     (Linux: cpupower frequency-set -g performance);
#   - лучше физическая машина, а не виртуальная;
#   - закрепите процесс на одном ядре (здесь это делается через taskset, если
#     он есть); на CPU с SMT выберите ядро, чей сосед простаивает.
# Цель, которая падает в одном прогоне и проходит в следующем, - это шум;
# настоящая утечка даёт |t|, растущий с N и повторяющийся в каждом прогоне.
#
# В Windows без POSIX-оболочки запустите тест Go напрямую:
#   $env:KUZNEC_TIMING=1; $env:KUZNEC_TIMING_N=300000
#   go test -count=1 -run TimingLeak -v -timeout 60m
set -eu
cd "$(dirname "$0")/.."

N="${N:-300000}"
RUNS="${RUNS:-3}"
PIN=""
if [ -n "${CPU:-}" ] && command -v taskset >/dev/null 2>&1; then
    PIN="taskset -c $CPU"
fi

# Record what the numbers were measured on.
echo "== machine: $(uname -sr) $(uname -m)"
if [ -r /proc/cpuinfo ]; then
    echo "   cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')"
    echo "   threads: $(grep -c '^processor' /proc/cpuinfo)"
fi
if [ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]; then
    echo "   governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
fi
if command -v systemd-detect-virt >/dev/null 2>&1; then
    echo "   virtualization: $(systemd-detect-virt 2>/dev/null || true)"
fi
echo "   go: $(go version)"

i=1
while [ "$i" -le "$RUNS" ]; do
    echo "== прогон $i из $RUNS (N=$N${CPU:+, cpu $CPU})"
    $PIN env KUZNEC_TIMING=1 KUZNEC_TIMING_N="$N" \
        go test -count=1 -run 'TimingLeak' -v -timeout 60m . 2>&1 |
        grep -E 'max\|t\||^(--- FAIL|FAIL|ok)' | sed 's/^ *timing_test.go:[0-9]*: //'
    i=$((i + 1))
done
