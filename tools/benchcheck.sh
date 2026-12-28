#!/bin/sh
# Сравнение скорости и аллокаций с базовой ревизией через benchstat.
#
#   sh tools/benchcheck.sh [ревизия]     по умолчанию origin/main
#   BASE_DIR=../old sh tools/benchcheck.sh   базовый код из каталога, без git
#
# Переменные: COUNT (8) - число прогонов, BENCHTIME (100ms), MAX_SLOWDOWN (10) -
# допустимое замедление в процентах, BENCHSTAT (benchstat) - путь к программе:
#   go install golang.org/x/perf/cmd/benchstat@v0.0.0-20261117185222-4febdb082b2c
set -eu
cd "$(dirname "$0")/.."

COUNT=${COUNT:-8}
BENCHTIME=${BENCHTIME:-100ms}
MAX_SLOWDOWN=${MAX_SLOWDOWN:-10}
BENCHSTAT=${BENCHSTAT:-benchstat}
command -v "$BENCHSTAT" >/dev/null 2>&1 || { echo "нет benchstat (см. начало $0)" >&2; exit 2; }

tmp=$(mktemp -d)
cleanup() {
    git worktree remove --force "$tmp/base" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ -n "${BASE_DIR:-}" ]; then
    mkdir "$tmp/base"
    cp -R "$BASE_DIR/." "$tmp/base"
else
    git worktree add --detach "$tmp/base" "${1:-origin/main}" >/dev/null
fi
# Набор берётся из новой ревизии, чтобы сравнивалось одно и то же.
cp bench_ci_test.go "$tmp/base/"

go test -c -o "$tmp/new.test" .
if ! (cd "$tmp/base" && go test -c -o "$tmp/old.test" .); then
    # Так бывает, когда набор использует API, которого в базе ещё нет.
    echo "::warning::набор не собирается на базовой ревизии, сравнение пропущено"
    exit 0
fi

# Ревизии чередуются: медленный дрейф машины достаётся обеим поровну.
run() {
    "$1" -test.run '^$' -test.bench '^BenchmarkCI$' -test.benchmem \
        -test.cpu 1 -test.benchtime "$BENCHTIME" >>"$2"
}
i=0
while [ "$i" -lt "$COUNT" ]; do
    if [ $((i % 2)) -eq 0 ]; then
        run "$tmp/old.test" "$tmp/old.txt"; run "$tmp/new.test" "$tmp/new.txt"
    else
        run "$tmp/new.test" "$tmp/new.txt"; run "$tmp/old.test" "$tmp/old.txt"
    fi
    i=$((i + 1))
done

"$BENCHSTAT" old="$tmp/old.txt" new="$tmp/new.txt"
"$BENCHSTAT" -format csv old="$tmp/old.txt" new="$tmp/new.txt" 2>/dev/null >"$tmp/stat.csv"
go run ./tools/benchgate -max-slowdown "$MAX_SLOWDOWN" <"$tmp/stat.csv"
