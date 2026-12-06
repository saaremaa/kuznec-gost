#!/bin/sh
# Проверка постоянства времени под Valgrind Memcheck (в духе ctgrind).
#
#   tools/ctcheck/run.sh            прогнать все цели и оценить их
#   tools/ctcheck/run.sh magma-ct encrypt     одна цель, показать подробности
#
# Нужны: valgrind (3.20 или новее), python3, Go, машина amd64.
# Ожидается: безтабличные варианты и UnpadISO7816 должны быть чистыми; табличные
# шифры должны давать утечку (они индексируют таблицы секретными данными) - это
# показывает, что метод видит то, что должен видеть.
set -eu
cd "$(dirname "$0")/../.."

BIN="${TMPDIR:-/tmp}/ctcheck.$$"
trap 'rm -f "$BIN" "$BIN".*.xml' EXIT
CGO_ENABLED=0 go build -o "$BIN" ./tools/ctcheck

# Среде выполнения Go под Valgrind нужно: один P, без сигналов асинхронного
# прерывания, без параллельного GC.
export GOMAXPROCS=1 GODEBUG=asyncpreemptoff=1 GOGC=off

check() { # шифр операция ожидание
    printf '%s %s (ожидается %s)\n' "$1" "$2" "$3"
    xml="$BIN.$1.$2.xml"
    base="$BIN.$1.$2.base.xml"
    CTCHECK_BASELINE=1 valgrind -q --xml=yes --xml-file="$base" "$BIN" "$1" "$2" > /dev/null 2>&1 || true
    valgrind -q --xml=yes --xml-file="$xml" "$BIN" "$1" "$2" > /dev/null 2>&1 || true
    python3 tools/ctcheck/analyze.py "$xml" --baseline "$base" --expect "$3"
}

fail=0
run() { check "$@" || fail=1; }

if [ $# -ge 2 ]; then
    check "$1" "$2" "${3:-clean}"
    exit $?
fi

# Безтабличные шифры и режимы поверх них (секретный ключ, секретное сообщение).
for c in kuznechik-ct magma-ct; do
    for op in encrypt decrypt keysetup keyed ecb cbc-enc cbc-dec cfb-enc cfb-dec ofb ctr mac mgm; do
        run "$c" "$op" clean
    done
done
run kuznechik-ct unpad clean   # аргумент с шифром игнорируется

# Табличные шифры: они индексируют таблицы секретными данными, поэтому Memcheck
# должен сообщить об этом. Это контроль, показывающий, что метод видит утечки.
for c in kuznechik magma; do
    for op in encrypt decrypt keysetup keyed; do
        # Расписание ключей «Магмы» - копия слов ключа: таблиц нет.
        if [ "$c" = magma ] && [ "$op" = keysetup ]; then
            run "$c" "$op" clean
        else
            run "$c" "$op" leak
        fi
    done
done

if [ "$fail" -ne 0 ]; then
    echo "ctcheck: НЕОЖИДАННЫЕ РЕЗУЛЬТАТЫ"
    exit 1
fi
echo "ctcheck: все результаты как ожидалось"
