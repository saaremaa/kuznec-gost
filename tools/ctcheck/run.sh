#!/bin/sh
# Проверка постоянства времени под Valgrind Memcheck (в духе ctgrind).
#
#   tools/ctcheck/run.sh            прогнать все цели и оценить их (около 2 минут)
#   tools/ctcheck/run.sh magma-ct encrypt     одна цель, показать подробности
#   GO=/usr/lib/go-1.23/bin/go tools/ctcheck/run.sh    другая версия Go
#
# Нужны: valgrind (3.19 или новее; проверено на 3.19.0 и 3.22.0), python3, Go, машина amd64 (на arm64
# клиентский запрос написан, но не запускался: valgrind_arm64.s).
# Ожидается: безтабличные варианты и UnpadISO7816 должны быть чистыми; табличные
# шифры должны давать утечку (они индексируют таблицы секретными данными) - это
# показывает, что метод видит то, что должен видеть.
# Параллельные цели при находке перезапускаются дважды (см. run_par).
set -eu
cd "$(dirname "$0")/../.."

GO="${GO:-go}"
# Не скачивать другой тулчейн: проверяется именно выбранная версия.
export GOTOOLCHAIN=local

BIN="${TMPDIR:-/tmp}/ctcheck.$$"
trap 'rm -f "$BIN" "$BIN".*.xml' EXIT
CGO_ENABLED=0 "$GO" build -o "$BIN" ./tools/ctcheck
echo "go: $("$GO" version)"
echo "valgrind: $(valgrind --version 2>/dev/null || echo не найден)"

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

# Параллельные цели изредка дают ложные находки: Memcheck плохо отслеживает
# стеки горутин. Настоящая зависимость адреса или перехода от секрета заложена в
# машинном коде и повторяется, поэтому при находке цель запускается ещё дважды;
# ошибка - если находка есть хотя бы в одном из повторов. Отчёт каждого запуска,
# включая первый, остаётся в выводе.
run_par() {
    check "$@" && return 0
    echo "  находка в параллельной цели $1 $2: два повторных запуска"
    again=0
    check "$@" || again=1
    check "$@" || again=1
    if [ "$again" -eq 0 ]; then
        echo "::warning::ctcheck: $1 $2 - находка не повторилась, см. отчёт выше"
    else
        echo "ctcheck: $1 $2 - находка повторилась"
        fail=1
    fi
}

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

# Параллельные пути (горутины), Open, ACPKM и режимы ACPKM-Master.
for c in kuznechik-ct magma-ct; do
    for op in ecb-par cbc-dec-par ctr-par mgm-par mgm-par-open; do
        run_par "$c" "$op" clean
    done
    for op in mgm-open \
              acpkm ctr-acpkm ctr-master cbc-master-enc cbc-master-dec \
              cfb-master-enc cfb-master-dec omac-master; do
        run "$c" "$op" clean
    done
done
# GCM-ACPKM определён только для 128-битного блока.
for op in gcm-acpkm-seal gcm-acpkm-open gcm-master-seal; do
    run kuznechik-ct "$op" clean
done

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
# Контроль параллельных путей: утечка табличных шифров видна и в горутинах.
run kuznechik ctr-par leak
run magma mgm-par leak

if [ "$fail" -ne 0 ]; then
    echo "ctcheck: НЕОЖИДАННЫЕ РЕЗУЛЬТАТЫ"
    exit 1
fi
echo "ctcheck: все результаты как ожидалось"
