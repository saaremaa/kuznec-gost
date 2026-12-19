#!/bin/sh
# Проверка valgrind на нескольких версиях Go.
#
#   tools/ctcheck/matrix.sh                     все найденные /usr/lib/go-1.*/bin/go
#   tools/ctcheck/matrix.sh /usr/lib/go-1.22/bin/go /usr/local/go/bin/go
#   KEEP=1 tools/ctcheck/matrix.sh              не прерываться на первой неудаче
#
# Компилятор разных версий может сгенерировать разный код (например, заменить
# безветвленную арифметику условным переходом), поэтому проверять нужно каждую
# поддерживаемую версию. На каждую версию уходит около двух минут. Код возврата:
# 0, если все версии прошли.
set -u
cd "$(dirname "$0")/../.."

if [ $# -gt 0 ]; then
    GOS="$*"
else
    GOS="$(ls /usr/lib/go-1.*/bin/go 2>/dev/null | sort -V)"
fi
[ -n "$GOS" ] || { echo "не найдено ни одной версии Go" >&2; exit 2; }

bad=0
summary=""
for g in $GOS; do
    ver="$("$g" version | awk '{print $3}')"
    echo "=== $ver ($g)"
    if GO="$g" sh tools/ctcheck/run.sh > "${TMPDIR:-/tmp}/ctcheck.matrix.$$.log" 2>&1; then
        res="OK"
    else
        res="НЕУДАЧА"
        bad=1
        grep -B1 -A6 "UNEXPECTED\|НЕОЖИДАННО\|ожидалось" "${TMPDIR:-/tmp}/ctcheck.matrix.$$.log" | tail -40
    fi
    n="$(grep -c 'OK$' "${TMPDIR:-/tmp}/ctcheck.matrix.$$.log")"
    summary="$summary
$ver: $res ($n проверок)"
    rm -f "${TMPDIR:-/tmp}/ctcheck.matrix.$$.log"
    [ "$bad" -eq 0 ] || [ -n "${KEEP:-}" ] || break
done
echo "$summary"
exit "$bad"
