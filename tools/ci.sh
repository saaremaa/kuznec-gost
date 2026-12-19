#!/bin/sh
# Проверки для CI.
#
#   tools/ci.sh          форматирование, vet, тесты с race-детектором и
#                        проверка постоянства времени под Valgrind (если он есть)
#   tools/ci.sh full     плюс тест по времени и сверка с gost-engine
#                        (оба требуют отдельного стенда: см. ниже)
#
# Для полного запуска нужно: Linux на amd64 с valgrind, python3, gcc,
# libssl-dev, openssl и libengine-gost-openssl; стенд не должен делить ресурсы
# с другими задачами во время теста по времени.
set -eu
cd "$(dirname "$0")/.."

echo "== gofmt"
bad="$(gofmt -l .)"
if [ -n "$bad" ]; then
    echo "не отформатировано:"; echo "$bad"; exit 1
fi

echo "== go build (в том числе для arm64)"
# go vet не замечает функцию без тела (например, потерянный файл .s), а
# компилятор замечает.
go build ./...
GOOS=linux GOARCH=arm64 go build ./...

echo "== go vet"
go vet ./...

echo "== go test -race"
go test -count=1 -race ./...

if command -v valgrind >/dev/null 2>&1; then
    echo "== постоянство времени под valgrind"
    sh tools/ctcheck/run.sh
else
    echo "== valgrind не найден: проверка постоянства времени пропущена"
fi

if [ "${1:-}" = full ]; then
    echo "== сверка с gost-engine"
    KUZNEC_GOST_ENGINE=require go test -count=1 -run GostEngine -v .
    echo "== тест по времени"
    sh tools/timing.sh
fi
