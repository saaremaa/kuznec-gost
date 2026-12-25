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

echo "== go build (linux, windows, darwin; amd64 и arm64)"
# go vet не замечает функцию без тела (например, потерянный файл .s), а
# компилятор замечает.
go build ./...
for target in linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do
    GOOS=${target%/*} GOARCH=${target#*/} go build ./...
done

echo "== bitslice_gen.go соответствует генератору"
go run ./tools/genbitslice | cmp - bitslice_gen.go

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
    # Без gost-engine на машине сверка пропускается, и это сказано явно.
    # REQUIRE_ENGINE=1 делает отсутствие окружения ошибкой (так её запускает CI).
    mode=1
    [ -n "${REQUIRE_ENGINE:-}" ] && mode=require
    if out="$(KUZNEC_GOST_ENGINE=$mode go test -count=1 -run GostEngine -v . 2>&1)"; then
        if echo "$out" | grep -q -- '--- SKIP'; then
            echo "ПРОПУЩЕНА: нет окружения gost-engine (openssl, gostprov.so, gcc). Сверка выполняется в CI;"
            echo "REQUIRE_ENGINE=1 делает пропуск ошибкой."
        else
            echo "$out" | grep -E '^(ok|--- )'
        fi
    else
        echo "$out"
        exit 1
    fi
    echo "== тест по времени"
    sh tools/timing.sh
fi
