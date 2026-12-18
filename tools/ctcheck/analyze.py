#!/usr/bin/env python3
"""Разбор XML-отчёта Valgrind Memcheck от ctcheck.

Статически слинкованная программа на Go заставляет Memcheck сообщать о
«неинициализированных» значениях и некорректном чтении стека внутри среды
выполнения Go (указатель g лежит в thread-local storage, который Memcheck не
отслеживает, а стеки переключаются). Этот шум появляется и в кадрах самого
пакета при каждом выделении памяти. Поэтому программа запускается дважды: с
помеченным секретом (report.xml) и без пометок (--baseline). Ошибка считается
находкой, только если выполнены все условия:
  - её вид UninitCondition (ветвление или условная пересылка по секрету) или
    UninitValue (адрес памяти по секрету): пометка «неопределённо» порождает
    только такие ошибки, а InvalidRead/InvalidWrite (ложные «чтения ниже
    указателя стека» при переключении стеков горутин; их набор меняется от
    запуска к запуску) к секрету отношения не имеют;
  - её нет в базовом запуске;
  - в её стеке есть функция проверяемого пакета, а самый внутренний кадр не
    в среде выполнения Go (шум рантайма), а в пакете или в стандартной
    библиотеке, которую пакет вызывает на секретных данных.

Использование: analyze.py report.xml [--baseline base.xml] [--expect leak|clean] [--show N]
Код возврата: 0, если результат соответствует ожиданию, 1 иначе.
"""
import os
import sys
import xml.etree.ElementTree as ET

PKG = "github.com/saaremaa/kuznec-gost."

KINDS = {
    "UninitCondition": "branch or conditional move on a secret value",
    "UninitValue": "memory address computed from a secret value",
}

# Самый внутренний кадр находки должен быть в коде, который выполняет работу с
# секретом: в пакете или в стандартной библиотеке, которую он вызывает. Кадры
# runtime.* и ассемблерные заглушки рантайма (gosave_*, ...) - его собственный шум.
CODE_PREFIXES = (PKG, "main.", "crypto/", "bytes.", "internal/bytealg.",
                 "encoding/binary.", "math/bits.")


def load(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    end = text.rfind("</valgrindoutput>")
    return ET.fromstring(text[: end + len("</valgrindoutput>")])


def signature(err):
    """Вид и цепочка имён функций: идентичность ошибки."""
    return (err.findtext("kind", ""), tuple(fr.findtext("fn", "?") for fr in err.iter("frame")))


def public_line(frame):
    """Истина, если строка исходника кадра содержит маркер ctcheck:public."""
    _, file, line, directory = frame
    try:
        with open(os.path.join(directory, file), encoding="utf-8") as f:
            return "ctcheck:public" in f.readlines()[int(line) - 1]
    except (OSError, ValueError, IndexError):
        return False


def main():
    path = sys.argv[1]
    expect = "clean"
    show = 6
    baseline = None
    args = sys.argv[2:]
    while args:
        a = args.pop(0)
        if a == "--expect":
            expect = args.pop(0)
        elif a == "--show":
            show = int(args.pop(0))
        elif a == "--baseline":
            baseline = args.pop(0)

    root = load(path)
    known = set()
    if baseline:
        for err in load(baseline).iter("error"):
            known.add(signature(err))

    findings, noise, declassified = [], 0, 0
    for err in root.iter("error"):
        kind = err.findtext("kind", "")
        if kind not in KINDS:  # InvalidRead и прочее: не связано с секретом
            noise += 1
            continue
        if signature(err) in known:
            noise += 1
            continue
        frames = []
        for fr in err.iter("frame"):
            frames.append((fr.findtext("fn", "?"), fr.findtext("file", "?"),
                           fr.findtext("line", "0"), fr.findtext("dir", "")))
        in_pkg = [f for f in frames if f[0].startswith(PKG)]
        if not in_pkg or not frames[0][0].startswith(CODE_PREFIXES):
            noise += 1
            continue
        # Результат, который функция возвращает, открыт по её контракту.
        # Исходник помечает такие строки маркером "ctcheck:public" - это аналог
        # declassification в ctgrind, заметный при чтении кода.
        if public_line(in_pkg[0]):
            declassified += 1
            continue
        findings.append((kind, frames[0], in_pkg[0]))

    # Различные места (функция и file:line ближайшего кадра пакета).
    sites = {}
    for kind, top, pk in findings:
        key = (kind, pk[0].replace(PKG, ""), "%s:%s" % (pk[1], pk[2]))
        sites[key] = sites.get(key, 0) + 1

    print("  also present without secrets (runtime noise): %d error contexts" % noise)
    if declassified:
        print("  declassified outcome sites (ctcheck:public): %d error contexts" % declassified)
    print("  findings in the package: %d error contexts, %d distinct sites" % (len(findings), len(sites)))
    for (kind, fn, loc), n in sorted(sites.items())[:show]:
        print("    %-48s %-34s %s" % (fn, loc, KINDS.get(kind, kind)))
    if len(sites) > show:
        print("    ... and %d more sites" % (len(sites) - show))

    leaked = bool(findings)
    ok = leaked if expect == "leak" else not leaked
    print("  expected %s, got %s: %s" % (expect, "leak" if leaked else "clean", "OK" if ok else "UNEXPECTED"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
