#!/bin/sh
# Эталон приёмки этапа 2 на реальных дампах (docs/PLAN.md, «Приёмка этапа 2»):
# вывод svbig.py, svgap2.py, svgaps.py, svphase.py, svphase2.py, svcnt.py,
# svprp.py, svquality.py, svident.py (этап 5) и svjitter.py по всем дампам
# в каталог эталонов. Его читают internal/analysis/acceptance_realdumps_test.go
# и тесты групп этапа 5 (*_realdumps_test.go).
#
# Запуск из корня репозитория:
#     sh tools/pyref/svaccept.sh [testdata/real [testdata/golden/real/accept]]
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${1:-testdata/real}" && pwd)
mkdir -p "${2:-testdata/golden/real/accept}"
out=$(cd "${2:-testdata/golden/real/accept}" && pwd)

cd "$root"
# Дампы в лексическом порядке путей относительно корня (как realFiles в Go).
list() {
	find -L . -name '*.pcap' | sed 's|^\./||' | LC_ALL=C sort | tr '\n' '\0'
}

list | xargs -0 python3 "$here/svbig.py" >"$out/svbig.txt"
list | xargs -0 python3 "$here/svgap2.py" >"$out/svgap2.txt"
list | xargs -0 python3 "$here/svgaps.py" >"$out/svgaps.txt"
list | xargs -0 python3 "$here/svphase.py" >"$out/svphase.txt"
list | xargs -0 python3 "$here/svphase2.py" >"$out/svphase2.txt"
python3 "$here/svcnt.py" "$here" . >"$out/svcnt.txt"
python3 "$here/svprp.py" seqall . >"$out/svprp_seqall.jsonl"
python3 "$here/svprp.py" pairs . >"$out/svprp_pairs.jsonl"
python3 "$here/svquality.py" . >"$out/svquality.jsonl"
python3 "$here/svident.py" "$here" . >"$out/svident.jsonl"
python3 "$here/svjitter.py" . >"$out/svjitter.txt"
