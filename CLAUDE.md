# svanalyzer

Анализатор дампов SV-потоков IEC 61850-9-2 на Go: CLI и локальный web-UI в одном
бинарнике. Переписывает анализатор из OGT Commander (Python/Qt), код которого
лежит в `legacy/python/` только для сверки.

## С чего начать

1. [docs/PLAN.md](docs/PLAN.md) — этапы, задачи, критерии приёмки. Статус ведётся
   там (`[ ]` → `[x]`); закрытые задачи отмечать в том же коммите.
2. Правила анализа — [docs/02](docs/02-sv-analyzer-business-logic.md), **разд. 3**.
   Разд. 2 описывает поведение legacy-кода: его дефекты повторять нельзя
   (список — [docs/03](docs/03-audit.md)).
3. Факты о протоколе и пороги — [docs/05](docs/05-iec61850-sv-reference.md).
   При расхождении прав он. Поля, теги, размеры и пороги брать оттуда, не по памяти.
4. Интерфейс — прототип `docs/prototype/sv-analyzer-prototype.html`.

## Команды

```bash
task tests       # go test ./...
task tests-real  # build-тег realdumps, реальные дампы из testdata/real
task lint        # golangci-lint v2 (ставится в ./bin)
task format      # gofumpt + gci
task bench       # бенчмарки internal/...
task fuzz        # FuzzDecode, FUZZ_TIME=5m по умолчанию
task build       # bin/svanalyzer
```

Тесты, бенчмарки и fuzz ограничены `TEST_CPU` ядрами (по умолчанию 4, например
`task tests TEST_CPU=8`). При запуске `go test` напрямую ставить
`GOMAXPROCS=4` и `-p 4 -parallel 4`, чтобы не загружать машину целиком.

Go 1.27.1 указан в `go.mod`; при старой системной версии тулчейн скачается сам
(`GOTOOLCHAIN=auto`).

## Структура

```
cmd/svanalyzer/     CLI: dump | analyze | serve | version
internal/capture/   чтение pcap/pcapng потоком, слияние файлов по времени
internal/decode/    L2, VLAN, HSR, PRP RCT, BER TLV SV — без аллокаций
internal/analysis/  потоки, вывод частоты, детекторы, агрегация событий
internal/report/    модель результата, JSON / xlsx / CSV
internal/oui/       производитель по MAC (data/oui.txt через embed)
internal/web/       HTTP API, SSE, SPA через embed
internal/svtest/    синтетические кадры и pcap с дефектами для тестов
web/                фронтенд (Svelte + Vite + uPlot), появится на этапе 4
testdata/synth/     синтетические дампы
testdata/real       ссылка на реальные дампы, вне git (testdata/README.md)
tools/pyref/        эталонные Python-скрипты разбора дампов
legacy/python/      исходники legacy-анализатора, только для чтения
```

## Правила разработки

- Сначала тест (таблица на синтетике из `internal/svtest`), потом код.
- Ядро (`capture → decode → analysis → report`) не зависит от `web` и CLI.
- Горячий путь без аллокаций; изменения в `decode`/`analysis` проверять
  `task bench` с `-benchmem`.
- Память O(потоков + событий): дамп целиком не читать, все dt не хранить.
- Эвристические пороги — только в `analysis.Config`, со ссылкой на источник
  в комментарии ([02, 3.4] / [05, …]).
- Коды событий — константы, совпадающие с [02, 3.4]; тексты для пользователя на русском.
- Тесты на реальных дампах — build-тег `realdumps`. Эталонные числа
  пересчитываются `tools/pyref`, их не переписывают из документов.
- Логирование — `log/slog`, `fmt.Print*` запрещён линтером.
- Комментарии, документация, сообщения об ошибках и коммиты — на русском.
  Сообщения об ошибках начинаются с маленькой буквы.

## Предметная область: что легко перепутать

- APPID (`0x4000`) и dst MAC одинаковы у всех MU на реальных дампах:
  поток различается по svID + src MAC.
- smpRate в реальных кадрах нет — частоту всегда выводить ([02, 3.3]).
- Главная неисправность в реальных данных — паузы ровно по 1 с при формально
  непрерывном smpCnt. Потери искать **по времени**, а не только по smpCnt.
- Конец PDU — по полю Length; PRP RCT, паддинг и FCS лежат после него.
- На объектах сети пишутся в разные файлы: eth0 — LAN A, eth1 — LAN B,
  prp0 — выход LRE без RCT.
