# 06. HTTP API локального web-интерфейса

Контракт между `internal/web` (сервер) и `web/` (фронтенд) для этапа 4
[PLAN, 4.1–4.2]. Сервер слушает только `127.0.0.1`. Все ответы — JSON в UTF-8,
кроме выгрузок и SSE. Ошибки: HTTP-код 4xx/5xx и тело
`{"error": "текст на русском"}`.

Время в ответах передаётся двумя полями: метка `*_ts` в нс Unix (для графиков
и вычислений) и строка RFC 3339 со смещением в поясе анализа (для показа).
Пояс анализа — `--tz` команды `serve` (по умолчанию локальный пояс машины),
он приходит в `timezone`. Переключатель в интерфейсе: «пояс анализа» / «UTC»;
форматирование в браузере — по `*_ts` через `Intl.DateTimeFormat` с `timeZone`,
микросекунды — из остатка метки.

Модели потока, события и счётчиков совпадают с JSON отчёта
(`internal/report`, `svanalyzer analyze --json`, `schema_version` "1"):
поля `streams[]`, `events[]`, `counts`, `counts_by_severity`, `files[]`, `run`.
В API у события дополнительно есть `index` — сквозной номер события в анализе
(стабильный идентификатор для выделения и ссылок).

## Анализы

| Метод и путь | Назначение |
|---|---|
| `GET /api/analyses` | список анализов процесса: `[{id, name, files:[имена], state, created, progress}]`, новые первыми |
| `POST /api/analyses` | multipart, поле `files` (1…N файлов одного захвата, например eth0 и eth1); анализ идёт прямо из потока загрузки, файл на диск не сохраняется. Ответ `201 {id}` сразу после приёма заголовков; прогресс — по SSE |
| `POST /api/analyses/local` | `{"paths": ["/абсолютный/путь/eth0.pcap", ...]}` — анализ файлов с диска; включает детальный ряд при увеличении. Ответ `201 {id}` |
| `GET /api/analyses/{id}` | сводка: `{id, name, state, error?, progress, source: "upload"\|"local", detail: bool, report: {schema_version, tool, run, files, counts, counts_by_severity, overflow, streams_total, events_total}}` (`report` — после завершения) |
| `GET /api/analyses/{id}/events` | SSE, см. ниже |
| `POST /api/analyses/{id}/cancel` | отмена через `context`; `202` |
| `DELETE /api/analyses/{id}` | отмена (если идёт) и удаление из истории; `204` |

`state`: `running`, `done`, `failed`, `canceled`.

`progress`: `{bytes, total_bytes, frames, stage, elapsed_ns}`; `total_bytes` —
сумма размеров файлов (для загрузки — из заголовков части, если известны,
иначе 0); `stage`: `reading`, `finishing`, `done`.

### SSE `GET /api/analyses/{id}/events`

`Content-Type: text/event-stream`. События:
- `progress` — `data: {progress}` не чаще 10 раз в секунду;
- `done` — `data: {сводка как в GET /api/analyses/{id}}`, затем поток закрывается;
- `error` — `data: {"error": "…"}` (в т.ч. отмена: `"прервано"`), затем закрытие.

Подключение к завершённому анализу сразу даёт `done` или `error`.

## Результаты (после `done`)

| Метод и путь | Ответ |
|---|---|
| `GET /api/analyses/{id}/streams` | `{timezone, streams: [поток отчёта]}` — все потоки, включая объединённый A+B |
| `GET /api/analyses/{id}/issues` | `{total, offset, limit, items: [событие отчёта + index]}` |
| `GET /api/analyses/{id}/series` | ряды для графиков, см. ниже |
| `GET /api/analyses/{id}/export.xlsx` | xlsx отчёта (`Content-Disposition` с именем как у `analyze --xlsx`) |
| `GET /api/analyses/{id}/export.json` | JSON отчёта |
| `GET /api/analyses/{id}/export.csv` | CSV событий |
| `POST /api/analyses/{id}/save` | только для `local`: сохранить JSON рядом с первым дампом (`<каталог>/61850_9_2_pcap_<имя>.json`); ответ `{path}` |

### Фильтр `issues`

Параметры (все необязательные, сочетаются по «И»):
- `stream` — индекс потока (можно несколько через запятую);
- `code` — код события (несколько через запятую);
- `sev` — `E`, `W`, `I` (несколько через запятую);
- `from`, `to` — метки нс Unix: событие пересекает интервал `[from, to]`;
- `q` — подстрока (без учёта регистра) в тексте, svID, src MAC, коде;
- `offset` (0), `limit` (по умолчанию 200, не больше 5000);
- `sort` — `time` (по умолчанию), `-time`, `sev`, `code`, `stream`.

Порядок по умолчанию — по времени начала, как в отчёте. Фильтр по 200 000
событий должен отвечать быстрее 100 мс.

### Ряды `series`

`GET /api/analyses/{id}/series?stream=&metric=&from=&to=&px=`
- `stream` — индекс потока (обязателен);
- `metric` — `dt` | `dev` | `state` | `phase`;
- `from`, `to` — метки нс (по умолчанию — весь поток);
- `px` — ширина графика в точках (по умолчанию 1000, не больше 4000).

Сервер выбирает уровень пирамиды так, чтобы корзин на интервале было не больше
`px` (1 мс → 10 мс → 100 мс → 1 с; при нехватке — объединение корзин
уровня). Для анализа `local` при интервале, где на пиксель приходится меньше
корзины 1 мс, сервер перечитывает участок файла и отдаёт кадры поштучно
(`level_ns: 0`). Ответ:

```json
{"stream": 3, "metric": "dt", "level_ns": 1000000, "from": 0, "to": 0,
 "x": [/* начало корзины, нс Unix */],
 "min": [/* значение или null — нет кадров в корзине */],
 "max": [ ... ]}
```

Значения по метрикам (min и max по корзине):
- `dt` — интервал между соседними кадрами потока, мкс (дробное);
- `dev` — отклонение smpCnt от ожидаемого на переходе: `CntStep − 1` для шага
  вперёд, отрицательное для шага назад и 0 для дубля (+ — пропуск, − — повтор или
  шаг назад), отсчёты;
- `phase` — φ кадра (момент smpCnt = 0 относительно начала секунды), мкс со знаком
  в (−500 000; 500 000];
- `state` — вместо `min`/`max` поля `sync` (smpSynch последнего кадра корзины:
  0, 1, 2 или 3 — прочие), `lan_a`, `lan_b` (1 — в корзине были кадры этой LAN,
  0 — не было, `null` — поток без PRP).

При `level_ns: 0` (детальный ряд) `x` — метки кадров, `min == max` — значение
кадра, добавляется `frame` — номера кадров в файле.

## Сервер и CLI

`svanalyzer serve [--addr 127.0.0.1:0] [--no-browser] [--tz <пояс>] [--config cfg.yaml]`:
слушает только localhost (адрес не localhost — ошибка), печатает адрес в журнал,
открывает браузер (`open` / `xdg-open` / `rundll32 url.dll,FileProtocolHandler`).
SPA раздаётся из `internal/web/dist` (`go:embed`); неизвестные пути вне `/api/` —
`index.html`. Сборка фронтенда — `task web-build` (`web/` → `internal/web/dist`);
в git лежит заглушка `internal/web/dist/index.html`.

Лимиты: размер загрузки не ограничен (анализ потоковый); одновременно идёт не
больше `GOMAXPROCS` анализов; история — в памяти процесса до выхода.
