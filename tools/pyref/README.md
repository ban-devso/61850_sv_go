# Эталонные скрипты на Python

Скрипты разбора дампов, которыми собраны наблюдения из
[docs/05, разд. 11](../../docs/05-iec61850-sv-reference.md). Зависят только
от стандартной библиотеки Python 3. Служат эталоном при сверке декодера
и детекторов на Go, пока нет tshark.

| Скрипт | Что делает |
|---|---|
| `svscan.py` | Разбор pcap/pcapng: формат, L2, заголовок SV, ASDU, PRP/HSR, частоты. Остальные скрипты импортируют из него `read_pcap`, `ber_len`, `tlvs` |
| `svsum.py` | Сводка по файлу: потоки, частоты, noASDU, каналы, теги ASDU, smpSynch, приоритеты, PRP LanId и LSDUsize |
| `svgaps.py` | Разрывы smpCnt по ключу (svID, src MAC) |
| `svgap2.py` | Разрывы smpCnt с разделением на первые 50 мс и остальное (артефакт старта захвата) |
| `svbig.py` | Паузы по времени (> 2 мс) и метки времени, идущие назад |
| `svedges.py` | Края потоков в файле: начало потока (svID, src MAC) после первого кадра файла и конец до последнего; итог — потоков, начавшихся через 0,8–0,91 с (эталон `StartDelay`/`EndEarly` по уточнению п. 12 `docs/PLAN.md`) |
| `svcnt.py` | Дубли, шаги назад и выход smpCnt за частоту, ошибки формата по потокам (svID, src MAC, LanId) |
| `svphase.py` | Фаза smpCnt = 0 относительно часов захвата по потокам (медиана по первым 150 000 кадрам файла) |
| `svphase2.py` | Фаза smpCnt = 0 по участкам между разрывами потока и сравнение групп MU на общих участках — эталон `SMPCNT0_PHASE` по уточнению п. 6 `docs/PLAN.md`: участки (кадры, число отсчётов, φ) и события по файлу и потоку |
| `svquality.py` | Датасет, quality и HSR по потокам (svID, src MAC, LanId): число ASDU с каждым признаком quality (биты 0–13) всего и по каналам, переходы `QUALITY`, смены длины seqData без смены confRev (`DATASET_SIZE_CHANGE`), кадры HSR и неверный LSDUsize (`HSR_LSDU_BAD`) — эталон `internal/analysis/dataset_realdumps_test.go` |
| `svident.py` | Конфигурация и идентификация по файлам (этап 5): число ключей потока по priority ≠ ожидаемому, потоки без VLAN, с APPID вне 0x4000–0x7FFF и неверным dst MAC, варианты svID (конфликты), кадры с Simulate, смены confRev, резервные smpSynch, gmIdentity при smpSynch = 2 — эталон `internal/analysis/identity_realdumps_test.go` |
| `svjitter.py` | Окна `TIME_JITTER` по потокам и флаг «общая причина»: задержки кадров, совпавшие в окне 10 мс у ≥ 50 % активных потоков файла (не меньше 3), большинство в окне — флаг (этап 5 `docs/PLAN.md`) |
| `svaccept.sh` | Эталон приёмки этапа 2: вывод `svbig.py`, `svgap2.py`, `svgaps.py`, `svphase.py`, `svphase2.py`, `svcnt.py`, `svprp.py seqall`, `svprp.py pairs`, `svquality.py`, `svident.py` и `svjitter.py` по всем дампам в `testdata/golden/real/accept/` для `internal/analysis/acceptance_realdumps_test.go` |
| `svgolden.py` | Эталонная сводка разбора по каждому дампу в JSON (`testdata/golden/real/`) для приёмки декодера: потоки, кадры и ASDU, частоты, noASDU, каналы, теги, priority, LanId, LSDUsize |

Запуск:

```bash
python3 tools/pyref/svsum.py testdata/real/dump.pcap
python3 tools/pyref/svgolden.py testdata/real testdata/golden/real
sh tools/pyref/svaccept.sh testdata/real testdata/golden/real/accept
```

Скрипты писались для разового исследования: частота в `svgap2.py` задана
по имени svID. Для эталонных сравнений в тестах опирайтесь на `svscan.py`
и `svbig.py`.
