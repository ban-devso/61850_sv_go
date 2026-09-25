// Package report описывает модель результата анализа и экспорт в JSON,
// xlsx и CSV.
//
// Build строит Report из analysis.Result: шапку (инструмент, время
// анализа, часовой пояс, файлы), потоки с метриками P0 [02, 3.5], счётчики
// событий по кодам и серьёзности и доступ к событиям (Event, Events) без
// копирования. Ядро (analysis) от report не зависит; report не зависит от
// cmd и web.
//
// # Время
//
// Все человекочитаемые времена — в поясе Options.Location (по умолчанию
// локальный пояс машины), с датой и микросекундами и обозначением пояса:
// Time.String — «2022-11-01 01:48:24.000363 MSK», Time.Text — то же без
// пояса (для колонок с поясом в шапке), Report.Zone — пояс для шапки.
// В JSON — RFC 3339 со смещением («2022-11-01T01:48:24.000363+03:00»)
// и метка в нс Unix [PLAN, открытые решения: часовой пояс].
//
// # Соответствие колонкам legacy
//
// Таблица потоков legacy-версии [02, 2.4] → поля Stream:
//
//	61850-9-2 svID          ID.SvID
//	noASDU                  Format.NoASDU (по началу потока; по всему —
//	                        Format.NoASDUMin, Format.NoASDUMax)
//	Кол-во пакетов          Format.ASDUs — в legacy это ASDU, а не кадры;
//	                        кадры — Format.Frames
//	Время smpCnt=0          SmpCnt0.Last (legacy — только последний момент);
//	                        первый — SmpCnt0.First, число — SmpCnt0.Count,
//	                        все — SmpCnt0.Times (выводит только JSON)
//	MAC Source              ID.Src, производитель — ID.SrcVendor
//	MAC Destination         ID.Dst
//	Соответствие Гц         Rate.Rate (отсчётов в секунду), вывод —
//	                        Rate.By / Rate.ByText
//	smpSynch                Sync.Last (значение последнего ASDU); первое —
//	                        Sync.First
//	Мин / Макс smpCnt       SmpCnt.Min, SmpCnt.Max
//	Порядок smpCnt          SmpCnt.OrderOK, текстом — SmpCnt.OrderText()
//	                        («корректен» / «нарушен»)
//	802.1Q VLAN ID          ID.VLANID (−1 — без тега), приоритет —
//	                        ID.VLANPriority
//	PRP 62439 LanID         Source.LAN (поток ведётся по каждой LAN
//	                        отдельно), где встречался ключ — PRP.LANs
//
// Строка события legacy [02, 2.3] «svID, код, время #1, № кадра #1,
// время #2, № кадра #2, описание» → поля Event: SvID, Code (коды
// [02, 3.4] вместо «#smpCnt shift» и т.п.), Start, StartFrame, End,
// EndFrame, Message. Время legacy — UTC без даты; здесь — с датой,
// микросекундами и поясом отчёта. Лист legacy «Ошибки» делится по
// Event.Severity (E — ошибки, W — предупреждения, I — информация).
//
// Метрики P0 [02, 3.5] сверх таблицы legacy: ID.APPID, Format.Tags,
// Format.ChannelsMin/Max, Format.HasSmpRate/HasRefrTm/HasGmIdentity,
// Rate.Mismatch, Sync.Time (время по состояниям smpSynch), Phase
// (медиана, min, max, участки), Timing.Pauses/PauseTime/WholeSecondPauses,
// PRP (по сетям), Span (первый и последний кадр, StartDelay, EndEarly),
// Timing.NegativeDt, Capture.StartArtifact; P1 — Timing.DtP50/DtP99/
// DtMin/DtMax, Format.ConfRevFirst/Last, Events (события по серьёзности),
// Quality (признаки quality, доли invalid и questionable, каналы derived,
// смены размера seqData) и HSR (кадры, LSDU bad).
//
// # xlsx
//
// WriteXLSX пишет листы «Потоки» (колонки legacy [02, 2.4] в том же
// порядке, затем метрики P0 и P1 — streamColumns), «Ошибки»,
// «Предупреждения», «Информация» (события по Severity). Лист legacy
// «61850_9_2» соответствует «Потоки», «Ошибки» — трём листам событий.
// Не выводятся (есть в JSON): все моменты smpCnt = 0 (только число,
// первый и последний), участки φ (только их число), гистограмма
// интервалов, флаги вывода частоты, счётчики ошибок формата потока.
package report
