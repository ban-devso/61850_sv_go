// Фильтр отображения Wireshark для события.
//
// Основной вариант — по номерам кадров файла события:
//   eth.src == 9c:d3:32:00:a0:e9 && sv.svID == "AMU9" && frame.number >= 34079 && frame.number <= 50118
// Номера start_frame/end_frame отчёта — номера кадров в файле `frame.file`
// (как `frame.number` в Wireshark, с 1), поэтому фильтр точный, не зависит
// от часового пояса Wireshark и от точности меток. Годится, только если в
// Wireshark открыт именно этот файл (не результат mergecap). У паузы это
// последний кадр потока до неё и первый после: в выборке ровно 2 кадра,
// а dt виден в frame.time_delta_displayed.
//
// Запасной вариант — по времени через frame.time_epoch (секунды Unix, UTC):
//   ... && frame.time_epoch >= 1667256502.999909 && frame.time_epoch <= 1667256504.000624
// Работает в любом файле того же захвата, в том числе в склеенном. Строка
// frame.time здесь не используется: Wireshark разбирает её в своём локальном
// поясе, и фильтр из браузера в другом поясе промахнулся бы на часы.

import type { EventItem, FileInfo } from "./types";
import { tsToUs } from "./time";

export interface WiresharkFilters {
  /** По номерам кадров файла события; null — номера неизвестны. */
  byFrames: string | null;
  /** По времени захвата (frame.time_epoch). */
  byTime: string;
  /** Имя файла, к которому относятся номера кадров. */
  fileName: string | null;
}

/** Строковый литерал фильтра Wireshark с экранированием. */
export function wsString(s: string): string {
  return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

/** Метка нс → секунды Unix с 6 знаками без потери точности. */
export function epochSeconds(ts: number): string {
  const us = tsToUs(ts);
  const neg = us < 0;
  const a = Math.abs(us);
  const s = Math.floor(a / 1e6);
  const f = a - s * 1e6;
  return `${neg ? "-" : ""}${s}.${String(f).padStart(6, "0")}`;
}

/** Условие на поток события: src MAC и svID (у событий файла — что известно). */
function streamClause(e: EventItem): string[] {
  const out: string[] = [];
  if (e.src) out.push(`eth.src == ${e.src.toLowerCase()}`);
  if (e.svid) out.push(`sv.svID == ${wsString(e.svid)}`);
  return out;
}

export function wiresharkFilters(e: EventItem, files: FileInfo[]): WiresharkFilters {
  const base = streamClause(e);
  const t0 = Math.min(e.start_ts, e.end_ts);
  const t1 = Math.max(e.start_ts, e.end_ts);
  const byTime = [
    ...base,
    `frame.time_epoch >= ${epochSeconds(t0)}`,
    `frame.time_epoch <= ${epochSeconds(t1)}`,
  ].join(" && ");

  let byFrames: string | null = null;
  let fileName: string | null = null;
  // У объединённого потока A+B (source.file = −1) кадр конца может лежать
  // в другом файле, чем кадр начала: номера несопоставимы, только время.
  if (e.frame && e.frame.file >= 0 && e.source.file === e.frame.file && e.start_frame > 0) {
    const f0 = Math.min(e.start_frame, e.end_frame || e.start_frame);
    const f1 = Math.max(e.start_frame, e.end_frame || e.start_frame);
    byFrames = [...base, `frame.number >= ${f0}`, `frame.number <= ${f1}`].join(" && ");
    fileName = files.find((f) => f.index === e.frame.file)?.name ?? null;
  }
  return { byFrames, byTime, fileName };
}

/** Фильтр по умолчанию: по кадрам, если они известны, иначе по времени. */
export function wiresharkFilter(e: EventItem, files: FileInfo[]): string {
  const f = wiresharkFilters(e, files);
  return f.byFrames ?? f.byTime;
}
