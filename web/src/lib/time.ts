// Форматирование меток времени: метка `*_ts` — нс Unix [06], показ —
// с датой и микросекундами в поясе анализа или в UTC.
//
// Метки в нс (≈1,7·10¹⁸) больше 2⁵³, и после JSON.parse теряют точность
// до ±128 нс. Поэтому метка сначала округляется до микросекунд: число мкс
// (≈1,7·10¹⁵) представимо точно, а pcap и так хранит время в мкс.

import type { TimeZoneInfo } from "./types";

/** Зона показа: имя IANA или фиксированное смещение (если имя неизвестно Intl). */
export type Zone =
  | { kind: "iana"; name: string; label: string }
  | { kind: "offset"; minutes: number; label: string };

export const UTC: Zone = { kind: "iana", name: "UTC", label: "UTC" };

const US_PER_S = 1_000_000;

/** Метка нс → целые микросекунды Unix (с округлением, см. выше). */
export function tsToUs(ts: number): number {
  return Math.round(ts / 1000);
}

/** Смещение «+03:00» → минуты; null — не разобрано. */
export function parseOffset(s: string): number | null {
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(s.trim());
  if (!m) return s.trim() === "Z" ? 0 : null;
  const v = Number(m[2]) * 60 + Number(m[3]);
  return m[1] === "-" ? -v : v;
}

function ianaSupported(name: string): boolean {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: name });
    return true;
  } catch {
    return false;
  }
}

/**
 * Зона анализа из `timezone` отчёта. Поле может прийти объектом
 * {name, abbrev, offset} (как в run.timezone) или строкой (имя IANA).
 */
export function analysisZone(tz: TimeZoneInfo | string | null | undefined): Zone {
  if (!tz) return UTC;
  const info: TimeZoneInfo = typeof tz === "string" ? { name: tz, abbrev: "", offset: "" } : tz;
  const label = info.abbrev || info.name || info.offset || "UTC";
  if (info.name && info.name !== "Local" && ianaSupported(info.name)) {
    return { kind: "iana", name: info.name, label };
  }
  const off = parseOffset(info.offset || "");
  if (off !== null)
    return { kind: "offset", minutes: off, label: label === "Local" ? "UTC" + info.offset : label };
  return UTC;
}

const cache = new Map<string, Intl.DateTimeFormat>();

function formatter(timeZone: string): Intl.DateTimeFormat {
  let f = cache.get(timeZone);
  if (!f) {
    f = new Intl.DateTimeFormat("ru-RU", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
    cache.set(timeZone, f);
  }
  return f;
}

export interface Parts {
  date: string; // 01.11.2022
  time: string; // 01:48:22.150157
}

// Кэш последнего результата: при прокрутке таблицы соседние строки часто
// попадают в ту же секунду, а formatToParts — самая дорогая часть.
let lastKey = "";
let lastDate = "";
let lastHms = "";

/** Метка нс → дата и время с мкс в зоне. */
export function tsParts(ts: number, zone: Zone): Parts {
  const us = tsToUs(ts);
  let sec = Math.floor(us / US_PER_S);
  const frac = us - sec * US_PER_S;
  let tzName = "UTC";
  if (zone.kind === "iana") tzName = zone.name;
  else sec += zone.minutes * 60;
  const key = tzName + "|" + sec;
  if (key !== lastKey) {
    const parts = formatter(tzName).formatToParts(sec * 1000);
    const get = (t: Intl.DateTimeFormatPartTypes) => parts.find((p) => p.type === t)?.value ?? "";
    lastDate = `${get("day")}.${get("month")}.${get("year")}`;
    lastHms = `${get("hour")}:${get("minute")}:${get("second")}`;
    lastKey = key;
  }
  return { date: lastDate, time: `${lastHms}.${String(frac).padStart(6, "0")}` };
}

/** «01.11.2022 01:48:22.150157». */
export function formatTs(ts: number, zone: Zone): string {
  const p = tsParts(ts, zone);
  return `${p.date} ${p.time}`;
}

/** Только время с мкс: «01:48:22.150157». */
export function formatClock(ts: number, zone: Zone): string {
  return tsParts(ts, zone).time;
}

const nf = new Intl.NumberFormat("ru-RU");
const nfCache = new Map<number, Intl.NumberFormat>();

/** Число с разделителями разрядов по-русски. */
export function fmtN(n: number): string {
  return nf.format(n);
}

/** Число с d знаками после запятой. */
export function fmtD(v: number, d: number): string {
  let f = nfCache.get(d);
  if (!f) {
    f = new Intl.NumberFormat("ru-RU", { minimumFractionDigits: d, maximumFractionDigits: d });
    nfCache.set(d, f);
  }
  return f.format(v);
}

/** Длительность в нс: «503 мкс», «1000,7 мс», «2,657 с». */
export function formatDuration(ns: number): string {
  const a = Math.abs(ns);
  if (a < 1_000_000) return `${fmtN(Math.round(ns / 1000))} мкс`;
  if (a < 1_000_000_000) return `${fmtD(ns / 1e6, 1)} мс`;
  if (a < 3600e9) return `${fmtD(ns / 1e9, 3)} с`;
  const h = Math.floor(a / 3600e9);
  const m = Math.floor((a % 3600e9) / 60e9);
  const s = Math.round((a % 60e9) / 1e9);
  return `${h} ч ${m} мин ${s} с`;
}

/** Байты: «10,8 МБ». */
export function formatBytes(b: number): string {
  if (b < 1024) return `${b} Б`;
  if (b < 1024 * 1024) return `${fmtD(b / 1024, 1)} КБ`;
  if (b < 1024 ** 3) return `${fmtD(b / 1024 / 1024, 1)} МБ`;
  return `${fmtD(b / 1024 ** 3, 2)} ГБ`;
}
