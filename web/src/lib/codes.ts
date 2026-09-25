// Коды событий [02, 3.4] и подписи серьёзности для интерфейса.

import type { Severity } from "./types";

export const CODE_TITLES: Record<string, string> = {
  SV_LENGTH_BAD: "Неверная длина SV",
  ASDU_FIELD_SIZE: "Размер поля ASDU",
  NOASDU_MISMATCH: "Несовпадение noASDU",
  SMPCNT_RANGE: "smpCnt вне диапазона",
  SMPCNT_GAP: "Пропуск отсчётов",
  SMPCNT_BACK: "Скачок smpCnt назад",
  DUPLICATE: "Дубли кадров",
  STREAM_LOST: "Потеря потока",
  WHOLE_SECOND_SKIP: "Пауза в целые секунды",
  PUBLISHER_PAUSE: "Пауза публикации",
  CAPTURE_LOSS: "Потери при захвате",
  CAPTURE_TIME_BACK: "Время захвата назад",
  TIME_JITTER: "Джиттер",
  SYNC_CHANGE: "Смена синхронизации",
  SMPCNT0_PHASE: "Сдвиг фазы smpCnt = 0",
  PRP_LAN_MISSING: "Нет дубля PRP",
  PRP_SEQ_GAP: "Разрыв SeqNr PRP",
  // P1 [02, 3.4]
  SMPSYNCH_RESERVED: "smpSynch вне стандарта",
  MU_ASYNC: "MU не синхронны",
  CONFREV_CHANGE: "Смена confRev",
  DATASET_SIZE_CHANGE: "Смена размера набора",
  QUALITY: "Качество",
  SIMULATION: "Симуляция",
  VLAN_MISSING: "Нет тега VLAN",
  VLAN_PRIORITY: "Приоритет VLAN",
  APPID_RANGE: "APPID вне диапазона",
  DST_MAC_BAD: "Неверный MAC назначения",
  SVID_CONFLICT: "Конфликт svID",
  PRP_WRONG_LAN: "Неверный LanId PRP",
  PRP_LSDU_BAD: "Неверный LSDUsize PRP",
};

export function codeTitle(code: string): string {
  return CODE_TITLES[code] ?? code;
}

/** Форма слова по числу: 1 событие, 2 события, 5 событий. */
export function plural(n: number, one: string, few: string, many: string): string {
  const a = Math.abs(n) % 100;
  const b = a % 10;
  if (a > 10 && a < 20) return many;
  if (b === 1) return one;
  if (b >= 2 && b <= 4) return few;
  return many;
}

export const SEVERITIES: Severity[] = ["E", "W", "I"];

export const SEV_SHORT: Record<Severity, string> = { E: "Ошибка", W: "Предупр.", I: "Инфо" };
export const SEV_LONG: Record<Severity, string> = {
  E: "Ошибки",
  W: "Предупреждения",
  I: "Информация",
};
/** Класс CSS: цвет серьёзности. */
export const SEV_CLASS: Record<Severity, "err" | "warn" | "info"> = {
  E: "err",
  W: "warn",
  I: "info",
};
export const SEV_RANK: Record<Severity, number> = { E: 0, W: 1, I: 2 };

/** smpSynch: 0 — нет, 1 — локальная, 2 — глобальная, 3 — прочие значения. */
export const SYNC_TITLES = ["нет", "Local", "Global", "прочее"];
export const SYNC_CLASS = ["err", "warn", "ok", "info"] as const;

export const FLAG_TITLES: Record<string, string> = {
  start_artifact: "артефакт старта захвата",
  sample_period_multiple: "кратно периоду отсчёта",
  restart: "перезапуск MU",
  sync_lost: "потеря синхронизации",
  sync_restored: "восстановление синхронизации",
  phase_jump: "скачок φ",
  noasdu_change: "смена noASDU",
  common_cause: "общая причина: хост захвата или коммутатор",
};

// Как rateSource в internal/report/stream.go
export const RATE_BY_TITLES: Record<string, string> = {
  smp_rate: "поле smpRate",
  wrap: "перенос smpCnt",
  interval: "по интервалам кадров",
  unknown: "не определена",
};
