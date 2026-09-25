// Коды событий [02, 3.4] и подписи серьёзности для интерфейса.

import type { Severity } from "./types";
import {
  Q_DERIVED,
  Q_DETAIL,
  Q_FAILURE,
  Q_INVALID,
  Q_QUESTIONABLE,
  Q_RESERVED,
  Q_SUBSTITUTED,
  Q_TEST,
} from "./qbits";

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
  MU_ASYNC: "MU от разных grandmaster",
  CONFREV_CHANGE: "Смена confRev",
  DATASET_SIZE_CHANGE: "Смена размера датасета",
  QUALITY: "Качество",
  SIMULATION: "Симуляция",
  VLAN_MISSING: "Нет тега VLAN",
  VLAN_PRIORITY: "Приоритет VLAN",
  APPID_RANGE: "APPID вне диапазона",
  DST_MAC_BAD: "Неверный MAC назначения",
  SVID_CONFLICT: "Конфликт svID",
  PRP_WRONG_LAN: "Кадр не из своей LAN PRP",
  PRP_LSDU_BAD: "Неверный LSDUsize PRP",
  PRP_DUP_LEAK: "Дубль PRP в выходе LRE",
  HSR_LSDU_BAD: "Неверный LSDUsize HSR",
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
  appid_vlan_conflict: "разные APPID/VLAN",
  common_cause: "общая причина: хост захвата или коммутатор",
};

export function flagTitle(f: string): string {
  return FLAG_TITLES[f] ?? f;
}

/** Роль файла по имени интерфейса [PLAN, уточнения п. 17, 19]. */
export const ROLE_TITLES: Record<string, string> = {
  lan_a: "LAN A",
  lan_b: "LAN B",
  lre: "выход LRE",
};

export {
  Q_DERIVED,
  Q_DETAIL,
  Q_FAILURE,
  Q_INVALID,
  Q_QUESTIONABLE,
  Q_RESERVED,
  Q_SUBSTITUTED,
  Q_TEST,
} from "./qbits";

export const Q_BIT_TITLES: [number, string][] = [
  [Q_INVALID, "invalid"],
  [Q_RESERVED, "reserved (как invalid)"],
  [Q_QUESTIONABLE, "questionable"],
  [Q_TEST, "test"],
  [Q_SUBSTITUTED, "substituted / operatorBlocked"],
  [Q_FAILURE, "failure / oldData"],
  [Q_DETAIL, "overflow, outOfRange, badReference, oscillatory, inconsistent, inaccurate"],
  [Q_DERIVED, "derived"],
];

/**
 * Худший признак quality точки — цвет полосы: invalid/reserved > questionable
 * > test > прочие флаги (substituted, operatorBlocked, failure, oldData и
 * детальные); derived и good — без заливки (null).
 */
export type QualityLevel = "invalid" | "questionable" | "test" | "other";

export function qualityLevel(mask: number | null | undefined): QualityLevel | null {
  if (!mask) return null;
  if (mask & (Q_INVALID | Q_RESERVED)) return "invalid";
  if (mask & Q_QUESTIONABLE) return "questionable";
  if (mask & Q_TEST) return "test";
  if (mask & (Q_SUBSTITUTED | Q_FAILURE | Q_DETAIL)) return "other";
  return null;
}

/** Расшифровка маски quality: «good», «reserved (как invalid), derived». */
export function qualityText(mask: number | null | undefined): string {
  if (mask == null) return "—";
  if (mask === 0) return "good";
  const parts = Q_BIT_TITLES.filter(([b]) => mask & b).map(([, t]) => t);
  return parts.join(", ");
}

/** Признак quality в метриках потока (dataset.quality.attrs) → подпись. */
export const QUALITY_ATTR_TITLES: Record<string, string> = {
  reserved: "reserved",
  invalid: "invalid",
  questionable: "questionable",
  overflow: "overflow",
  outOfRange: "outOfRange",
  badReference: "badReference",
  oscillatory: "oscillatory",
  failure: "failure",
  oldData: "oldData",
  inconsistent: "inconsistent",
  inaccurate: "inaccurate",
  substituted: "substituted",
  test: "test",
  operatorBlocked: "operatorBlocked",
  derived: "derived",
};

// Как rateSource в internal/report/stream.go
export const RATE_BY_TITLES: Record<string, string> = {
  smp_rate: "поле smpRate",
  wrap: "перенос smpCnt",
  interval: "по интервалам кадров",
  unknown: "не определена",
};
