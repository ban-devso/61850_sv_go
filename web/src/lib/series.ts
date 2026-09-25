// Уровни пирамиды рядов [06, «Ряды series»]: 1 мс → 10 мс → 100 мс → 1 с.
// Выбор уровня нужен mock-серверу (так же, как на сервере) и клиенту —
// чтобы не перезапрашивать ряд, когда после зума данных уже достаточно.

export const LEVELS_NS = [1_000_000, 10_000_000, 100_000_000, 1_000_000_000] as const;

export const MAX_PX = 4000;
export const DEFAULT_PX = 1000;

export interface LevelChoice {
  /** Базовый уровень пирамиды; 0 — кадры поштучно (детальный ряд). */
  level_ns: number;
  /** Во сколько корзин уровня сливается одна точка (≥ 1). */
  merge: number;
  /** Ширина точки ряда, нс (level_ns · merge; 0 — кадры). */
  bucket_ns: number;
}

/** Ширина графика в точках с ограничениями контракта. */
export function clampPx(px: number): number {
  if (!Number.isFinite(px) || px <= 0) return DEFAULT_PX;
  return Math.max(1, Math.min(MAX_PX, Math.round(px)));
}

/**
 * Уровень для интервала spanNs на px точек: самый мелкий, у которого
 * корзин не больше px; если и 1 с мало — объединение корзин 1 с.
 * detail — анализ с диска: при интервале, где на точку приходится меньше
 * 1 мс, отдаются кадры поштучно.
 */
export function pickLevel(spanNs: number, px: number, detail: boolean): LevelChoice {
  const p = clampPx(px);
  const span = Math.max(1, spanNs);
  if (detail && span / p < LEVELS_NS[0]) return { level_ns: 0, merge: 1, bucket_ns: 0 };
  for (const l of LEVELS_NS) {
    if (Math.ceil(span / l) <= p) return { level_ns: l, merge: 1, bucket_ns: l };
  }
  const top = LEVELS_NS[LEVELS_NS.length - 1];
  const merge = Math.ceil(Math.ceil(span / top) / p);
  return { level_ns: top, merge, bucket_ns: top * merge };
}

/** Интервал показа события, нс: само событие и поля по 40 % (не меньше 4 мс). */
export function eventZoom(start: number, end: number): [number, number] {
  const a = Math.min(start, end);
  const b = Math.max(start, end);
  const pad = Math.max(4e6, (b - a) * 0.4);
  return [a - pad, b + pad];
}

export interface Loaded {
  from: number;
  to: number;
  /** level_ns ответа (для слитых корзин — ширина точки). */
  level_ns: number;
}

/**
 * Нужно ли перезапросить ряд для видимого интервала [from, to]: интервал
 * вышел за загруженный или на этой ширине доступен более мелкий уровень.
 */
export function needsRefetch(
  loaded: Loaded | null,
  from: number,
  to: number,
  px: number,
  detail: boolean,
): boolean {
  if (!loaded) return true;
  if (from < loaded.from || to > loaded.to) return true;
  const want = pickLevel(to - from, px, detail);
  if (loaded.level_ns === 0) return false; // уже кадры поштучно
  return want.bucket_ns < loaded.level_ns;
}
