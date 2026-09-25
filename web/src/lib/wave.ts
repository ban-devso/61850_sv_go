// Окна осциллограммы и фрагмента pcap, прореживание отсчётов min/max
// [06, «Осциллограмма waveform»] — общее у mock-сервера и интерфейса.

/** Предел окна waveform, rms и compare, нс [06, «Пределы»]. */
export const WAVE_MAX_NS = 2e9;
/** Предел фрагмента pcap, нс. */
export const PCAP_MAX_NS = 60e9;
/** Предел числа потоков векторной диаграммы. */
export const PHASOR_MAX_STREAMS = 32;
/** Предел числа периодов окна ДПФ. */
export const PHASOR_MAX_PERIODS = 50;

/** Интервал, нс. */
export type Span = [number, number];

/** Длины окна осциллограммы на выбор, нс. */
export const WINDOWS_NS = [20e6, 40e6, 100e6, 200e6, 500e6, 1e9, 2e9] as const;

/**
 * Окно осциллограммы на месте события: событие и поля по 20 % (не меньше
 * одного периода 50 Гц — 20 мс), всего не больше 2 с; у длинного события —
 * его начало (там, где что-то случилось).
 */
export function oscWindow(start: number, end: number): Span {
  const a = Math.min(start, end);
  const b = Math.max(start, end);
  const pad = Math.max(20e6, (b - a) * 0.2);
  if (b - a + 2 * pad <= WAVE_MAX_NS) return [a - pad, b + pad];
  return [a - 0.25 * WAVE_MAX_NS, a + 0.75 * WAVE_MAX_NS];
}

/**
 * Окно фрагмента pcap вокруг события: событие с полями по 40 % (не меньше
 * 100 мс), не больше 60 с — у длинного события от начала.
 */
export function pcapWindow(start: number, end: number): Span {
  const a = Math.min(start, end);
  const b = Math.max(start, end);
  const pad = Math.max(100e6, (b - a) * 0.4);
  const from = a - pad;
  return [from, Math.min(b + pad, from + PCAP_MAX_NS)];
}

/** Окно длиной len с тем же началом; если from + len вне [lo, hi] — сдвиг. */
export function withLength(w: Span, len: number, bounds?: Span): Span {
  let from = w[0];
  if (bounds) {
    from = Math.min(from, bounds[1] - len);
    from = Math.max(from, bounds[0]);
  }
  return [from, from + len];
}

/** Окно не длиннее max: первые max нс. */
export function clampSpan(w: Span, max = WAVE_MAX_NS): Span {
  return w[1] - w[0] > max ? [w[0], w[0] + max] : w;
}

export interface MinMax {
  bucket_ns: number;
  x: number[];
  min: (number | null)[][];
  max: (number | null)[][];
}

/**
 * Корзины min/max по контракту: bucket_ns = ⌈(to − from + 1) / px⌉,
 * корзина k — [from + k·bucket_ns, from + (k+1)·bucket_ns), x — её начало,
 * пустая — null. Если отсчётов не больше px — отсчёты как есть (bucket_ns 0).
 * xs — время отсчётов по возрастанию, vals[канал][отсчёт] (null — разрыв).
 */
export function decimate(
  xs: readonly number[],
  vals: readonly (readonly (number | null)[])[],
  from: number,
  to: number,
  px: number,
): MinMax {
  const samples = xs.length;
  if (samples <= px) {
    return {
      bucket_ns: 0,
      x: [...xs],
      min: vals.map((v) => [...v]),
      max: vals.map((v) => [...v]),
    };
  }
  const bucket = Math.ceil((to - from + 1) / px);
  const n = Math.ceil((to - from + 1) / bucket);
  const x = Array.from({ length: n }, (_, k) => from + k * bucket);
  const min = vals.map(() => new Array<number | null>(n).fill(null));
  const max = vals.map(() => new Array<number | null>(n).fill(null));
  for (let i = 0; i < samples; i++) {
    const k = Math.floor((xs[i] - from) / bucket);
    if (k < 0 || k >= n) continue;
    for (let c = 0; c < vals.length; c++) {
      const v = vals[c][i];
      if (v == null) continue;
      const lo = min[c][k];
      const hi = max[c][k];
      if (lo === null || v < lo) min[c][k] = v;
      if (hi === null || v > hi) max[c][k] = v;
    }
  }
  return { bucket_ns: bucket, x, min, max };
}

/** Наибольший модуль по каналу (пик окна); null — значений нет. */
export function peak(
  min: readonly (number | null)[],
  max: readonly (number | null)[],
): number | null {
  let p: number | null = null;
  for (let i = 0; i < min.length; i++) {
    for (const v of [min[i], max[i]]) {
      if (v == null) continue;
      const a = Math.abs(v);
      if (p === null || a > p) p = a;
    }
  }
  return p;
}

/** Число разрывов линии: точки null между точками со значениями. */
export function gaps(v: readonly (number | null)[]): number {
  let n = 0;
  let seen = false;
  let open = false;
  for (const x of v) {
    if (x == null) {
      if (seen) open = true;
    } else {
      if (open) n++;
      open = false;
      seen = true;
    }
  }
  return n;
}
