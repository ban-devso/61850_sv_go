// Деления оси времени: шаг «круглый» в секундах, подписи — время суток
// в зоне показа с точностью, достаточной для шага.

import { formatClock, type Zone } from "./time";

const STEPS_NS = [
  1e3, 2e3, 5e3, 1e4, 2e4, 5e4, 1e5, 2e5, 5e5, 1e6, 2e6, 5e6, 1e7, 2e7, 5e7, 1e8, 2e8, 5e8, 1e9,
  2e9, 5e9, 1e10, 15e9, 3e10, 6e10, 12e10, 3e11, 6e11, 9e11, 18e11, 36e11, 72e11, 216e11, 432e11,
  864e11,
];

/** Шаг делений, нс: не меньше minPx пикселей между делениями. */
export function tickStep(spanNs: number, widthPx: number, minPx = 90): number {
  const want = (spanNs / Math.max(1, widthPx)) * minPx;
  for (const s of STEPS_NS) if (s >= want) return s;
  return STEPS_NS[STEPS_NS.length - 1];
}

/**
 * Деления на [from, to]. Шаг ≥ 1 с выравнивается по секундам зоны UTC:
 * у поясов со смещением в целые минуты это те же границы секунд и минут.
 */
export function timeTicks(
  from: number,
  to: number,
  widthPx: number,
  minPx = 90,
): { step: number; ticks: number[] } {
  const step = tickStep(to - from, widthPx, minPx);
  const ticks: number[] = [];
  // Метки ≈1,7·10¹⁸ нс неточны в double: выравниваем в мкс
  const stepUs = step / 1000;
  let t = Math.ceil(from / 1000 / stepUs) * stepUs;
  const end = to / 1000;
  for (let i = 0; t <= end && i < 1000; i++, t += stepUs) ticks.push(t * 1000);
  return { step, ticks };
}

/** Подпись деления: секунды, миллисекунды или микросекунды по шагу. */
export function tickLabel(ts: number, step: number, zone: Zone): string {
  const s = formatClock(ts, zone); // HH:MM:SS.ffffff
  if (step >= 1e9) return s.slice(0, 8);
  if (step >= 1e6) return s.slice(0, 12);
  return s;
}
