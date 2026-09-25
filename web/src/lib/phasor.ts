// Векторная диаграмма [06, «Векторы phasors»]: нормировка длин, углы
// относительно опорного, отбраковка каналов без сигнала и подписи значений.

import { channelViews, type ChannelView, type Kind, type Role } from "./channels";
import { fmtD, fmtN } from "./time";
import type { PhasorStream } from "./types";

/**
 * Доля от наибольшей амплитуды своей группы (поток × ток/напряжение),
 * ниже которой угол не определён: нейтраль без тока, канал без сигнала —
 * их угол шум [06, «Векторы»: «не рисовать векторы с mag меньше порога»].
 */
export const NEGLIGIBLE = 0.01;

/** Нормировка длин: общая шкала для всех потоков или своя у каждого потока. */
export type Norm = "common" | "stream";

export interface Vector {
  /** Порядковый номер потока в ответе (0 — первый). */
  slot: number;
  stream: number;
  svid: string;
  ch: ChannelView;
  /** Действующее значение; null — нет полного окна. */
  mag: number | null;
  /** Угол относительно опорного, градусы в (−180; 180]; null — не определён. */
  angle: number | null;
  /** Длина на диаграмме, доля радиуса [0, 1]. */
  len: number;
  /** Угол не определён: амплитуда меньше NEGLIGIBLE от наибольшей в группе. */
  weak: boolean;
}

/** Угол в (−180; 180]. */
export function wrapDeg(a: number): number {
  let x = a % 360;
  if (x <= -180) x += 360;
  if (x > 180) x -= 360;
  return x;
}

/** Разность углов a − b в (−180; 180]. */
export function angleDiff(a: number, b: number): number {
  return wrapDeg(a - b);
}

/** Наибольшая амплитуда по видам: ключ «поток|вид» или «*|вид» (общая шкала). */
export function groupMax(vs: readonly Pick<Vector, "slot" | "ch" | "mag">[], norm: Norm) {
  const m = new Map<string, number>();
  for (const v of vs) {
    if (v.mag == null || !Number.isFinite(v.mag)) continue;
    const k = (norm === "common" ? "*" : v.slot) + "|" + v.ch.kind;
    m.set(k, Math.max(m.get(k) ?? 0, Math.abs(v.mag)));
  }
  return m;
}

/**
 * Векторы ответа phasors с назначением каналов: длина — доля наибольшей
 * амплитуды своего вида (токи и напряжения — отдельные шкалы; norm —
 * общая для всех потоков или своя у каждого); weak — амплитуда меньше
 * NEGLIGIBLE от наибольшей в группе «поток × вид» (угол не определён).
 */
export function buildVectors(
  streams: readonly PhasorStream[],
  rolesOf: (s: PhasorStream) => Role[] | null,
  norm: Norm,
): Vector[] {
  const out: Vector[] = [];
  streams.forEach((s, slot) => {
    for (const ch of channelViews(s.channels, rolesOf(s))) {
      out.push({
        slot,
        stream: s.stream,
        svid: s.sv_id,
        ch,
        mag: s.mag?.[ch.index] ?? null,
        angle: s.angle?.[ch.index] ?? null,
        len: 0,
        weak: false,
      });
    }
  });
  const scale = groupMax(out, norm);
  const own = groupMax(out, "stream");
  for (const v of out) {
    if (v.mag == null) {
      v.angle = null;
      continue;
    }
    const k = (norm === "common" ? "*" : v.slot) + "|" + v.ch.kind;
    const max = scale.get(k) ?? 0;
    v.len = max > 0 ? Math.min(1, Math.abs(v.mag) / max) : 0;
    const g = own.get(v.slot + "|" + v.ch.kind) ?? 0;
    v.weak = !(g > 0) || Math.abs(v.mag) < NEGLIGIBLE * g;
    if (v.weak) v.angle = null;
  }
  return out;
}

/** Масштаб шкалы вида: наибольшая амплитуда (радиус диаграммы). */
export function scaleOf(vs: readonly Vector[], kind: Kind, slot?: number): number {
  let m = 0;
  for (const v of vs)
    if (v.ch.kind === kind && v.mag != null && (slot === undefined || v.slot === slot))
      m = Math.max(m, Math.abs(v.mag));
  return m;
}

/**
 * Разность угла канала потока с тем же каналом (по подписи) опорного
 * потока: показывает сдвиг MU целиком (например, 9° при smpCnt на 2
 * отсчёта больше при 4000 Гц [06, «Векторы»]); null — нет пары или угла.
 */
export function refStreamDiff(vs: readonly Vector[], v: Vector, refSlot: number): number | null {
  if (v.angle == null || v.slot === refSlot) return null;
  const r = vs.find((x) => x.slot === refSlot && x.ch.label === v.ch.label);
  if (!r || r.angle == null) return null;
  return angleDiff(v.angle, r.angle);
}

/** Точка конца вектора в SVG: угол против часовой стрелки от оси X. */
export function polar(len: number, deg: number, r: number): [number, number] {
  const a = (deg * Math.PI) / 180;
  return [r * len * Math.cos(a), -r * len * Math.sin(a)];
}

/** Действующее значение с единицей: «12,76 А», «66,34 кВ», «1 234 ед.». */
export function fmtMag(v: number | null | undefined, unit: string): string {
  if (v == null || !Number.isFinite(v)) return "—";
  const a = Math.abs(v);
  if (unit === "V") return a >= 1000 ? `${fmtD(v / 1000, 2)} кВ` : `${fmtD(v, a >= 100 ? 1 : 2)} В`;
  if (unit === "A") return a >= 1000 ? `${fmtD(v / 1000, 3)} кА` : `${fmtD(v, a >= 100 ? 1 : 3)} А`;
  return `${a >= 100 ? fmtN(Math.round(v)) : fmtD(v, 2)} ед.`;
}

/** Угол со знаком: «−10,58°», «+0,00°». */
export function fmtAngle(v: number | null | undefined): string {
  if (v == null || !Number.isFinite(v)) return "—";
  const s = fmtD(Math.abs(v), 2);
  return (v < 0 ? "−" : v > 0 ? "+" : "") + s + "°";
}

/** Подпись вектора: «Ua 66,34 кВ ∠ −10,58°». */
export function vectorLabel(v: Vector): string {
  const a = v.weak ? "угол не определён" : `∠ ${fmtAngle(v.angle)}`;
  return `${v.ch.label} ${fmtMag(v.mag, v.ch.unit)} ${a}`;
}
