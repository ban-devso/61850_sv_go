// Mock эндпоинтов этапа 6 [06, «Этап 6»]: синтетические синусы по потокам
// фикстуры. Настоящих отсчётов у mock нет: сигнал строится из числа
// каналов потока (8 — Ia…Un 9-2LE с масштабом, иначе сырые «канал N»),
// разрывы — по событиям пауз и потерь, фаза φ потока (smpCnt = 0
// относительно секунды) сдвигает время по smpCnt, как у реальных MU со
// сдвигом smpCnt на 2 отсчёта (AMU6/AMU9 на 23_36_29 — отставание на 9°).

import type {
  Basis,
  CompareResponse,
  PhasorsResponse,
  PhasorStream,
  RmsResponse,
  Stream,
  WaveChannel,
  WaveformResponse,
} from "../src/lib/types.ts";
import { decimate, WAVE_MAX_NS } from "../src/lib/wave.ts";
import { clampPx } from "../src/lib/series.ts";
import type { FullReport } from "./report.ts";

export class MockError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export const SCALE_NOTE =
  "масштаб 9-2LE (ток 1 мА, напряжение 10 мВ на единицу) — допущение: без SCL тип каналов неизвестен";

const GAP_CODES = new Set([
  "PUBLISHER_PAUSE",
  "STREAM_LOST",
  "WHOLE_SECOND_SKIP",
  "CAPTURE_LOSS",
  "SMPCNT_GAP",
]);

// Частота сети синусов и номинальная φ «правильных» MU, мкс
const F = 50.02;
const PHI_NOM_US = 880;

const NAMES = ["Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"];
const PHASES = ["A", "B", "C", "N", "A", "B", "C", "N"] as const;
// Действующие значения и углы каналов 9-2LE: ток отстаёт на 30°
const RMS8 = [60, 58.7, 58.4, 1.2, 63500, 63600, 63550, 180];
const DEG8 = [-30, -150, 90, 40, 0, -120, 120, -60];

/** Каналы потока [06, «Общие правила»]. */
export function channelsOf(s: Stream): WaveChannel[] {
  const n = Math.max(1, s.counter.channels_max || 8);
  if (n === 8)
    return NAMES.map((name, i) => ({
      index: i,
      name,
      unit: i < 4 ? "A" : "V",
      phase: PHASES[i],
    }));
  return Array.from({ length: n }, (_, i) => ({
    index: i,
    name: `канал ${i + 1}`,
    unit: "raw",
    phase: "",
  }));
}

/** Поток с отсчётами: у объединённого A+B — поток LAN A (иначе B) того же ключа. */
export function dataStream(r: FullReport, s: Stream): Stream {
  if (s.source.file >= 0) return s;
  const same = r.streams.filter((x) => x.svid === s.svid && x.src === s.src && x.source.file >= 0);
  return same.find((x) => x.source.lan === "A") ?? same[0] ?? s;
}

interface Samples {
  s: Stream;
  rate: number;
  chs: WaveChannel[];
  /** Номер отсчёта от эпохи (время по smpCnt у синхронных MU). */
  k: number[];
  /** Метка кадра отсчёта, нс. */
  t: number[];
  /** Вставленная точка разрыва — все значения null. */
  gap: boolean[];
  v: (number | null)[][];
}

/** Действующее значение и угол канала i потока (градусы, в шкале меток кадров). */
function channelModel(s: Stream, chs: WaveChannel[], i: number): { rms: number; deg: number } {
  if (chs.length === 8) {
    let rms = RMS8[i];
    // AMU9 vodovod: фазы A и B есть, фазы C нет (Ic, Uc ≈ 0)
    if (s.svid === "AMU9" && (i === 2 || i === 6)) rms = i === 2 ? 0.004 : 0.12;
    return { rms, deg: DEG8[i] };
  }
  return { rms: 20000 / (1 + (i % 4)), deg: [0, -120, 120, 0][i % 4] };
}

/** Внутри паузы или потери потока. */
function gapsOf(r: FullReport, s: Stream): [number, number][] {
  return r.events
    .filter((e) => e.stream === s.index && GAP_CODES.has(e.code) && e.end_ts > e.start_ts)
    .map((e) => [e.start_ts, e.end_ts] as [number, number]);
}

// Детерминированный шум [−0,5; 0,5)
function noise(a: number, b: number): number {
  let h = (Math.imul(a | 0, 0x9e3779b1) ^ Math.imul(b | 0, 0x85ebca6b)) >>> 0;
  h ^= h >>> 15;
  h = Math.imul(h, 0x2c1b3c6d);
  h ^= h >>> 13;
  return (h >>> 0) / 4294967296 - 0.5;
}

/** Задержка кадра потока, нс: LAN B приходит на ≈22 мкс позже LAN A. */
function latencyNs(s: Stream, k: number): number {
  const lan = s.source.lan === "B" ? 22_000 : 0;
  return lan + Math.round(noise(s.index + 101, k) * 40_000);
}

/** Отсчёты потока на [from, to]: по метке кадра, с точками разрыва. */
export function samplesOf(r: FullReport, st: Stream, from: number, to: number): Samples {
  const s = dataStream(r, st);
  const rate = s.rate > 0 ? s.rate : 4000;
  const chs = channelsOf(s);
  const step = 1e9 / rate;
  const g = gapsOf(r, s);
  const out: Samples = { s, rate, chs, k: [], t: [], gap: [], v: chs.map(() => []) };
  // Общая для всех потоков шкала синусов: секунда начала захвата
  const epoch = Math.floor(Math.min(...r.files.map((f) => f.first_ts)) / 1e9) * 1e9;
  const models = chs.map((_, i) => channelModel(s, chs, i));
  let mu = 0;
  for (const ch of s.svid + s.src) mu = (Math.imul(mu, 31) + ch.charCodeAt(0)) | 0;
  const k0 = Math.ceil(Math.max(from, s.first_ts) / step);
  const k1 = Math.floor(Math.min(to, s.last_ts) / step);
  let prevGap = false;
  let started = false;
  for (let k = k0; k <= k1; k++) {
    const t = k * step;
    if (g.some(([a, b]) => t >= a && t < b)) {
      prevGap = true;
      continue;
    }
    if (prevGap && started) {
      out.k.push(-1);
      out.t.push(out.t[out.t.length - 1] + step);
      out.gap.push(true);
      for (const v of out.v) v.push(null);
    }
    prevGap = false;
    started = true;
    out.k.push(k);
    out.t.push(t + latencyNs(s, k));
    out.gap.push(false);
    // Значение — по времени измерения (метке кадра без задержки); у MU со
    // сдвигом φ время по smpCnt другое (см. mockPhasors)
    const sec = (t - epoch) / 1e9;
    for (let c = 0; c < chs.length; c++) {
      const m = models[c];
      const w = 2 * Math.PI * F * sec + (m.deg * Math.PI) / 180;
      let v = m.rms * Math.SQRT2 * Math.cos(w);
      // шум — по ключу MU: копии LAN A и LAN B одинаковы
      v += m.rms * 0.004 * noise(c * 31 + mu, k);
      out.v[c].push(Math.round(v * 1e3) / 1e3);
    }
  }
  return out;
}

function checkSpan(from: number, to: number): void {
  if (!(to > from)) throw new MockError(400, "неверный интервал: to должен быть больше from");
  if (to - from > WAVE_MAX_NS)
    throw new MockError(
      400,
      `интервал слишком длинный: ${((to - from) / 1e9).toFixed(3)} с, не больше 2s — уменьшите интервал`,
    );
}

function streamOf(r: FullReport, idx: number): Stream {
  const s = r.streams.find((x) => x.index === idx);
  if (!s) throw new MockError(400, `поток ${idx} не найден`);
  return s;
}

function scaled(chs: WaveChannel[]): { scaled: boolean; scale_note?: string } {
  return chs.length === 8 ? { scaled: true, scale_note: SCALE_NOTE } : { scaled: false };
}

export function mockWaveform(
  r: FullReport,
  stream: number,
  from: number,
  to: number,
  pxQ: number,
): WaveformResponse {
  checkSpan(from, to);
  const st = streamOf(r, stream);
  const sm = samplesOf(r, st, from, to);
  const d = decimate(sm.t, sm.v, from, to, clampPx(pxQ));
  const out: WaveformResponse = {
    stream,
    data_stream: sm.s.index,
    from,
    to,
    rate: sm.rate,
    no_asdu: Math.max(1, sm.s.noasdu),
    ...scaled(sm.chs),
    channels: sm.chs,
    samples: sm.gap.filter((g) => !g).length,
    bucket_ns: d.bucket_ns,
    x: d.x,
    min: d.min,
    max: d.max,
    quality: d.x.map((_, i) => (d.min[0]?.[i] == null ? null : 0)),
  };
  if (d.bucket_ns === 0) {
    out.smp_cnt = sm.k.map((k) => (k < 0 ? null : k % sm.rate));
    out.frame = sm.k.map((k) => (k < 0 ? null : 1000 + (k % 100000)));
  }
  return out;
}

/** Действующие значения по окну window отсчётов подряд без разрыва. */
function runningRms(sm: Samples, window: number): (number | null)[][] {
  return sm.v.map((v) => {
    const out: (number | null)[] = [];
    let run = 0;
    let sum = 0;
    for (let i = 0; i < v.length; i++) {
      const x = v[i];
      if (x == null) {
        run = 0;
        sum = 0;
        out.push(null);
        continue;
      }
      run++;
      sum += x * x;
      if (run > window) {
        const old = v[i - window] as number;
        sum -= old * old;
      }
      out.push(run >= window ? Math.sqrt(Math.max(0, sum) / window) : null);
    }
    return out;
  });
}

/** Частота по переходам через ноль вверх с интерполяцией. */
function frequency(sm: Samples, ref: number, grid: number): RmsResponse["freq"] {
  const v = sm.v[ref] ?? [];
  const xs: number[] = [];
  const hz: number[] = [];
  let last: number | null = null;
  let rejected = 0;
  let total = 0;
  let n = 0;
  for (let i = 1; i < v.length; i++) {
    const a = v[i - 1];
    const b = v[i];
    if (a == null || b == null) {
      last = null;
      continue;
    }
    if (a < 0 && b >= 0) {
      const t = sm.t[i - 1] + ((sm.t[i] - sm.t[i - 1]) * -a) / (b - a);
      if (last !== null) {
        const f = 1e9 / (t - last);
        if (Math.abs(f - grid) > grid * 0.2) rejected++;
        else {
          xs.push(Math.round(t));
          hz.push(Math.round(f * 1e4) / 1e4);
          total += t - last;
          n++;
        }
      }
      last = t;
    }
  }
  return {
    ref,
    x: xs,
    hz,
    mean: n ? n / (total / 1e9) : null,
    min: n ? Math.min(...hz) : null,
    max: n ? Math.max(...hz) : null,
    rejected,
  };
}

export function mockRms(
  r: FullReport,
  stream: number,
  from: number,
  to: number,
  pxQ: number,
  refQ: number | null,
  grid = 50,
): RmsResponse {
  checkSpan(from, to);
  const st = streamOf(r, stream);
  const sm = samplesOf(r, st, from, to);
  const window = Math.round(sm.rate / grid);
  const rms = runningRms(sm, window);
  const d = decimate(sm.t, rms, from, to, clampPx(pxQ));
  const ref = refQ ?? (sm.chs.length === 8 ? 4 : 0);
  if (ref < 0 || ref >= sm.chs.length)
    throw new MockError(400, `ref: канал ${ref} вне 0…${sm.chs.length - 1}`);
  const mean = rms.map((v) => {
    const ok = v.filter((x): x is number => x != null);
    return ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : null;
  });
  return {
    stream,
    data_stream: sm.s.index,
    from,
    to,
    rate: sm.rate,
    grid,
    window,
    ...scaled(sm.chs),
    channels: sm.chs,
    bucket_ns: d.bucket_ns,
    x: d.x,
    min: d.min,
    max: d.max,
    mean,
    freq: frequency(sm, ref, grid),
  };
}

/**
 * Основная гармоника по ДПФ [06, «Векторы»]: X = (2/M)·Σ x(tᵢ)·e^(−j·2π·f·(tᵢ − at)),
 * mag = |X|/√2, угол arg X в градусах. ts — нс, at — нс.
 */
export function dft(
  xs: readonly number[],
  ts: readonly number[],
  f: number,
  at: number,
): { mag: number; deg: number } {
  let re = 0;
  let im = 0;
  const m = xs.length;
  for (let i = 0; i < m; i++) {
    const w = 2 * Math.PI * f * ((ts[i] - at) / 1e9);
    re += xs[i] * Math.cos(w);
    im -= xs[i] * Math.sin(w);
  }
  re *= 2 / m;
  im *= 2 / m;
  return { mag: Math.hypot(re, im) / Math.SQRT2, deg: (Math.atan2(im, re) * 180) / Math.PI };
}

const wrap = (a: number) => {
  let x = a % 360;
  if (x <= -180) x += 360;
  if (x > 180) x -= 360;
  return x;
};

export function mockPhasors(
  r: FullReport,
  streams: number[],
  at: number,
  periods: number,
  basis: Basis,
  refQ: { stream: number; channel: number },
  grid = 50,
): PhasorsResponse {
  if (!streams.length) throw new MockError(400, "stream: обязательный параметр");
  if (streams.length > 32) throw new MockError(400, "неверный запрос: потоков — не больше 32");
  if (!(periods >= 1 && periods <= 50))
    throw new MockError(400, "неверный запрос: periods — от 1 до 50");
  const win = Math.round((periods / grid) * 1e9);
  const refStream = refQ.stream >= 0 ? refQ.stream : streams[0];
  const out: PhasorStream[] = streams.map((idx) => {
    const st = streamOf(r, idx);
    const sm = samplesOf(r, st, at - 5e6, at + win + 5e6);
    const phiUs = (sm.s.phase.median_ns || PHI_NOM_US * 1000) / 1000;
    // Время по smpCnt: у MU со сдвигом φ отсчёт помечен на (φ_ном − φ) позже
    const shift = basis === "smpcnt" ? (PHI_NOM_US - phiUs) * 1000 : 0;
    // По меткам кадров — метка кадра (с задержкой MU и сети), по smpCnt —
    // номер отсчёта от эпохи со сдвигом φ
    const tOf = (i: number) => (basis === "smpcnt" ? sm.k[i] * (1e9 / sm.rate) + shift : sm.t[i]);
    const idxs: number[] = [];
    for (let i = 0; i < sm.t.length; i++) {
      if (sm.gap[i]) continue;
      const t = tOf(i);
      if (t >= at && t < at + win) idxs.push(i);
    }
    const expected = Math.round((periods / grid) * sm.rate);
    const full = idxs.length === expected && idxs.every((v, j) => j === 0 || v === idxs[j - 1] + 1);
    const ps: PhasorStream = {
      stream: idx,
      data_stream: sm.s.index,
      sv_id: sm.s.svid,
      synced: sm.s.sync.last !== 0,
      phase_us: Math.round(phiUs),
      ...scaled(sm.chs),
      channels: sm.chs,
      samples: idxs.length,
      expected,
      mag: [],
      angle: [],
      raw_angle: [],
    };
    if (!full) {
      ps.error = `нет полного окна: отсчётов ${idxs.length} из ${expected}`;
      ps.mag = sm.chs.map(() => null);
      ps.angle = sm.chs.map(() => null);
      ps.raw_angle = sm.chs.map(() => null);
      return ps;
    }
    const ts = idxs.map(tOf);
    for (let c = 0; c < sm.chs.length; c++) {
      const d = dft(
        idxs.map((i) => sm.v[c][i] as number),
        ts,
        grid,
        at,
      );
      ps.mag.push(Math.round(d.mag * 1e6) / 1e6);
      ps.raw_angle.push(Math.round(d.deg * 1e6) / 1e6);
    }
    return ps;
  });
  const rs = out.find((s) => s.stream === refStream) ?? out[0];
  const refCh = refQ.channel >= 0 ? refQ.channel : rs.channels.length === 8 ? 4 : 0;
  const refAngle = rs.raw_angle[refCh];
  const warnings: string[] = [];
  if (streams.length > 1) {
    for (const s of out)
      if (!s.synced)
        warnings.push(
          `углы между MU несравнимы: поток ${s.stream} (${s.sv_id}) не синхронизирован (smpSynch = 0)`,
        );
    if (basis === "frame")
      warnings.push(
        "время отсчётов по меткам кадров: углы между MU включают разницу задержек MU и сети",
      );
  }
  if (refAngle == null || !rs.mag[refCh])
    warnings.push(`нет опорного вектора: поток ${rs.stream}, канал ${refCh}`);
  for (const s of out)
    s.angle = s.raw_angle.map((a) =>
      a == null || refAngle == null ? null : Math.round(wrap(a - refAngle) * 1e6) / 1e6,
    );
  return {
    at,
    window_ns: win,
    grid,
    periods,
    basis,
    ref: { stream: rs.stream, channel: refCh },
    streams: out,
    warnings,
  };
}

function stats(v: number[]) {
  if (!v.length) return { n: 0, mean: null, std: null, min: null, max: null };
  const mean = v.reduce((a, b) => a + b, 0) / v.length;
  const std = Math.sqrt(v.reduce((a, b) => a + (b - mean) ** 2, 0) / v.length);
  return { n: v.length, mean, std, min: Math.min(...v), max: Math.max(...v) };
}

export function mockCompare(
  r: FullReport,
  a: number,
  b: number,
  from: number,
  to: number,
  pxQ: number,
): CompareResponse {
  checkSpan(from, to);
  const sa = samplesOf(r, streamOf(r, a), from, to);
  const sb = samplesOf(r, streamOf(r, b), from, to);
  if (sa.rate !== sb.rate)
    throw new MockError(400, `частоты потоков различаются: ${sa.rate} и ${sb.rate} Гц`);
  const n = Math.min(sa.chs.length, sb.chs.length);
  const same = sa.chs.length === 8 && sb.chs.length === 8;
  const chs = same
    ? sa.chs
    : sa.chs.slice(0, n).map((c): WaveChannel => ({ ...c, unit: "raw", phase: "" }));
  const byK = new Map<number, number>();
  sb.k.forEach((k, i) => k >= 0 && byK.set(k, i));
  const xs: number[] = [];
  const dv: (number | null)[][] = chs.map(() => []);
  const delay: number[] = [];
  const sq = chs.map(() => 0);
  const sqa = chs.map(() => 0);
  const mx = chs.map(() => 0);
  let pairs = 0;
  let onlyA = 0;
  let prevPaired = true;
  for (let i = 0; i < sa.k.length; i++) {
    const k = sa.k[i];
    if (k < 0) continue;
    const j = byK.get(k);
    if (j === undefined) {
      onlyA++;
      if (prevPaired && xs.length) {
        xs.push(sa.t[i]);
        for (const d of dv) d.push(null);
      }
      prevPaired = false;
      continue;
    }
    prevPaired = true;
    pairs++;
    xs.push(sa.t[i]);
    delay.push((sb.t[j] - sa.t[i]) / 1000);
    for (let c = 0; c < chs.length; c++) {
      const va = sa.v[c][i] as number;
      const d = (sb.v[c][j] as number) - va;
      dv[c].push(Math.round(d * 1e6) / 1e6);
      sq[c] += d * d;
      sqa[c] += va * va;
      mx[c] = Math.max(mx[c], Math.abs(d));
    }
  }
  const nb = sb.k.filter((k) => k >= 0).length;
  const onlyB = nb - pairs;
  const na = sa.k.filter((k) => k >= 0).length;
  const d = decimate(xs, dv, from, to, clampPx(pxQ));
  const warnings: string[] = [];
  if (!same && (sa.chs.length !== 8 || sb.chs.length !== 8) && sa.chs.length !== sb.chs.length)
    warnings.push(
      `разное число каналов: ${sa.chs.length} и ${sb.chs.length}, сравниваются первые ${n} без масштаба`,
    );
  return {
    a,
    b,
    data_a: sa.s.index,
    data_b: sb.s.index,
    from,
    to,
    rate: sa.rate,
    ...(same ? { scaled: true, scale_note: SCALE_NOTE } : { scaled: false }),
    channels: chs,
    pairs,
    only_a: onlyA,
    only_b: onlyB,
    unpaired: na + nb ? (onlyA + onlyB) / (na + nb) : 0,
    delay_us: stats(delay),
    diff: chs.map((_, c) =>
      pairs
        ? {
            max_abs: mx[c],
            rms: Math.sqrt(sq[c] / pairs),
            rms_a: Math.sqrt(sqa[c] / pairs),
          }
        : { max_abs: null, rms: null, rms_a: null },
    ),
    bucket_ns: d.bucket_ns,
    x: d.x,
    min: d.min,
    max: d.max,
    warnings,
  };
}

/** Пустой классический pcap (заголовок файла, linktype Ethernet) — валидный файл. */
export function mockPcap(): Buffer {
  const b = Buffer.alloc(24);
  b.writeUInt32LE(0xa1b2c3d4, 0);
  b.writeUInt16LE(2, 4);
  b.writeUInt16LE(4, 6);
  b.writeUInt32LE(262144, 16);
  b.writeUInt32LE(1, 20);
  return b;
}
