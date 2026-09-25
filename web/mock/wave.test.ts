import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { withIndex, type FullReport } from "./report.ts";
import {
  dft,
  MockError,
  mockCompare,
  mockPcap,
  mockPhasors,
  mockRms,
  mockWaveform,
} from "./wave.ts";

const load = (n: string) =>
  withIndex(
    JSON.parse(
      readFileSync(new URL(`./fixtures/${n}.json`, import.meta.url), "utf8"),
    ) as FullReport,
  );
const pair = load("pair");

const byKey = (sv: string, lan: string) =>
  pair.streams.find((s) => s.svid === sv && s.source.lan === lan)!;

describe("dft (подписи ДПФ)", () => {
  it("√2·X·cos(2π·f·t + θ) → mag = X, угол θ", () => {
    const ts = Array.from({ length: 80 }, (_, i) => i * 250_000);
    const xs = ts.map(
      (t) => 10 * Math.SQRT2 * Math.cos(2 * Math.PI * 50 * (t / 1e9) - Math.PI / 6),
    );
    const d = dft(xs, ts, 50, 0);
    expect(d.mag).toBeCloseTo(10, 6);
    expect(d.deg).toBeCloseTo(-30, 6);
  });
});

describe("mock этапа 6", () => {
  const a = byKey("AMU9", "A");
  const t = a.first_ts + 2.2e9; // после паузы AMU9 в eth0

  it("waveform: 8 каналов 9-2LE, отсчёты при окне ≤ px, корзины — иначе", () => {
    const w = mockWaveform(pair, a.index, t, t + 40e6, 1000);
    expect(w.scaled).toBe(true);
    expect(w.channels.map((c) => c.name)).toEqual(["Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"]);
    expect(w.bucket_ns).toBe(0);
    expect(w.samples).toBe(160);
    expect(w.smp_cnt?.length).toBe(w.x.length);
    const b = mockWaveform(pair, a.index, t, t + 1e9, 500);
    expect(b.bucket_ns).toBe(Math.ceil((1e9 + 1) / 500));
    expect(b.smp_cnt).toBeUndefined();
  });

  it("waveform: пауза — разрыв (null), не 0", () => {
    const pause = pair.events.find((e) => e.code === "PUBLISHER_PAUSE" && e.stream === a.index);
    if (!pause) return;
    const w = mockWaveform(pair, a.index, pause.start_ts - 20e6, pause.end_ts + 20e6, 4000);
    expect(w.max[0].some((v) => v === null)).toBe(true);
  });

  it("предел 2 с — 400 с подсказкой", () => {
    expect(() => mockWaveform(pair, a.index, t, t + 3e9, 1000)).toThrow(/уменьшите интервал/);
    try {
      mockRms(pair, a.index, t, t + 3e9, 1000, null);
    } catch (e) {
      expect((e as MockError).status).toBe(400);
    }
  });

  it("rms и частота ≈ 50 Гц", () => {
    const r = mockRms(pair, a.index, t, t + 200e6, 1000, null);
    expect(r.window).toBe(80);
    expect(r.freq.ref).toBe(4);
    expect(r.freq.mean).toBeGreaterThan(49.9);
    expect(r.freq.mean).toBeLessThan(50.1);
    expect(r.mean[4]).toBeCloseTo(63500, -2);
  });

  it("phasors: угол опорного 0, Ib ≈ −120°", () => {
    const p = mockPhasors(pair, [a.index], t, 1, "smpcnt", { stream: -1, channel: -1 });
    const s = p.streams[0];
    expect(p.ref).toEqual({ stream: a.index, channel: 4 });
    expect(s.angle[4]).toBeCloseTo(0, 6);
    expect(s.angle[5]).toBeCloseTo(-120, 0);
    expect(s.mag[4]).toBeCloseTo(63500, -2);
  });

  it("phasors: по меткам кадров — предупреждение при нескольких потоках", () => {
    const b = byKey("AMU1", "A");
    const p = mockPhasors(pair, [b.index, a.index], t, 1, "frame", { stream: -1, channel: -1 });
    expect(p.warnings.some((w) => /метк/.test(w))).toBe(true);
  });

  it("compare LAN A / LAN B одного MU: разность 0, задержка ≈ 22 мкс", () => {
    const b = byKey("AMU9", "B");
    const c = mockCompare(pair, a.index, b.index, t, t + 500e6, 1000);
    expect(c.pairs).toBeGreaterThan(1900);
    expect(c.diff.every((d) => d.max_abs === 0)).toBe(true);
    expect(c.delay_us.mean).toBeGreaterThan(15);
    expect(c.delay_us.mean).toBeLessThan(30);
  });

  it("pcap: заголовок классического pcap", () => {
    const b = mockPcap();
    expect(b.length).toBe(24);
    expect(b.readUInt32LE(0)).toBe(0xa1b2c3d4);
    expect(b.readUInt32LE(20)).toBe(1);
  });
});
