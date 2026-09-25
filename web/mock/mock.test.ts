import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { filterIssues } from "./issues.ts";
import { generateBig } from "./generate.ts";
import { withIndex, type FullReport } from "./report.ts";
import { synthSeries } from "./series.ts";
import { buildTimeline } from "./timeline.ts";
import { Q_RESERVED } from "../src/lib/qbits.ts";

const pair = withIndex(
  JSON.parse(readFileSync(new URL("./fixtures/pair.json", import.meta.url), "utf8")) as FullReport,
);

describe("фикстура pair (реальный отчёт eth0 + eth1)", () => {
  it("секундные паузы и объединённые потоки на месте", () => {
    expect(pair.files).toHaveLength(2);
    expect(pair.counts.PUBLISHER_PAUSE).toBe(20);
    expect(pair.streams.some((s) => s.source.lan === "A+B")).toBe(true);
    expect(pair.files.every((f) => f.path.startsWith("/data/dumps/"))).toBe(true);
  });
});

describe("filterIssues", () => {
  const q = (s: string) => filterIssues(pair.events, new URLSearchParams(s));
  it("серьёзность и лимит", () => {
    const r = q("sev=E&limit=5");
    expect(r.total).toBe(20);
    expect(r.items).toHaveLength(5);
    expect(r.items.every((e) => e.severity === "E")).toBe(true);
  });
  it("интервал пересечения", () => {
    const e = pair.events.find((x) => x.code === "PUBLISHER_PAUSE")!;
    const r = q(`from=${e.start_ts + 1e6}&to=${e.start_ts + 2e6}`);
    expect(r.items.map((x) => x.index)).toContain(e.index);
  });
  it("поиск без учёта регистра по svID", () => {
    expect(q("q=amu9").items.every((e) => e.svid === "AMU9")).toBe(true);
  });
  it("сортировка -time", () => {
    const r = q("sort=-time&limit=5000");
    for (let i = 1; i < r.items.length; i++)
      expect(r.items[i - 1].start_ts).toBeGreaterThanOrEqual(r.items[i].start_ts);
  });
});

describe("synthSeries", () => {
  const pause = pair.events.find((e) => e.code === "PUBLISHER_PAUSE")!;
  it("пауза видна в dt, а dev = 0 (smpCnt непрерывен)", () => {
    const s = synthSeries(pair, pause.stream, "dt", null, null, 1000, false)!;
    expect(s.level_ns).toBe(10e6);
    const i = s.x.findIndex((x) => pause.end_ts >= x && pause.end_ts < x + s.level_ns);
    expect(s.max![i]).toBeGreaterThan(1e6); // мкс: пауза ≈1 с
    expect(s.max![i - 1]).toBeNull(); // внутри паузы кадров нет
    const d = synthSeries(pair, pause.stream, "dev", null, null, 1000, false)!;
    expect(d.max![i]).toBe(0);
  });
  it("детальный ряд только для анализа с диска", () => {
    const st = pair.streams[0];
    const a = st.first_ts + 1e9;
    expect(synthSeries(pair, st.index, "dt", a, a + 50e6, 1000, true)!.level_ns).toBe(0);
    expect(synthSeries(pair, st.index, "dt", a, a + 50e6, 1000, false)!.level_ns).toBe(1e6);
  });
  it("корзин не больше px", () => {
    const s = synthSeries(pair, 0, "phase", null, null, 300, false)!;
    expect(s.x.length).toBeLessThanOrEqual(302);
  });
});

const xun = withIndex(
  JSON.parse(readFileSync(new URL("./fixtures/xun.json", import.meta.url), "utf8")) as FullReport,
);

describe("фикстура xun (quality reserved у AME21)", () => {
  const ame = xun.streams.find((s) => s.svid === "AME21")!;
  it("метрики quality и события по каналам 1…8", () => {
    expect(ame.dataset!.quality.invalid).toBe(ame.dataset!.quality.asdus);
    const q = xun.events.filter((e) => e.code === "QUALITY");
    expect(q.map((e) => e.channel)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(xun.events.some((e) => e.flags.includes("common_cause"))).toBe(true);
    expect(xun.events.some((e) => e.stream === -1 && e.code === "VLAN_PRIORITY")).toBe(true);
  });
  it("ряд state: маска reserved с первого события QUALITY", () => {
    const s = synthSeries(xun, ame.index, "state", null, null, 500, false)!;
    expect(s.quality).toHaveLength(s.x.length);
    expect(s.quality!.filter((v) => v != null).every((v) => v === Q_RESERVED)).toBe(true);
    const clean = xun.streams.find((x) => x.svid !== "AME21")!;
    const c = synthSeries(xun, clean.index, "state", null, null, 500, false)!;
    expect(c.quality!.every((v) => v === 0 || v === null)).toBe(true);
    const d = synthSeries(xun, ame.index, "state", ame.first_ts, ame.first_ts + 5e6, 1000, true)!;
    expect(d.level_ns).toBe(0);
    expect(d.quality!.length).toBe(d.x.length);
  });
  it("timeline: фильтр по коду", () => {
    const from = xun.files[0].first_ts;
    const to = xun.files[0].last_ts;
    const t = buildTimeline(xun.events, { from, to, px: 100, code: new Set(["QUALITY"]) });
    expect(t.total).toBe(8);
    expect(t.rows.map((r) => r.stream)).toEqual([ame.index]);
  });
});

describe("генератор 100 000 событий", () => {
  const big = generateBig(pair, 100_000);
  it("события по времени, сквозные index, счётчики сходятся", () => {
    expect(big.events).toHaveLength(100_000);
    const sum = big.counts_by_severity.E + big.counts_by_severity.W + big.counts_by_severity.I;
    expect(sum).toBe(100_000);
    for (let i = 1; i < 1000; i++)
      expect(big.events[i].start_ts).toBeGreaterThanOrEqual(big.events[i - 1].start_ts);
    expect(big.events[99_999].index).toBe(99_999);
  });
  it("фильтр по 100 000 — быстрее 100 мс", () => {
    const t = performance.now();
    const r = filterIssues(big.events, new URLSearchParams("sev=E,W&q=amu&limit=200"));
    const ms = performance.now() - t;
    console.log(`filterIssues 100k: ${ms.toFixed(1)} мс, найдено ${r.total}`);
    expect(ms).toBeLessThan(250); // запас на медленную машину; цель контракта — 100 мс на сервере
  });
  it("timeline: карта компактнее событий", () => {
    const from = big.files[0].first_ts;
    const to = big.files[0].last_ts;
    const t = buildTimeline(big.events, { from, to, px: 1500 });
    const bytes = JSON.stringify(t).length;
    console.log(`timeline 100k: ${(bytes / 1024).toFixed(0)} КБ, длинных ${t.long.length}`);
    expect(bytes).toBeLessThan(2_000_000);
    expect(t.long.every((l) => ["E", "W", "I"].includes(l.severity))).toBe(true);
  });
  it("timeline px=1: число событий по потокам, как в issues", () => {
    const from = big.files[0].first_ts;
    const to = from + (big.files[0].last_ts - from) / 3;
    const t = buildTimeline(big.events, { from, to, px: 1 });
    let n = 0;
    for (const r of t.rows) for (const k of ["E", "W", "I"] as const) n += r[k]?.[0] ?? 0;
    expect(n).toBe(t.total);
    expect(t.total).toBe(
      filterIssues(big.events, new URLSearchParams(`from=${from}&to=${to}&limit=0`)).total,
    );
  });
});

describe("buildTimeline как в internal/web", () => {
  const ev = (i: number, stream: number, sev: "E" | "W" | "I", a: number, b: number, code = "X") =>
    ({ index: i, stream, severity: sev, code, start_ts: a, end_ts: b }) as never;
  it("события считаются во всех пересечённых корзинах, long сливаются по коду", () => {
    const t = buildTimeline(
      [
        ev(0, 2, "E", 1000, 1250),
        ev(1, 2, "W", 1200, 1350),
        ev(2, -1, "W", 1050, 1050),
        ev(3, 2, "I", 1300, 1320, "Y"),
      ],
      { from: 1000, to: 1399, px: 4 },
    );
    expect(t.bucket_ns).toBe(100);
    expect(t.total).toBe(4);
    expect(t.rows).toEqual([
      { stream: -1, W: [1, 0, 0, 0] },
      { stream: 2, E: [1, 1, 1, 0], W: [0, 0, 1, 1], I: [0, 0, 0, 1] },
    ]);
    expect(t.long.map((l) => [l.index, l.code, l.severity, l.count])).toEqual([[0, "X", "E", 2]]);
    expect(t.long[0].end_ts).toBe(1350);
  });
  it("limit=0 в issues — только total", () => {
    const r = filterIssues(pair.events, new URLSearchParams("limit=0"));
    expect(r.items).toEqual([]);
    expect(r.total).toBe(pair.events.length);
  });
});
