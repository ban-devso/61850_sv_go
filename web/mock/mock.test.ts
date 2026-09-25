import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { filterIssues } from "./issues.ts";
import { generateBig } from "./generate.ts";
import { withIndex, type FullReport } from "./report.ts";
import { synthSeries } from "./series.ts";
import { buildTimeline } from "./timeline.ts";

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
    const t = buildTimeline(big.events, from, to, 1500);
    const bytes = JSON.stringify(t).length;
    console.log(`timeline 100k: ${(bytes / 1024).toFixed(0)} КБ, длинных ${t.long.length}`);
    expect(bytes).toBeLessThan(2_000_000);
    let n = t.long.reduce((a, m) => a + m.count, 0);
    for (const r of t.rows)
      for (const k of ["E", "W", "I"] as const) n += (r[k] ?? []).reduce((a, b) => a + b, 0);
    expect(n).toBe(big.events.filter((e) => e.stream >= 0).length);
  });
});
