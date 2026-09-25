import { describe, expect, it } from "vitest";
import { clampPx, eventZoom, needsRefetch, pickLevel } from "./series";

const MS = 1e6;
const S = 1e9;

describe("pickLevel", () => {
  const cases: {
    name: string;
    span: number;
    px: number;
    detail: boolean;
    want: [number, number];
  }[] = [
    { name: "3 с на 1000 точек — 10 мс", span: 3 * S, px: 1000, detail: false, want: [10 * MS, 1] },
    { name: "1 с на 1000 — 1 мс", span: 1 * S, px: 1000, detail: false, want: [1 * MS, 1] },
    { name: "1 с на 999 — 10 мс", span: 1 * S, px: 999, detail: false, want: [10 * MS, 1] },
    { name: "10 мин на 1000 — 1 с", span: 600 * S, px: 1000, detail: false, want: [1 * S, 1] },
    {
      name: "1 ч на 1000 — слияние 1 с по 4",
      span: 3600 * S,
      px: 1000,
      detail: false,
      want: [1 * S, 4],
    },
    {
      name: "загрузка: 100 мс — не детальнее 1 мс",
      span: 100 * MS,
      px: 1000,
      detail: false,
      want: [1 * MS, 1],
    },
    { name: "с диска: 100 мс — кадры", span: 100 * MS, px: 1000, detail: true, want: [0, 1] },
    {
      name: "с диска: 1 с на 1000 — ещё 1 мс",
      span: 1 * S,
      px: 1000,
      detail: true,
      want: [1 * MS, 1],
    },
    { name: "px больше 4000 — 4000", span: 4 * S, px: 10000, detail: false, want: [1 * MS, 1] },
  ];
  for (const c of cases) {
    it(c.name, () => {
      const r = pickLevel(c.span, c.px, c.detail);
      expect([r.level_ns, r.merge]).toEqual(c.want);
      expect(r.bucket_ns).toBe(c.want[0] * c.want[1]);
    });
  }
});

describe("clampPx", () => {
  it.each([
    [0, 1000],
    [-5, 1000],
    [NaN, 1000],
    [812.4, 812],
    [9000, 4000],
  ])("%s → %s", (v, want) => expect(clampPx(v)).toBe(want));
});

describe("needsRefetch", () => {
  const loaded = { from: 0, to: 3 * S, level_ns: 10 * MS };
  it("нет данных — запрос", () => expect(needsRefetch(null, 0, S, 1000, false)).toBe(true));
  it("вышли за загруженный интервал", () =>
    expect(needsRefetch(loaded, -1, S, 1000, false)).toBe(true));
  it("увеличили — доступен более мелкий уровень", () =>
    expect(needsRefetch(loaded, 0, S, 1000, false)).toBe(true));
  it("небольшой зум на том же уровне — без запроса", () =>
    expect(needsRefetch(loaded, 0, 2.5 * S, 1000, false)).toBe(false));
  it("кадры поштучно уже загружены", () =>
    expect(needsRefetch({ from: 0, to: 100 * MS, level_ns: 0 }, 10 * MS, 20 * MS, 1000, true)).toBe(
      false,
    ));
});

describe("eventZoom", () => {
  it("секундная пауза — поля по 40 %", () =>
    expect(eventZoom(10 * S, 11 * S)).toEqual([9.6 * S, 11.4 * S]));
  it("точечное событие — не меньше 4 мс", () =>
    expect(eventZoom(S, S)).toEqual([S - 4 * MS, S + 4 * MS]));
});
