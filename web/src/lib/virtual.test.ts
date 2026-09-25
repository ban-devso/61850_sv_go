import { describe, expect, it } from "vitest";
import { computeWindow, pagesFor, scrollToIndex } from "./virtual";

const H = 52;

describe("computeWindow", () => {
  it("начало списка", () => {
    const w = computeWindow({
      scrollTop: 0,
      viewport: 520,
      rowHeight: H,
      total: 100_000,
      overscan: 6,
    });
    expect(w).toEqual({ start: 0, end: 16, top: 0, height: 5_200_000 });
  });

  it("середина: окно вокруг видимых строк, top — позиция первой", () => {
    const w = computeWindow({
      scrollTop: 52_000,
      viewport: 520,
      rowHeight: H,
      total: 100_000,
      overscan: 6,
    });
    expect(w.start).toBe(994);
    expect(w.end).toBe(1016);
    expect(w.top).toBe(994 * H);
  });

  it("пустой список", () => {
    expect(computeWindow({ scrollTop: 0, viewport: 500, rowHeight: H, total: 0 })).toEqual({
      start: 0,
      end: 0,
      top: 0,
      height: 0,
    });
  });

  it("высота ограничена: 1 млн строк, конец прокрутки — последняя строка", () => {
    const max = 8_000_000;
    const total = 1_000_000;
    const w = computeWindow({
      scrollTop: max - 520,
      viewport: 520,
      rowHeight: H,
      total,
      maxHeight: max,
      overscan: 0,
    });
    expect(w.height).toBe(max);
    expect(w.end).toBe(total);
    // последняя строка упирается в низ области
    expect(w.top + (total - 1 - w.start) * H + H).toBeCloseTo(max, 3);
  });

  it("scrollTop за пределом — прижимается к концу", () => {
    const w = computeWindow({
      scrollTop: 1e9,
      viewport: 520,
      rowHeight: H,
      total: 50,
      overscan: 0,
    });
    expect(w.end).toBe(50);
    expect(w.start).toBe(40);
  });
});

describe("scrollToIndex", () => {
  const cur = { scrollTop: 0, viewport: 520, rowHeight: H, total: 100_000 };
  it("видимая строка — без прокрутки", () => expect(scrollToIndex(5, cur)).toBeNull());
  it("ниже окна — прокрутка до низа строки", () =>
    expect(scrollToIndex(10, cur)).toBe(11 * H - 520));
  it("выше окна — прокрутка до верха строки", () =>
    expect(scrollToIndex(3, { ...cur, scrollTop: 10 * H })).toBe(3 * H));
  it("с масштабом: после прокрутки строка видна", () => {
    const c = { scrollTop: 0, viewport: 520, rowHeight: H, total: 1_000_000, maxHeight: 8_000_000 };
    const t = scrollToIndex(700_000, c)!;
    const w = computeWindow({ ...c, scrollTop: t, overscan: 0 });
    expect(w.start).toBeLessThanOrEqual(700_000);
    expect(w.end).toBeGreaterThan(700_000);
  });
});

describe("pagesFor", () => {
  it.each([
    [0, 16, 200, [0]],
    [190, 210, 200, [0, 1]],
    [400, 400, 200, []],
    [399, 401, 200, [1, 2]],
  ])("[%d, %d) по %d", (a, b, size, want) => expect(pagesFor(a, b, size)).toEqual(want));
});
