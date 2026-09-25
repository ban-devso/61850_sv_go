import { describe, expect, it } from "vitest";
import {
  clampSpan,
  decimate,
  gaps,
  oscWindow,
  PCAP_MAX_NS,
  pcapWindow,
  peak,
  WAVE_MAX_NS,
  withLength,
} from "./wave";

const MS = 1e6;
const S = 1e9;

describe("окна", () => {
  it("осциллограмма на месте события: поля 20 %, не меньше периода", () => {
    expect(oscWindow(1000 * MS, 1000 * MS)).toEqual([980 * MS, 1020 * MS]);
    // пауза 1 с — 1,4 с окна
    expect(oscWindow(0, S)).toEqual([-0.2 * S, 1.2 * S]);
  });
  it("длинное событие — 2 с от начала", () => {
    const w = oscWindow(0, 10 * S);
    expect(w[1] - w[0]).toBe(WAVE_MAX_NS);
    expect(w[0]).toBeLessThan(0);
  });
  it("pcap вокруг события: поля 40 % (≥ 100 мс), не больше 60 с", () => {
    expect(pcapWindow(0, S)).toEqual([-0.4 * S, 1.4 * S]);
    expect(pcapWindow(5 * S, 5 * S)).toEqual([4.9 * S, 5.1 * S]);
    const w = pcapWindow(0, 100 * S);
    expect(w[1] - w[0]).toBe(PCAP_MAX_NS);
  });
  it("длина окна в границах потока", () => {
    expect(withLength([90, 95], 20, [0, 100])).toEqual([80, 100]);
    expect(withLength([10, 20], 5)).toEqual([10, 15]);
    expect(clampSpan([0, 3 * S])).toEqual([0, 2 * S]);
  });
});

describe("decimate (прореживание min/max)", () => {
  it("отсчётов не больше px — как есть", () => {
    const d = decimate([1, 2, 3], [[1, null, 3]], 0, 10, 5);
    expect(d.bucket_ns).toBe(0);
    expect(d.max[0]).toEqual([1, null, 3]);
  });
  it("корзины по контракту: ⌈(to − from + 1) / px⌉, пустая — null", () => {
    const xs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    const v = [[5, -1, 2, 3, null, null, 7, 8, 0, 4]];
    const d = decimate(xs, v, 0, 9, 4);
    expect(d.bucket_ns).toBe(3);
    expect(d.x).toEqual([0, 3, 6, 9]);
    expect(d.min[0]).toEqual([-1, 3, 0, 4]);
    expect(d.max[0]).toEqual([5, 3, 8, 4]);
    const e = decimate([0, 1, 2, 9], [[1, 1, 1, 1]], 0, 9, 3);
    expect(e.bucket_ns).toBe(4);
    expect(e.max[0]).toEqual([1, null, 1]);
  });
});

describe("пик и разрывы", () => {
  it("peak по min и max", () => {
    expect(peak([-5, 1], [2, 3])).toBe(5);
    expect(peak([null], [null])).toBeNull();
  });
  it("gaps — пропуски между значениями", () => {
    expect(gaps([1, null, 2, 3, null, null, 4])).toBe(2);
    expect(gaps([null, 1, 2, null])).toBe(0);
  });
});
