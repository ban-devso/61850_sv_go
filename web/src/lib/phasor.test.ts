import { describe, expect, it } from "vitest";
import {
  angleDiff,
  buildVectors,
  fmtAngle,
  fmtMag,
  polar,
  refStreamDiff,
  scaleOf,
  vectorLabel,
  wrapDeg,
} from "./phasor";
import type { PhasorStream, WaveChannel } from "./types";

const chs: WaveChannel[] = ["Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"].map((name, i) => ({
  index: i,
  name,
  unit: i < 4 ? "A" : "V",
  phase: (["A", "B", "C", "N"] as const)[i % 4],
}));

function ps(stream: number, sv: string, mag: number[], angle: number[]): PhasorStream {
  return {
    stream,
    data_stream: stream,
    sv_id: sv,
    synced: true,
    phase_us: 0,
    scaled: true,
    channels: chs,
    samples: 80,
    expected: 80,
    mag,
    angle,
    raw_angle: angle,
  };
}

// AMU1 и AMU6 на 23_36_29 по smpCnt (ответ сервера, округлено)
const amu1 = ps(
  1,
  "AMU1",
  [60.07, 58.7, 58.36, 3.21, 66341.6, 66435.4, 66463, 271.4],
  [-41.19, -158.87, 81.75, -112.04, 0, -120.64, 119.64, 114.05],
);
const amu6 = ps(
  3,
  "AMU6",
  [132.27, 2.3, 143.75, 129.99, 5919.8, 5965.1, 5908.1, 19.46],
  [-20.48, -89.63, 103.52, 46, -10.58, -131.13, 109.36, -170.39],
);

describe("углы", () => {
  it("wrapDeg в (−180; 180]", () => {
    expect(wrapDeg(180)).toBe(180);
    expect(wrapDeg(-180)).toBe(180);
    expect(wrapDeg(190)).toBe(-170);
    expect(wrapDeg(-370)).toBe(-10);
  });
  it("angleDiff через ±180", () => {
    expect(angleDiff(170, -170)).toBe(-20);
    expect(angleDiff(-10.58, 0)).toBeCloseTo(-10.58);
  });
  it("polar: 90° — вверх (ось Y SVG вниз)", () => {
    const [x, y] = polar(1, 90, 100);
    expect(x).toBeCloseTo(0);
    expect(y).toBeCloseTo(-100);
  });
});

describe("buildVectors", () => {
  const vs = buildVectors([amu1, amu6], () => null, "common");
  const get = (slot: number, l: string) => vs.find((v) => v.slot === slot && v.ch.label === l)!;

  it("общая шкала: токи и напряжения — отдельные шкалы по всем потокам", () => {
    expect(get(0, "Uc").len).toBe(1); // наибольшее напряжение
    expect(get(1, "Ua").len).toBeCloseTo(5919.8 / 66463, 4);
    expect(get(1, "Ic").len).toBe(1); // наибольший ток — у AMU6
    expect(scaleOf(vs, "U")).toBe(66463);
    expect(scaleOf(vs, "I", 0)).toBe(60.07);
  });

  it("шкала потока: у каждого потока своя", () => {
    const own = buildVectors([amu1, amu6], () => null, "stream");
    const ua6 = own.find((v) => v.slot === 1 && v.ch.label === "Ua")!;
    expect(ua6.len).toBeCloseTo(5919.8 / 5965.1, 4);
  });

  it("амплитуда < 1 % от наибольшей в группе потока — угол не определён", () => {
    const un = get(0, "Un"); // 271 В против 66 кВ
    expect(un.weak).toBe(true);
    expect(un.angle).toBeNull();
    expect(get(0, "In").weak).toBe(false); // 3,2 А против 60 А — 5 %
    expect(get(1, "Ib").weak).toBe(false); // 2,3 А против 143,8 А — 1,6 %
  });

  it("слабый сигнал всего потока не отбраковывается: группа — свой поток", () => {
    // AMU9: напряжения ≈ 0,1–0,3 В, но между собой соизмеримы
    const amu9 = ps(
      5,
      "AMU9",
      [0.007, 0.0005, 0.0066, 0.0069, 0.18, 0.14, 0.32, 0.08],
      [129, -101, -47, -125, -10.85, -73.4, 84.4, -129.6],
    );
    const v = buildVectors([amu1, amu9], () => null, "common");
    const ua9 = v.find((x) => x.slot === 1 && x.ch.label === "Ua")!;
    expect(ua9.weak).toBe(false);
    expect(ua9.angle).toBe(-10.85);
  });

  it("разность с тем же каналом опорного потока: AMU6 отстаёт на ≈ 10,6°", () => {
    expect(refStreamDiff(vs, get(1, "Ua"), 0)).toBeCloseTo(-10.58);
    expect(refStreamDiff(vs, get(1, "Ub"), 0)).toBeCloseTo(-10.49);
    expect(refStreamDiff(vs, get(0, "Ua"), 0)).toBeNull(); // сам опорный
    expect(refStreamDiff(vs, get(1, "Un"), 0)).toBeNull(); // у опорного Un без угла
  });

  it("нет полного окна — без угла и длины", () => {
    const bad = { ...amu6, mag: chs.map(() => null), angle: chs.map(() => null), error: "разрыв" };
    const v = buildVectors([amu1, bad], () => null, "common").filter((x) => x.slot === 1);
    expect(v.every((x) => x.angle === null && x.len === 0)).toBe(true);
  });

  it("ручное назначение raw-каналов", () => {
    const raw: PhasorStream = {
      ...amu1,
      stream: 0,
      scaled: false,
      channels: [0, 1, 2].map((i) => ({
        index: i,
        name: `канал ${i + 1}`,
        unit: "raw",
        phase: "",
      })),
      mag: [469, 471, 1.05],
      angle: [83.9, 84, 10],
    };
    const v = buildVectors([raw], () => ["Ua", "Ub", "off"], "common");
    expect(v.map((x) => `${x.ch.label}:${x.ch.kind}`)).toEqual(["Ua:U", "Ub:U"]);
  });
});

describe("подписи", () => {
  it("fmtMag", () => {
    expect(fmtMag(66341.56, "V")).toBe("66,34 кВ");
    expect(fmtMag(127.45, "V")).toBe("127,5 В");
    expect(fmtMag(12.7553, "A")).toBe("12,755 А");
    expect(fmtMag(1234.4, "raw")).toBe("1 234 ед.");
    expect(fmtMag(null, "A")).toBe("—");
  });
  it("fmtAngle со знаком", () => {
    expect(fmtAngle(-10.583)).toBe("−10,58°");
    expect(fmtAngle(0)).toBe("0,00°");
    expect(fmtAngle(9)).toBe("+9,00°");
  });
  it("vectorLabel", () => {
    const vs = buildVectors([amu1], () => null, "common");
    expect(vectorLabel(vs.find((v) => v.ch.label === "Ua")!)).toBe("Ua 66,34 кВ ∠ 0,00°");
    expect(vectorLabel(vs.find((v) => v.ch.label === "Un")!)).toBe("Un 271,4 В угол не определён");
  });
});
