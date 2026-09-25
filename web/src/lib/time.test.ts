import { describe, expect, it } from "vitest";
import {
  analysisZone,
  formatClock,
  formatDuration,
  formatTs,
  parseOffset,
  tsParts,
  tsToUs,
  UTC,
} from "./time";

const MSK = analysisZone({ name: "Europe/Moscow", abbrev: "MSK", offset: "+03:00" });

describe("tsToUs", () => {
  it("округляет метку в нс до мкс без потери точности double", () => {
    // 1667256502150157000 не представимо точно: JSON.parse даёт …156992
    const parsed = JSON.parse("1667256502150157000") as number;
    expect(tsToUs(parsed)).toBe(1667256502150157);
  });
});

describe("formatTs", () => {
  const cases: { name: string; ts: string; zone: typeof UTC; want: string }[] = [
    {
      name: "пояс анализа MSK",
      ts: "1667256502150157000",
      zone: MSK,
      want: "01.11.2022 01:48:22.150157",
    },
    { name: "UTC", ts: "1667256502150157000", zone: UTC, want: "31.10.2022 22:48:22.150157" },
    {
      name: "нули в мкс",
      ts: "1667256503000001000",
      zone: MSK,
      want: "01.11.2022 01:48:23.000001",
    },
    {
      name: "ровно секунда",
      ts: "1667256503000000000",
      zone: MSK,
      want: "01.11.2022 01:48:23.000000",
    },
    {
      name: "перед полуночью UTC",
      ts: "1667260799999999000",
      zone: UTC,
      want: "31.10.2022 23:59:59.999999",
    },
    {
      name: "полночь UTC",
      ts: "1667260800000000000",
      zone: UTC,
      want: "01.11.2022 00:00:00.000000",
    },
  ];
  for (const c of cases) {
    it(c.name, () => {
      expect(formatTs(JSON.parse(c.ts), c.zone)).toBe(c.want);
    });
  }

  it("время суток — только время с мкс", () => {
    expect(formatClock(JSON.parse("1667256502150157000"), MSK)).toBe("01:48:22.150157");
  });

  it("кэш секунды не путает зоны", () => {
    const ts = JSON.parse("1667256502150157000");
    expect(tsParts(ts, MSK).time).toBe("01:48:22.150157");
    expect(tsParts(ts, UTC).time).toBe("22:48:22.150157");
    expect(tsParts(ts + 1000, MSK).time).toBe("01:48:22.150158");
  });
});

describe("analysisZone", () => {
  it("имя IANA", () => {
    expect(MSK).toEqual({ kind: "iana", name: "Europe/Moscow", label: "MSK" });
  });
  it("строка вместо объекта", () => {
    expect(analysisZone("Asia/Yekaterinburg")).toMatchObject({
      kind: "iana",
      name: "Asia/Yekaterinburg",
    });
  });
  it("Local — по смещению", () => {
    const z = analysisZone({ name: "Local", abbrev: "", offset: "+05:00" });
    expect(z).toMatchObject({ kind: "offset", minutes: 300 });
    expect(formatTs(JSON.parse("1667256502150157000"), z)).toBe("01.11.2022 03:48:22.150157");
  });
  it("неизвестное имя без смещения — UTC", () => {
    expect(analysisZone({ name: "Mars/Olympus", abbrev: "", offset: "" })).toBe(UTC);
  });
});

describe("parseOffset", () => {
  it.each([
    ["+03:00", 180],
    ["-04:30", -270],
    ["+0530", 330],
    ["Z", 0],
    ["abc", null],
  ])("%s → %s", (s, want) => expect(parseOffset(s)).toBe(want));
});

describe("formatDuration", () => {
  it.each([
    [503_000, "503 мкс"],
    [1_000_715_000, "1,001 с"],
    [9_250_000, "9,3 мс"],
    [2_657_000_000, "2,657 с"],
    [3_723e9, "1 ч 2 мин 3 с"],
  ])("%d нс → %s", (ns, want) => expect(formatDuration(ns).replace(/ /g, " ")).toBe(want));
});
