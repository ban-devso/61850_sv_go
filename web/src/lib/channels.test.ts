import { describe, expect, it } from "vitest";
import {
  assignKey,
  channelColorVar,
  channelViews,
  duplicateRoles,
  isStandard,
  parseAssign,
  refChannel,
  refForCount,
  type Role,
} from "./channels";
import type { WaveChannel } from "./types";

const std: WaveChannel[] = ["Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"].map((name, i) => ({
  index: i,
  name,
  unit: i < 4 ? "A" : "V",
  phase: (["A", "B", "C", "N"] as const)[i % 4],
}));
const raw = (n: number): WaveChannel[] =>
  Array.from({ length: n }, (_, i) => ({
    index: i,
    name: `канал ${i + 1}`,
    unit: "raw",
    phase: "",
  }));

describe("назначение каналов", () => {
  it("8 каналов 9-2LE — как у сервера, ручные роли не действуют", () => {
    expect(isStandard(std)).toBe(true);
    const v = channelViews(std, ["off", "off", "off", "off", "off", "off", "off", "off"]);
    expect(v.map((c) => c.label)).toEqual(["Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"]);
    expect(v.map((c) => c.kind).join("")).toBe("IIIIUUUU");
    expect(v[6].phase).toBe("C");
    expect(v.every((c) => !c.manual)).toBe(true);
    expect(refChannel(v)).toBe(4);
  });

  const cases: {
    name: string;
    n: number;
    roles: Role[] | null;
    labels: string[];
    phases: string;
    ref: number;
  }[] = [
    {
      name: "3 канала без назначения",
      n: 3,
      roles: null,
      labels: ["канал 1", "канал 2", "канал 3"],
      phases: "",
      ref: 0,
    },
    {
      name: "4 канала: Ua Ub Uc Un",
      n: 4,
      roles: ["Ua", "Ub", "Uc", "Un"],
      labels: ["Ua", "Ub", "Uc", "Un"],
      phases: "ABCN",
      ref: 0,
    },
    {
      name: "4 канала: токи и Ub, опорный — первое напряжение",
      n: 4,
      roles: ["Ia", "Ib", "Ub", "off"],
      labels: ["Ia", "Ib", "Ub"],
      phases: "ABB",
      ref: 2,
    },
    {
      name: "2 канала: Ua на втором",
      n: 2,
      roles: ["Ia", "Ua"],
      labels: ["Ia", "Ua"],
      phases: "AA",
      ref: 1,
    },
  ];
  for (const c of cases) {
    it(c.name, () => {
      const v = channelViews(raw(c.n), c.roles);
      expect(v.map((x) => x.label)).toEqual(c.labels);
      expect(v.map((x) => x.phase).join("")).toBe(c.phases);
      expect(refChannel(v)).toBe(c.ref);
      expect(refForCount(c.n, c.roles)).toBe(c.ref);
    });
  }

  it("refForCount при 8 каналах — умолчание сервера", () => {
    expect(refForCount(8, null)).toBeUndefined();
  });

  it("ключ хранилища — svID, MAC без регистра, число каналов", () => {
    expect(assignKey("AMU11", "9C:D3:32:00:CB:D3", 4)).toBe("sva.ch.AMU11|9c:d3:32:00:cb:d3|4");
  });

  it("разбор сохранённого назначения", () => {
    expect(parseAssign('["Ia","","off"]', 3)).toEqual(["Ia", "", "off"]);
    expect(parseAssign('["Ia","Ib"]', 3)).toBeNull(); // другое число каналов
    expect(parseAssign('["Ix","",""]', 3)).toBeNull();
    expect(parseAssign("{", 3)).toBeNull();
    expect(parseAssign(null, 3)).toBeNull();
  });

  it("повторы ролей", () => {
    expect(duplicateRoles(["Ua", "Ua", "", "", "off", "off"])).toEqual(["Ua"]);
    expect(duplicateRoles(["Ia", "Ib"])).toEqual([]);
  });

  it("цвета: фаза по ГОСТ, без фазы — запасные", () => {
    expect(channelColorVar({ phase: "A", index: 0 })).toBe("ph-a");
    expect(channelColorVar({ phase: "N", index: 3 })).toBe("ph-n");
    expect(channelColorVar({ phase: "", index: 1 })).toBe("ch-2");
  });
});
