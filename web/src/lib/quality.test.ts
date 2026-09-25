import { describe, expect, it } from "vitest";
import {
  codeTitle,
  flagTitle,
  Q_DERIVED,
  Q_FAILURE,
  Q_INVALID,
  Q_QUESTIONABLE,
  Q_RESERVED,
  Q_TEST,
  qualityLevel,
  qualityText,
} from "./codes";
import { channelAttrs, pct, qualityShort } from "./quality";
import { sourceLabel } from "./streams";
import type { FileInfo, QualityMetrics } from "./types";

describe("quality точки ряда", () => {
  it("худший признак", () => {
    expect(qualityLevel(null)).toBeNull();
    expect(qualityLevel(0)).toBeNull();
    expect(qualityLevel(Q_DERIVED)).toBeNull(); // derived — только в подсказке
    expect(qualityLevel(Q_RESERVED | Q_DERIVED)).toBe("invalid");
    expect(qualityLevel(Q_QUESTIONABLE | Q_TEST)).toBe("questionable");
    expect(qualityLevel(Q_TEST | Q_FAILURE)).toBe("test");
    expect(qualityLevel(Q_FAILURE)).toBe("other");
  });
  it("расшифровка", () => {
    expect(qualityText(0)).toBe("good");
    expect(qualityText(null)).toBe("—");
    expect(qualityText(Q_INVALID | Q_DERIVED)).toBe("invalid, derived");
    expect(qualityText(Q_RESERVED)).toBe("reserved (как invalid)");
  });
});

describe("коды P1 и флаги", () => {
  it("русские названия", () => {
    for (const c of [
      "SMPSYNCH_RESERVED",
      "MU_ASYNC",
      "CONFREV_CHANGE",
      "DATASET_SIZE_CHANGE",
      "QUALITY",
      "SIMULATION",
      "VLAN_MISSING",
      "VLAN_PRIORITY",
      "APPID_RANGE",
      "DST_MAC_BAD",
      "SVID_CONFLICT",
      "PRP_WRONG_LAN",
      "PRP_LSDU_BAD",
      "PRP_DUP_LEAK",
      "HSR_LSDU_BAD",
    ])
      expect(codeTitle(c)).not.toBe(c);
    expect(flagTitle("appid_vlan_conflict")).toBe("разные APPID/VLAN");
    expect(flagTitle("common_cause")).toMatch(/общая причина/);
  });
});

describe("quality потока", () => {
  const q = (p: Partial<QualityMetrics>): QualityMetrics => ({
    asdus: 1000,
    invalid: 0,
    questionable: 0,
    attrs: {},
    channels: null,
    derived_channels: null,
    changes: 0,
    ...p,
  });
  it("подписи таблицы", () => {
    expect(qualityShort(undefined).text).toBe("—");
    expect(qualityShort(q({}))).toEqual({ text: "good", cls: "ok" });
    expect(qualityShort(q({ invalid: 1000 }))).toEqual({ text: "invalid 100 %", cls: "err" });
    expect(qualityShort(q({ questionable: 3 })).text).toBe("questionable 0,3 %");
    expect(qualityShort(q({ attrs: { test: 5, derived: 1000 } }))).toEqual({
      text: "test",
      cls: "info",
    });
    expect(qualityShort(q({ attrs: { derived: 1000 } })).text).toBe("good");
  });
  it("по каналам", () => {
    expect(channelAttrs({ reserved: 1000, derived: 500, test: 0 }, 1000)).toBe(
      "reserved 100 %, derived 50 %",
    );
    expect(pct(1, 100_000)).toBe("< 0,1 %");
  });
});

describe("подпись источника с ролью файла", () => {
  const f = (index: number, name: string, role: FileInfo["role"]) =>
    ({ index, name, role }) as FileInfo;
  const files = [
    f(0, "eth0_dump.pcap", "lan_a"),
    f(1, "prp0_dump.pcap", "lre"),
    f(2, "xun.pcap", "none"),
  ];
  it("роль LAN совпадает — без повтора, иначе в скобках", () => {
    expect(sourceLabel({ file: 0, lan: "A" }, files)).toBe("eth0 · LAN A");
    expect(sourceLabel({ file: 0, lan: "B" }, files)).toBe("eth0 (LAN A) · LAN B");
    expect(sourceLabel({ file: 1, lan: "none" }, files)).toBe("prp0 · выход LRE");
    expect(sourceLabel({ file: 2, lan: "none" }, files)).toBe("xun.pcap");
    expect(sourceLabel({ file: -1, lan: "A+B" }, files)).toBe("LAN A+B");
  });
});
