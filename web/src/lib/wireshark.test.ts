import { describe, expect, it } from "vitest";
import type { EventItem, FileInfo } from "./types";
import { epochSeconds, wiresharkFilter, wiresharkFilters, wsString } from "./wireshark";

const files = [
  { index: 0, name: "eth0_dump_01_48_22_01-11-2022.pcap" },
  { index: 1, name: "eth1_dump_01_48_22_01-11-2022.pcap" },
] as FileInfo[];

// Пауза публикации AMU9 из реального отчёта (JSON → числа как в браузере)
const pause = JSON.parse(`{
  "index": 12, "code": "PUBLISHER_PAUSE", "severity": "E", "message": "пауза",
  "stream": 12, "svid": "AMU9", "src": "9c:d3:32:00:a0:e9",
  "source": {"file": 0, "lan": "A"}, "frame": {"file": 0, "lan": "A"},
  "start_ts": 1667256502999909000, "end_ts": 1667256504000624000,
  "start_frame": 34079, "end_frame": 50118, "count": 1
}`) as EventItem;

describe("wiresharkFilters", () => {
  it("по номерам кадров файла события", () => {
    const f = wiresharkFilters(pause, files);
    expect(f.byFrames).toBe(
      'eth.src == 9c:d3:32:00:a0:e9 && sv.svID == "AMU9" && frame.number >= 34079 && frame.number <= 50118',
    );
    expect(f.fileName).toBe("eth0_dump_01_48_22_01-11-2022.pcap");
  });

  it("по времени — frame.time_epoch с мкс, без потери точности", () => {
    expect(wiresharkFilters(pause, files).byTime).toBe(
      'eth.src == 9c:d3:32:00:a0:e9 && sv.svID == "AMU9" && frame.time_epoch >= 1667256502.999909 && frame.time_epoch <= 1667256504.000624',
    );
  });

  it("объединённый поток A+B — только по времени", () => {
    const e = { ...pause, source: { file: -1, lan: "A+B" }, frame: { file: 1, lan: "B" } };
    const f = wiresharkFilters(e, files);
    expect(f.byFrames).toBeNull();
    expect(wiresharkFilter(e, files)).toBe(f.byTime);
  });

  it("событие файла без потока — только кадры", () => {
    const e = {
      ...pause,
      stream: -1,
      svid: undefined,
      src: undefined,
      source: { file: 1, lan: "none" },
      frame: { file: 1, lan: "none" },
      start_frame: 34960,
      end_frame: 34960,
    } as EventItem;
    expect(wiresharkFilter(e, files)).toBe("frame.number >= 34960 && frame.number <= 34960");
  });

  it("svID с кавычками экранируется", () => {
    expect(wsString('MU"1\\x')).toBe('"MU\\"1\\\\x"');
  });
});

describe("epochSeconds", () => {
  it.each([
    ["1667256502000001000", "1667256502.000001"],
    ["1667256502150157000", "1667256502.150157"],
    ["0", "0.000000"],
  ])("%s", (ts, want) => expect(epochSeconds(JSON.parse(ts))).toBe(want));
});
