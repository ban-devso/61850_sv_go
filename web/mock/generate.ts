// Генератор большого анализа для проверки производительности: потоки
// реального отчёта, растянутые на час, и N синтетических событий.

import type { EventItem, Severity, Stream } from "../src/lib/types.ts";
import type { FullReport } from "./report.ts";

function rng(seed: number): () => number {
  let s = seed | 0;
  return () => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const KINDS: { code: string; sev: Severity; w: number }[] = [
  { code: "TIME_JITTER", sev: "W", w: 40 },
  { code: "CAPTURE_LOSS", sev: "I", w: 18 },
  { code: "PUBLISHER_PAUSE", sev: "E", w: 12 },
  { code: "SMPCNT_GAP", sev: "E", w: 9 },
  { code: "PRP_SEQ_GAP", sev: "W", w: 7 },
  { code: "DUPLICATE", sev: "E", w: 5 },
  { code: "STREAM_LOST", sev: "E", w: 4 },
  { code: "SYNC_CHANGE", sev: "E", w: 2 },
  { code: "SMPCNT0_PHASE", sev: "W", w: 2 },
  { code: "PRP_LAN_MISSING", sev: "E", w: 1 },
];
const WSUM = KINDS.reduce((a, k) => a + k.w, 0);

const fmt = (v: number, d = 1) =>
  v.toLocaleString("ru-RU", { minimumFractionDigits: d, maximumFractionDigits: d });

function iso(ts: number): string {
  // RFC 3339 в поясе +03:00 с мкс, как в отчёте
  const us = Math.round(ts / 1000);
  const d = new Date(Math.floor(us / 1000) + 3 * 3600e3);
  const frac = String(us % 1e6).padStart(6, "0");
  return d.toISOString().slice(0, 19) + "." + frac + "+03:00";
}

/** Большой отчёт на основе base: длительность durS секунд, n событий. */
export function generateBig(base: FullReport, n: number, durS = 3600, seed = 42): FullReport {
  const r = rng(seed);
  const t0 = Math.min(...base.files.map((f) => f.first_ts));
  const t1 = t0 + durS * 1e9;
  const files = base.files.map((f) => {
    const scale = durS / Math.max(1e-9, (f.last_ts - f.first_ts) / 1e9);
    return {
      ...f,
      first_ts: t0,
      last_ts: t1,
      first: iso(t0),
      last: iso(t1),
      frames: Math.round(f.frames * scale),
      sv_frames: Math.round(f.sv_frames * scale),
      size: Math.round(f.size * scale),
      name: f.name.replace(/(\.pcapng?)$/i, "_1h$1"),
      path: f.path.replace(/(\.pcapng?)$/i, "_1h$1"),
    };
  });
  const streams: Stream[] = base.streams.map((s) => {
    const scale = durS / Math.max(1e-9, (s.last_ts - s.first_ts) / 1e9);
    return {
      ...s,
      first_ts: t0,
      last_ts: t1,
      first: iso(t0),
      last: iso(t1),
      frames: Math.round(s.frames * scale),
      asdus: Math.round(s.asdus * scale),
      phase: {
        ...s.phase,
        segments: [
          {
            start_frame: 1,
            end_frame: Math.round(s.frames * scale),
            start_ts: t0,
            end_ts: t1,
            samples: 1000,
            median_ns: s.phase.median_ns,
          },
        ],
      },
      timing: { ...s.timing, pauses: 0, pause_time_ns: 0, whole_second_pauses: 0 },
      events: { E: 0, W: 0, I: 0 },
    };
  });
  // события объединённых потоков A+B — только PRP_LAN_MISSING (как в анализе)
  const lanStreams = streams.filter((s) => s.source.file >= 0);
  const combined = streams.filter((s) => s.source.file < 0);
  const events: EventItem[] = [];
  for (let i = 0; i < n; i++) {
    let x = r() * WSUM;
    let kind = KINDS[0];
    for (const k of KINDS) {
      x -= k.w;
      if (x <= 0) {
        kind = k;
        break;
      }
    }
    const pool = kind.code === "PRP_LAN_MISSING" && combined.length ? combined : lanStreams;
    const s = pool[Math.floor(r() * pool.length)];
    const start = t0 + r() * (t1 - t0 - 2e9);
    const nomNs = (1e9 * Math.max(1, s.noasdu)) / Math.max(1, s.rate);
    let dur = nomNs;
    let msg = "";
    let lostCnt = 0;
    let lostTime = 0;
    let seconds = 0;
    let before = 0;
    let after = 0;
    let dt = 0;
    const flags: string[] = [];
    switch (kind.code) {
      case "PUBLISHER_PAUSE":
        dur = 1e9 + r() * 1.5e6;
        dt = dur;
        seconds = 1;
        before = 3998;
        after = 3999;
        lostTime = Math.round(dur / nomNs) - 1;
        msg = `пауза публикации ${fmt(dur / 1e6)} мс: smpCnt ${before} → ${after}, потеряно ≈ ${lostTime} отсчёта`;
        break;
      case "STREAM_LOST":
        dur = 2e6 + r() * 60e6;
        dt = dur;
        lostTime = Math.round(dur / nomNs) - 1;
        lostCnt = lostTime;
        msg = `потеря потока ${fmt(dur / 1e6)} мс, потеряно ≈ ${lostTime} отсчётов`;
        break;
      case "SMPCNT_GAP":
        lostCnt = 1 + Math.floor(r() * 40);
        before = Math.floor(r() * 3900);
        after = before + lostCnt + 1;
        dur = nomNs * (lostCnt + 1);
        dt = dur;
        msg = `пропуск отсчётов: smpCnt ${before} → ${after}, потеряно ${lostCnt}`;
        break;
      case "CAPTURE_LOSS":
        lostCnt = 1;
        dur = nomNs * 2;
        dt = dur;
        msg = `потеря кадров при захвате: dt ${Math.round(dur / 1000)} мкс, потеряно ≈ 1 отсчёт`;
        break;
      case "TIME_JITTER": {
        const d = nomNs + 300e3 + r() * 900e3;
        dt = d;
        dur = r() * 5e9;
        msg = `джиттер: dt до ${fmt(d / 1000, 0)} мкс при номинале ${fmt(nomNs / 1000, 0)} мкс`;
        break;
      }
      case "PRP_SEQ_GAP":
        msg = `разрыв PRP SeqNr в LAN ${s.source.lan}: ${1 + Math.floor(r() * 20)}`;
        break;
      case "DUPLICATE":
        msg = `дубль кадра: smpCnt ${Math.floor(r() * 3999)} повторён`;
        break;
      case "SYNC_CHANGE":
        before = 2;
        after = r() < 0.5 ? 1 : 0;
        flags.push("sync_lost");
        msg = `smpSynch ${before} → ${after}: потеря синхронизации`;
        break;
      case "SMPCNT0_PHASE":
        dur = 1e9;
        msg = `φ отличается от медианы группы на ${fmt(250 + r() * 500)} мкс`;
        flags.push("sample_period_multiple");
        break;
      case "PRP_LAN_MISSING":
        dur = 1e6 + r() * 3e9;
        msg = `отсчёты пришли только по LAN A: ${Math.round(dur / nomNs)}`;
        break;
    }
    const f = files.find((x) => x.index === (s.source.file < 0 ? 0 : s.source.file))!;
    const frameAt = (t: number) => Math.max(1, Math.round(((t - t0) / (t1 - t0)) * f.frames));
    events.push({
      index: 0,
      code: kind.code,
      severity: kind.sev,
      message: msg,
      stream: s.index,
      svid: s.svid,
      src: s.src,
      src_vendor: s.src_vendor,
      source: s.source,
      frame: { file: f.index, lan: s.source.lan === "A+B" ? "A" : s.source.lan },
      start: iso(start),
      end: iso(start + dur),
      start_ts: Math.round(start / 1000) * 1000,
      end_ts: Math.round((start + dur) / 1000) * 1000,
      start_frame: frameAt(start),
      end_frame: frameAt(start + dur),
      count: kind.code === "TIME_JITTER" ? 1 + Math.floor(r() * 30) : 1,
      before,
      after,
      dt_ns: Math.round(dt),
      lost_by_cnt: lostCnt,
      lost_by_time: lostTime,
      seconds,
      seq_gap: 0,
      flags,
      phase_before_ns: null,
      phase_after_ns: null,
    });
  }
  events.sort((a, b) => a.start_ts - b.start_ts);
  const counts: Record<string, number> = {};
  const bySev = { E: 0, W: 0, I: 0 };
  const byStream = new Map(streams.map((s) => [s.index, s]));
  events.forEach((e, i) => {
    e.index = i;
    counts[e.code] = (counts[e.code] ?? 0) + 1;
    bySev[e.severity]++;
    const s = byStream.get(e.stream)!;
    s.events[e.severity]++;
    if (e.code === "PUBLISHER_PAUSE" || e.code === "STREAM_LOST") {
      s.timing.pauses++;
      s.timing.pause_time_ns += e.end_ts - e.start_ts;
    }
  });
  return { ...base, files, streams, events, counts, counts_by_severity: bySev, overflow: false };
}
