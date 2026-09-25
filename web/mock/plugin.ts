// Mock HTTP API [docs/06-web-api.md] для `npm run dev:mock`: отвечает по
// контракту на фикстурах (реальные отчёты svanalyzer) без Go-бэкенда.
// Анализ имитируется: прогресс по SSE ≈3 с, затем результат фикстуры.
//
// Какая фикстура: имя файла или путь содержит «100k» / «big» — генератор
// на 100 000 событий; «eth0» / «eth1» — пара vodovod eth0+eth1; «dump (1)» /
// «jitter» — джиттер 4800 Гц; «xun» / «quality» — xun.pcap (quality reserved
// у AME21, флаг «общая причина» у TIME_JITTER); иначе — одиночный eth0.
// Этап 6 (waveform, rms, phasors, compare, pcap) — синтетические синусы
// (mock/wave.ts); у загрузки (detail false) — 409, как без временной копии.

import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import type { AnalysisListItem, AnalysisSummary, Progress } from "../src/lib/types.ts";
import { filterIssues } from "./issues.ts";
import { generateBig } from "./generate.ts";
import { summaryOf, withIndex, type FullReport } from "./report.ts";
import { synthSeries } from "./series.ts";
import { buildTimeline } from "./timeline.ts";
import { MockError, mockCompare, mockPcap, mockPhasors, mockRms, mockWaveform } from "./wave.ts";

type Fixture = "pair" | "single" | "jitter" | "xun" | "big";

const fixtures = new Map<Fixture, FullReport>();

function fixture(name: Fixture): FullReport {
  let r = fixtures.get(name);
  if (r) return r;
  if (name === "big") {
    const t = Date.now();
    r = generateBig(fixture("pair"), 100_000);
    console.log(`[mock] сгенерировано ${r.events.length} событий за ${Date.now() - t} мс`);
  } else {
    const url = new URL(`./fixtures/${name}.json`, import.meta.url);
    r = withIndex(JSON.parse(readFileSync(url, "utf8")) as FullReport);
  }
  fixtures.set(name, r);
  return r;
}

function pickFixture(names: string[]): Fixture {
  const s = names.join(" ").toLowerCase();
  if (/100k|big/.test(s)) return "big";
  if (/dump \(1\)|jitter/.test(s)) return "jitter";
  if (/xun|quality/.test(s)) return "xun";
  if (/eth0/.test(s) && /eth1/.test(s)) return "pair";
  return "single";
}

interface Analysis {
  id: string;
  name: string;
  files: string[];
  state: AnalysisSummary["state"];
  error?: string;
  created: string;
  createdTs: number;
  source: "upload" | "local";
  detail: boolean;
  fixture: Fixture;
  progress: Progress;
  startedAt: number;
  durationMs: number;
  totalBytes: number;
  totalFrames: number;
  listeners: Set<ServerResponse>;
  timer?: ReturnType<typeof setInterval>;
}

const analyses = new Map<string, Analysis>();
let seq = 0;

function newId(): string {
  seq++;
  return `a${Date.now().toString(36)}${seq}`;
}

function report(a: Analysis): FullReport {
  return fixture(a.fixture);
}

function listItem(a: Analysis): AnalysisListItem {
  return {
    id: a.id,
    name: a.name,
    files: a.files,
    source: a.source,
    state: a.state,
    created: a.created,
    created_ts: a.createdTs,
    progress: a.progress,
  };
}

function summary(a: Analysis): AnalysisSummary {
  const s: AnalysisSummary = { ...listItem(a), detail: a.detail };
  if (a.error) s.error = a.error;
  if (a.state === "done") s.report = summaryOf(report(a));
  return s;
}

function sse(res: ServerResponse, event: string, data: unknown): void {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function finish(a: Analysis, state: Analysis["state"], error?: string): void {
  clearInterval(a.timer);
  a.state = state;
  a.error = error;
  a.progress = {
    ...a.progress,
    ...(state === "done" ? { bytes: a.totalBytes, frames: a.totalFrames } : {}),
    stage: "done",
    elapsed_ns: (Date.now() - a.startedAt) * 1e6,
  };
  for (const res of a.listeners) {
    if (state === "done") sse(res, "done", summary(a));
    else sse(res, "error", { error: error ?? "прервано" });
    res.end();
  }
  a.listeners.clear();
}

function run(a: Analysis): void {
  a.timer = setInterval(() => {
    if (a.state !== "running") return;
    const el = Date.now() - a.startedAt;
    const p = Math.min(1, el / a.durationMs);
    // первые 5 % — ожидание слота (stage queued)
    const r = Math.max(0, (p - 0.05) / 0.85);
    a.progress = {
      bytes: Math.round(a.totalBytes * Math.min(1, r)),
      total_bytes: a.totalBytes,
      frames: Math.round(a.totalFrames * Math.min(1, r)),
      stage: p < 0.05 ? "queued" : p < 0.9 ? "reading" : "finishing",
      elapsed_ns: el * 1e6,
    };
    for (const res of a.listeners) sse(res, "progress", a.progress);
    if (p >= 1) finish(a, "done");
  }, 100);
}

function create(
  names: string[],
  source: Analysis["source"],
  totalBytes: number,
  done = false,
): Analysis {
  const fx = pickFixture(names);
  const r = fixture(fx);
  const total = totalBytes || r.files.reduce((s, f) => s + f.size, 0);
  const frames = r.files.reduce((s, f) => s + f.frames, 0);
  const a: Analysis = {
    id: newId(),
    name:
      names.length > 1
        ? names.map((n) => n.split("/").pop()).join(" + ")
        : (names[0] ?? "").split("/").pop() || "дамп",
    files: names.map((n) => n.split("/").pop() ?? n),
    state: done ? "done" : "running",
    created: new Date().toISOString(),
    createdTs: Date.now() * 1e6,
    source,
    detail: source === "local",
    fixture: fx,
    progress: {
      bytes: done ? total : 0,
      total_bytes: total,
      frames: done ? frames : 0,
      stage: done ? "done" : "queued",
      elapsed_ns: 0,
    },
    startedAt: Date.now(),
    durationMs: fx === "big" ? 5000 : 3000,
    totalBytes: total,
    totalFrames: frames,
    listeners: new Set(),
  };
  analyses.set(a.id, a);
  if (!done) run(a);
  return a;
}

function seed(): void {
  if (analyses.size) return;
  const pair = fixture("pair");
  create(
    pair.files.map((f) => f.path),
    "local",
    0,
    true,
  );
  const j = fixture("jitter");
  create(
    j.files.map((f) => f.name),
    "upload",
    0,
    true,
  );
  const x = fixture("xun");
  create(
    x.files.map((f) => f.path),
    "local",
    0,
    true,
  );
  create(["/data/dumps/eth0_dump_1h_100k.pcap"], "local", 0, true);
}

function send(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  const data = typeof body === "string" || body instanceof Buffer ? body : JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type":
      typeof body === "string" ? "text/plain; charset=utf-8" : "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(data);
}

function err(res: ServerResponse, status: number, text: string): void {
  send(res, status, { error: text });
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/** Имена файлов из заголовков частей multipart (тело не разбирается целиком). */
function multipartNames(body: Buffer): string[] {
  const head = body.toString("latin1");
  const names: string[] = [];
  const re = /Content-Disposition:[^\r\n]*name="files"[^\r\n]*filename="([^"]*)"/gi;
  for (let m = re.exec(head); m; m = re.exec(head))
    names.push(Buffer.from(m[1], "latin1").toString("utf8"));
  return names;
}

function csv(r: FullReport): string {
  const q = (s: string | number) => `"${String(s).replace(/"/g, '""')}"`;
  const rows = [
    ["№", "серьёзность", "код", "svID", "src", "начало", "конец", "кадр", "сообщение"]
      .map(q)
      .join(";"),
  ];
  for (const e of r.events) {
    rows.push(
      [
        e.index + 1,
        e.severity,
        e.code,
        e.svid ?? "",
        e.src ?? "",
        e.start,
        e.end,
        e.start_frame,
        e.message,
      ]
        .map(q)
        .join(";"),
    );
  }
  return "﻿" + rows.join("\r\n") + "\r\n";
}

/** Эндпоинты этапа 6 [06, «Этап 6»] на синтетических синусах. */
function wave(a: Analysis, r: FullReport, sub: string, p: URLSearchParams, res: ServerResponse) {
  if (!a.detail)
    return err(
      res,
      409,
      "нет данных файла: анализ загрузки без временной копии (serve --no-temp-copy или ошибка " +
        "записи копии) — осциллограмма и фрагмент недоступны",
    );
  const int = (k: string, required = true): number | null => {
    const v = p.get(k);
    if (v === null || v === "") {
      if (required) throw new MockError(400, `${k}: обязательный параметр`);
      return null;
    }
    const n = Number(v);
    if (!Number.isInteger(n))
      throw new MockError(400, `${k}: ожидается целое число, получено "${v}"`);
    return n;
  };
  try {
    const px = int("px", false) ?? 1000;
    switch (sub) {
      case "waveform":
        return send(res, 200, mockWaveform(r, int("stream")!, int("from")!, int("to")!, px));
      case "rms":
        return send(
          res,
          200,
          mockRms(r, int("stream")!, int("from")!, int("to")!, px, int("ref", false)),
        );
      case "phasors": {
        const streams = (p.get("stream") ?? "")
          .split(",")
          .filter(Boolean)
          .map((v) => Number(v));
        const [rs, rc] = (p.get("ref") ?? ":").split(":");
        const basis = p.get("basis") === "frame" ? "frame" : "smpcnt";
        return send(
          res,
          200,
          mockPhasors(r, streams, int("at")!, int("periods", false) ?? 1, basis, {
            stream: rs ? Number(rs) : -1,
            channel: rc ? Number(rc) : -1,
          }),
        );
      }
      case "compare":
        return send(res, 200, mockCompare(r, int("a")!, int("b")!, int("from")!, int("to")!, px));
      case "pcap": {
        const from = int("from")!;
        const to = int("to")!;
        if (to - from > 60e9)
          throw new MockError(
            400,
            `интервал слишком длинный: ${((to - from) / 1e9).toFixed(3)} с, не больше 1m0s — сократите интервал`,
          );
        const st = int("stream", false);
        const svid = st === null ? "" : `_${r.streams.find((s) => s.index === st)?.svid ?? st}`;
        const name = `${(a.files[0] ?? "dump").replace(/\.[^.]+$/, "")}_${Math.round((to - from) / 1e6)}ms${svid}.pcap`;
        res.writeHead(200, {
          "Content-Type": "application/vnd.tcpdump.pcap",
          "Content-Disposition": `attachment; filename=${name.replace(/[^A-Za-z0-9._-]/g, "_")}`,
          "Cache-Control": "no-store",
        });
        return void res.end(mockPcap());
      }
    }
  } catch (e) {
    if (e instanceof MockError) return err(res, e.status, e.message);
    throw e;
  }
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  seed();
  const url = new URL(req.url ?? "/", "http://mock");
  const parts = url.pathname.split("/").filter(Boolean); // api, analyses, id, ...
  const m = req.method ?? "GET";
  if (m === "GET" && url.pathname === "/api/version")
    return send(res, 200, { name: "svanalyzer", version: "mock" });
  if (parts[0] !== "api" || parts[1] !== "analyses") return err(res, 404, "нет такого пути");

  if (parts.length === 2) {
    if (m === "GET") {
      const list = [...analyses.values()]
        .sort((a, b) => b.createdTs - a.createdTs || b.id.localeCompare(a.id))
        .map(listItem);
      return send(res, 200, list);
    }
    if (m === "POST") {
      const len = Number(req.headers["content-length"] ?? 0);
      const body = await readBody(req);
      // count — число файлов [06, «Загрузка»]: по умолчанию 1, не больше 16;
      // не совпало с частями multipart — анализ failed
      const cs = url.searchParams.get("count");
      const count = cs === null ? 1 : Number(cs);
      if (!Number.isInteger(count) || count < 1 || count > 16)
        return err(res, 400, `count: ожидается число файлов от 1 до 16, получено "${cs}"`);
      const names = multipartNames(body);
      if (!names.length) return err(res, 400, "нет файлов в поле files");
      const a = create(names, "upload", len || body.length);
      if (names.length !== count) finish(a, "failed", `файлов ${names.length}, а count=${count}`);
      return send(res, 201, { id: a.id });
    }
    return err(res, 404, "нет такого метода API");
  }
  if (parts[2] === "local" && parts.length === 3) {
    if (m !== "POST") return err(res, 404, "нет такого метода API");
    let paths: unknown;
    try {
      paths = JSON.parse((await readBody(req)).toString("utf8")).paths;
    } catch {
      return err(res, 400, "тело запроса — не JSON");
    }
    if (!Array.isArray(paths) || !paths.length || !paths.every((p) => typeof p === "string")) {
      return err(res, 400, "нужен непустой список paths");
    }
    const bad = (paths as string[]).find((p) => !p.startsWith("/") && !/^[A-Za-z]:\\/.test(p));
    if (bad) return err(res, 400, `путь не абсолютный: ${bad}`);
    const a = create(paths as string[], "local", 0);
    return send(res, 201, { id: a.id });
  }

  const a = analyses.get(parts[2]);
  if (!a) return err(res, 404, "анализ не найден");
  const sub = parts[3] ?? "";

  if (!sub) {
    if (m === "GET") return send(res, 200, summary(a));
    if (m === "DELETE") {
      if (a.state === "running") finish(a, "canceled", "прервано");
      analyses.delete(a.id);
      res.writeHead(204).end();
      return;
    }
    return err(res, 404, "нет такого метода API");
  }
  if (sub === "events") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-store",
      Connection: "keep-alive",
    });
    if (a.state === "done") {
      sse(res, "done", summary(a));
      return void res.end();
    }
    if (a.state !== "running") {
      sse(res, "error", { error: a.error ?? "прервано" });
      return void res.end();
    }
    sse(res, "progress", a.progress);
    a.listeners.add(res);
    req.on("close", () => a.listeners.delete(res));
    return;
  }
  if (sub === "cancel") {
    if (m !== "POST") return err(res, 404, "нет такого метода API");
    if (a.state === "running") finish(a, "canceled", "прервано");
    return send(res, 202, listItem(a));
  }
  if (a.state !== "done") return err(res, 409, "анализ ещё не завершён");
  const r = report(a);

  switch (sub) {
    case "streams":
      return send(res, 200, { timezone: r.run.timezone, streams: r.streams });
    case "issues": {
      const t = performance.now();
      const out = filterIssues(r.events, url.searchParams);
      res.setHeader("Server-Timing", `filter;dur=${(performance.now() - t).toFixed(1)}`);
      return send(res, 200, out);
    }
    case "series": {
      const p = url.searchParams;
      const metric = p.get("metric") ?? "dt";
      if (!["dt", "dev", "state", "phase"].includes(metric))
        return err(res, 400, `неизвестная метрика: ${metric}`);
      if (p.get("stream") === null) return err(res, 400, "не указан stream");
      const num = (k: string) => (p.get(k) !== null ? Number(p.get(k)) : null);
      const out = synthSeries(
        r,
        Number(p.get("stream")),
        metric as never,
        num("from"),
        num("to"),
        num("px") ?? 1000,
        // у объединённого потока A+B детального ряда нет [06, «Ряды»]
        a.detail &&
          (r.streams.find((x) => x.index === Number(p.get("stream")))?.source.file ?? -1) >= 0,
      );
      if (!out) return err(res, 404, "поток не найден");
      return send(res, 200, out);
    }
    case "timeline": {
      const p = url.searchParams;
      const set = (k: string) =>
        p.get(k)
          ? new Set(
              p
                .get(k)!
                .split(",")
                .map((v) => v.trim().toUpperCase()),
            )
          : null;
      const from = Number(p.get("from") || Math.min(...r.files.map((f) => f.first_ts)));
      const to = Number(p.get("to") || Math.max(...r.files.map((f) => f.last_ts)));
      if (from > to) return err(res, 400, "начало интервала позже конца");
      const px = Number(p.get("px") || 1000);
      if (!(px > 0)) return err(res, 400, `px: ожидается положительное число`);
      return send(
        res,
        200,
        buildTimeline(r.events, { from, to, px, sev: set("sev"), code: set("code") }),
      );
    }
    case "waveform":
    case "rms":
    case "phasors":
    case "compare":
    case "pcap":
      return wave(a, r, sub, url.searchParams, res);
    case "export.json":
      return send(res, 200, r, {
        "Content-Disposition": `attachment; filename="61850_9_2_pcap_${a.name}.json"`,
      });
    case "export.csv":
      res.writeHead(200, {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="61850_9_2_pcap_${a.name}.csv"`,
      });
      return void res.end(csv(r));
    case "export.xlsx":
      return err(res, 501, "mock-сервер не формирует xlsx: запустите svanalyzer serve");
    case "save":
      if (m !== "POST") return err(res, 404, "нет такого метода API");
      if (a.source !== "local")
        return err(res, 409, "сохранение рядом с дампом — только для анализа файлов с диска");
      return send(res, 200, {
        path: `/data/dumps/61850_9_2_pcap_${a.files[0]?.replace(/\.[^.]+$/, "")}.json`,
      });
  }
  return err(res, 404, "нет такого пути");
}

export function mockApi(): Plugin {
  return {
    name: "sva-mock-api",
    configureServer(server) {
      server.middlewares.use("/api", (req, res) => {
        // connect срезает префикс: возвращаем его для разбора пути
        req.url = "/api" + (req.url ?? "");
        handle(req, res).catch((e) => {
          console.error("[mock]", e);
          if (!res.headersSent)
            err(res, 500, "ошибка mock-сервера: " + (e instanceof Error ? e.message : e));
          else res.end();
        });
      });
      console.log("[mock] API на фикстурах: /api/analyses");
    },
  };
}
