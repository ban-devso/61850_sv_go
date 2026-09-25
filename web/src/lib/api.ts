// Клиент HTTP API [docs/06-web-api.md].

import type {
  AnalysisListItem,
  AnalysisSummary,
  Basis,
  CompareResponse,
  PhasorsResponse,
  RmsResponse,
  WaveformResponse,
  IssueFilter,
  IssuesResponse,
  Metric,
  Progress,
  SeriesResponse,
  SevCounts,
  Severity,
  StreamsResponse,
  TimelineMark,
  TimelineResponse,
  ToolVersion,
} from "./types";
import { readSSE } from "./sse";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

async function errorOf(res: Response): Promise<ApiError> {
  let text = `ошибка сервера: HTTP ${res.status}`;
  try {
    const j = await res.json();
    if (j && typeof j.error === "string") text = j.error;
  } catch {
    /* тело не JSON */
  }
  return new ApiError(text, res.status);
}

async function json<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) throw await errorOf(res);
  return (await res.json()) as T;
}

const base = (id: string) => `/api/analyses/${encodeURIComponent(id)}`;

export function getVersion(signal?: AbortSignal): Promise<ToolVersion> {
  return json("/api/version", { signal });
}

export function listAnalyses(signal?: AbortSignal): Promise<AnalysisListItem[]> {
  return json("/api/analyses", { signal });
}

export function getAnalysis(id: string, signal?: AbortSignal): Promise<AnalysisSummary> {
  return json(base(id), { signal });
}

export function startLocal(paths: string[]): Promise<{ id: string }> {
  return json("/api/analyses/local", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ paths }),
  });
}

export async function cancelAnalysis(id: string): Promise<void> {
  const res = await fetch(`${base(id)}/cancel`, { method: "POST" });
  if (!res.ok && res.status !== 404) throw await errorOf(res);
}

export async function deleteAnalysis(id: string): Promise<void> {
  const res = await fetch(base(id), { method: "DELETE" });
  if (!res.ok && res.status !== 404) throw await errorOf(res);
}

export function saveAnalysis(id: string): Promise<{ path: string }> {
  return json(`${base(id)}/save`, { method: "POST" });
}

export function exportUrl(id: string, kind: "xlsx" | "json" | "csv"): string {
  return `${base(id)}/export.${kind}`;
}

export interface Upload {
  /** Разрешается id анализа из ответа 201. */
  id: Promise<string>;
  /** Прерывает отправку; сервер отменяет анализ по закрытию соединения. */
  abort(): void;
}

/**
 * Порядок частей multipart: сервер копирует во временные файлы все части,
 * кроме последней, поэтому первыми идут меньшие файлы [06, «Загрузка»].
 */
export function uploadOrder(files: File[]): File[] {
  return [...files].sort((a, b) => a.size - b.size);
}

/**
 * Загрузка файлов multipart (поле files, `?count=N` — число файлов: серверу
 * оно нужно до начала тела). XMLHttpRequest — ради прогресса отправки:
 * fetch не сообщает, сколько байт тела ушло.
 */
export function uploadFiles(files: File[], onSent: (sent: number, total: number) => void): Upload {
  const xhr = new XMLHttpRequest();
  const fd = new FormData();
  const list = uploadOrder(files);
  for (const f of list) fd.append("files", f, f.name);
  const id = new Promise<string>((resolve, reject) => {
    xhr.upload.onprogress = (e) => onSent(e.loaded, e.lengthComputable ? e.total : 0);
    // Ответ может прийти до конца отправки (201 сразу после заголовков):
    // id берётся, как только готов ответ, отправка продолжается
    xhr.onreadystatechange = () => {
      if (xhr.readyState < XMLHttpRequest.HEADERS_RECEIVED) return;
      if (xhr.readyState === XMLHttpRequest.DONE || xhr.readyState === XMLHttpRequest.LOADING) {
        if (xhr.status === 201 || xhr.status === 200) {
          try {
            const j = JSON.parse(xhr.responseText);
            if (j && typeof j.id === "string") resolve(j.id);
          } catch {
            /* тело ещё не пришло целиком */
          }
        } else if (xhr.readyState === XMLHttpRequest.DONE) {
          let text = `ошибка загрузки: HTTP ${xhr.status}`;
          try {
            const j = JSON.parse(xhr.responseText);
            if (j && typeof j.error === "string") text = j.error;
          } catch {
            /* не JSON */
          }
          reject(new ApiError(text, xhr.status));
        }
      }
    };
    xhr.onerror = () => reject(new ApiError("соединение с сервером прервано", 0));
    xhr.onabort = () => reject(new ApiError("прервано", 0));
  });
  xhr.open("POST", `/api/analyses?count=${list.length}`);
  xhr.send(fd);
  return { id, abort: () => xhr.abort() };
}

export interface WatchHandlers {
  progress(p: Progress): void;
  done(s: AnalysisSummary): void;
  error(message: string): void;
}

/** Подписка на SSE анализа [06, «SSE»]. Завершается на done / error / отмене. */
export async function watchAnalysis(
  id: string,
  h: WatchHandlers,
  signal?: AbortSignal,
): Promise<void> {
  let finished = false;
  try {
    await readSSE(
      `${base(id)}/events`,
      (m) => {
        let data: unknown;
        try {
          data = JSON.parse(m.data);
        } catch {
          return;
        }
        if (m.event === "progress") h.progress(data as Progress);
        else if (m.event === "done") {
          finished = true;
          h.done(data as AnalysisSummary);
          return true;
        } else if (m.event === "error") {
          finished = true;
          h.error((data as { error?: string }).error ?? "ошибка анализа");
          return true;
        }
      },
      signal,
    );
  } catch (e) {
    if (signal?.aborted) return;
    finished = true;
    h.error(e instanceof Error ? e.message : String(e));
  }
  if (!finished && !signal?.aborted) h.error("поток событий анализа закрыт сервером");
}

export function getStreams(id: string, signal?: AbortSignal): Promise<StreamsResponse> {
  return json(`${base(id)}/streams`, { signal });
}

/** Параметры фильтра issues [06, «Фильтр issues»]. */
export function issuesQuery(f: IssueFilter, offset: number, limit: number): URLSearchParams {
  const q = new URLSearchParams();
  if (f.stream?.length) q.set("stream", f.stream.join(","));
  if (f.code?.length) q.set("code", f.code.join(","));
  if (f.sev?.length) q.set("sev", f.sev.join(","));
  if (f.from !== undefined) q.set("from", String(Math.floor(f.from)));
  if (f.to !== undefined) q.set("to", String(Math.ceil(f.to)));
  if (f.q?.trim()) q.set("q", f.q.trim());
  if (f.sort && f.sort !== "time") q.set("sort", f.sort);
  q.set("offset", String(offset));
  q.set("limit", String(limit));
  return q;
}

export function getIssues(
  id: string,
  f: IssueFilter,
  offset: number,
  limit: number,
  signal?: AbortSignal,
): Promise<IssuesResponse> {
  return json(`${base(id)}/issues?${issuesQuery(f, offset, limit)}`, { signal });
}

export function getSeries(
  id: string,
  stream: number,
  metric: Metric,
  from: number | undefined,
  to: number | undefined,
  px: number,
  signal?: AbortSignal,
): Promise<SeriesResponse> {
  const q = new URLSearchParams({ stream: String(stream), metric, px: String(Math.round(px)) });
  if (from !== undefined) q.set("from", String(Math.floor(from)));
  if (to !== undefined) q.set("to", String(Math.ceil(to)));
  return json(`${base(id)}/series?${q}`, { signal });
}

/** Число событий фильтра без самих событий (`limit=0`). */
export async function countIssues(
  id: string,
  f: IssueFilter,
  signal?: AbortSignal,
): Promise<number> {
  return (await getIssues(id, f, 0, 0, signal)).total;
}

export function timelineQuery(
  px: number,
  from?: number,
  to?: number,
  codes?: string[],
): URLSearchParams {
  const q = new URLSearchParams({ px: String(Math.round(px)) });
  if (from !== undefined) q.set("from", String(Math.floor(from)));
  if (to !== undefined) q.set("to", String(Math.ceil(to)));
  if (codes?.length) q.set("code", codes.join(","));
  return q;
}

export function getTimelineRaw(
  id: string,
  px: number,
  from?: number,
  to?: number,
  signal?: AbortSignal,
  codes?: string[],
): Promise<TimelineResponse> {
  return json(`${base(id)}/timeline?${timelineQuery(px, from, to, codes)}`, { signal });
}

const SEVS: readonly Severity[] = ["E", "W", "I"];

/**
 * Отметки карты из ответа timeline: длинные события — как есть, корзины —
 * по одной отметке на корзину и серьёзность. Длинные события сервер считает
 * и в корзинах; чтобы они не рисовались ещё и россыпью точек, из корзины
 * вычитается число покрывающих её длинных отметок того же потока и
 * серьёзности (у слитой группы — одна: нижняя оценка).
 */
export function timelineMarks(t: TimelineResponse): TimelineMark[] {
  const out: TimelineMark[] = [];
  const px =
    t.bucket_ns > 0
      ? Math.max(0, ...t.rows.map((r) => r.E?.length ?? r.W?.length ?? r.I?.length ?? 0))
      : 0;
  const cover = new Map<string, Int32Array>();
  for (const l of t.long) {
    out.push({
      stream: l.stream,
      sev: l.severity,
      code: l.code,
      start_ts: l.start_ts,
      end_ts: l.end_ts,
      count: l.count,
      index: l.index,
      long: true,
    });
    if (!px) continue;
    const key = l.stream + l.severity;
    let c = cover.get(key);
    if (!c) cover.set(key, (c = new Int32Array(px)));
    const k0 = Math.max(0, Math.floor((Math.max(l.start_ts, t.from) - t.from) / t.bucket_ns));
    const k1 = Math.min(px - 1, Math.floor((Math.min(l.end_ts, t.to) - t.from) / t.bucket_ns));
    for (let k = k0; k <= k1; k++) c[k]++;
  }
  for (const r of t.rows) {
    for (const sev of SEVS) {
      const a = r[sev];
      if (!a) continue;
      const c = cover.get(r.stream + sev);
      for (let i = 0; i < a.length; i++) {
        const n = a[i] - (c?.[i] ?? 0);
        if (n <= 0) continue;
        const s = t.from + i * t.bucket_ns;
        out.push({
          stream: r.stream,
          sev,
          code: "",
          start_ts: s,
          end_ts: s + t.bucket_ns,
          count: n,
          index: -1,
        });
      }
    }
  }
  return out;
}

export interface Timeline {
  marks: TimelineMark[];
  total: number;
}

/**
 * Карта событий на px корзин по всему захвату [06, «Карта событий»];
 * codes — только эти коды (пусто — все).
 */
export async function getTimeline(
  id: string,
  px: number,
  signal?: AbortSignal,
  codes?: string[],
): Promise<Timeline> {
  const t = await getTimelineRaw(id, px, undefined, undefined, signal, codes);
  return { marks: timelineMarks(t), total: t.total };
}

// ── Этап 6 [06, «Этап 6»] ─────────────────────────────────────────────

function wq(params: Record<string, string | number | boolean | undefined>): URLSearchParams {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === false) continue;
    q.set(k, v === true ? "1" : String(v));
  }
  return q;
}

export function getWaveform(
  id: string,
  stream: number,
  from: number,
  to: number,
  px: number,
  signal?: AbortSignal,
): Promise<WaveformResponse> {
  const q = wq({ stream, from: Math.floor(from), to: Math.ceil(to), px: Math.round(px) });
  return json(`${base(id)}/waveform?${q}`, { signal });
}

export function getRms(
  id: string,
  stream: number,
  from: number,
  to: number,
  px: number,
  ref: number | undefined,
  signal?: AbortSignal,
): Promise<RmsResponse> {
  const q = wq({ stream, from: Math.floor(from), to: Math.ceil(to), px: Math.round(px), ref });
  return json(`${base(id)}/rms?${q}`, { signal });
}

export interface PhasorQuery {
  streams: number[];
  at: number;
  periods?: number;
  basis?: Basis;
  /** Опорный канал: поток и канал с 0. */
  ref?: { stream: number; channel: number };
}

export function phasorsQuery(p: PhasorQuery): URLSearchParams {
  return wq({
    stream: p.streams.join(","),
    at: Math.round(p.at),
    periods: p.periods && p.periods !== 1 ? p.periods : undefined,
    basis: p.basis && p.basis !== "smpcnt" ? p.basis : undefined,
    ref: p.ref ? `${p.ref.stream}:${p.ref.channel}` : undefined,
  });
}

export function getPhasors(
  id: string,
  p: PhasorQuery,
  signal?: AbortSignal,
): Promise<PhasorsResponse> {
  return json(`${base(id)}/phasors?${phasorsQuery(p)}`, { signal });
}

export function getCompare(
  id: string,
  a: number,
  b: number,
  from: number,
  to: number,
  px: number,
  signal?: AbortSignal,
): Promise<CompareResponse> {
  const q = wq({ a, b, from: Math.floor(from), to: Math.ceil(to), px: Math.round(px) });
  return json(`${base(id)}/compare?${q}`, { signal });
}

/** Адрес фрагмента pcap [06, «Фрагмент pcap»]; stream — только кадры потока. */
export function pcapUrl(id: string, from: number, to: number, stream?: number): string {
  const q = wq({ from: Math.floor(from), to: Math.ceil(to), stream });
  return `${base(id)}/pcap?${q}`;
}

/**
 * Проверка фрагмента перед скачиванием: пределы сервер проверяет до
 * ответа (400/409 приходят сразу), поэтому запрос прерывается, как только
 * пришли заголовки 200, — тело скачивает ссылка (а не fetch в память).
 */
export async function probePcap(url: string): Promise<void> {
  const ctl = new AbortController();
  const res = await fetch(url, { signal: ctl.signal });
  if (!res.ok) throw await errorOf(res);
  ctl.abort();
}

export interface RangeCounts {
  /** По потокам (−1 — события файла). */
  byStream: Map<number, SevCounts>;
  total: SevCounts;
}

/**
 * Точные счётчики событий, пересекающих [from, to], по потокам и
 * серьёзности: timeline с одной корзиной на весь интервал.
 */
export async function rangeCounts(
  id: string,
  from: number,
  to: number,
  signal?: AbortSignal,
): Promise<RangeCounts> {
  const t = await getTimelineRaw(id, 1, from, to, signal);
  const byStream = new Map<number, SevCounts>();
  const total: SevCounts = { E: 0, W: 0, I: 0 };
  for (const r of t.rows) {
    const c: SevCounts = { E: r.E?.[0] ?? 0, W: r.W?.[0] ?? 0, I: r.I?.[0] ?? 0 };
    byStream.set(r.stream, c);
    for (const k of SEVS) total[k] += c[k];
  }
  return { byStream, total };
}
