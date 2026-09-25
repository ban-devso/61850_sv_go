// Клиент HTTP API [docs/06-web-api.md].

import type {
  AnalysisListItem,
  AnalysisSummary,
  EventItem,
  IssueFilter,
  IssuesResponse,
  Metric,
  Progress,
  SeriesResponse,
  StreamsResponse,
  TimelineMark,
  TimelineResponse,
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
 * Загрузка файлов multipart (поле files). XMLHttpRequest — ради прогресса
 * отправки: fetch не сообщает, сколько байт тела ушло.
 */
export function uploadFiles(files: File[], onSent: (sent: number, total: number) => void): Upload {
  const xhr = new XMLHttpRequest();
  const fd = new FormData();
  for (const f of files) fd.append("files", f, f.name);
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
  xhr.open("POST", "/api/analyses");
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

/** Сколько событий карта загружает через issues, если нет /timeline. */
export const TIMELINE_FALLBACK_CAP = 20_000;

function markOf(e: EventItem): TimelineMark {
  return {
    stream: e.stream,
    sev: e.severity,
    code: e.code,
    start_ts: e.start_ts,
    end_ts: e.end_ts,
    count: 1,
    index: e.index,
  };
}

/** Корзины ответа /timeline → отметки карты (по одной на корзину и серьёзность). */
export function timelineMarks(t: TimelineResponse): TimelineMark[] {
  const out: TimelineMark[] = [...t.long];
  for (const r of t.rows) {
    for (const sev of ["I", "W", "E"] as const) {
      const a = r[sev];
      if (!a) continue;
      for (let i = 0; i < a.length; i++) {
        if (!a[i]) continue;
        const s = t.from + i * t.bucket_ns;
        out.push({
          stream: r.stream,
          sev,
          code: "",
          start_ts: s,
          end_ts: s + t.bucket_ns,
          count: a[i],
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
  /** Карта неполная: сервер без /timeline, события прочитаны не все. */
  partial: boolean;
}

/**
 * Отметки карты событий. Предлагаемое расширение контракта —
 * `GET …/timeline?px=` (см. TimelineResponse): без него карта при 100 000
 * событий потянула бы десятки МБ JSON. Пока сервер его не отдаёт (404),
 * события читаются через issues страницами по 5000, сначала ошибки, не
 * больше TIMELINE_FALLBACK_CAP.
 */
export async function getTimeline(id: string, px: number, signal?: AbortSignal): Promise<Timeline> {
  const res = await fetch(`${base(id)}/timeline?px=${Math.round(px)}`, { signal });
  if (res.ok) {
    const t = (await res.json()) as TimelineResponse;
    return { marks: timelineMarks(t), total: t.total, partial: false };
  }
  if (res.status !== 404 && res.status !== 405) throw await errorOf(res);
  const marks: TimelineMark[] = [];
  let total = 0;
  for (let off = 0; off < TIMELINE_FALLBACK_CAP; off += 5000) {
    const page = await getIssues(id, { sort: "sev" }, off, 5000, signal);
    total = page.total;
    for (const e of page.items) marks.push(markOf(e));
    if (off + page.items.length >= page.total || page.items.length === 0) break;
  }
  return { marks, total, partial: marks.length < total };
}
