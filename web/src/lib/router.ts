// Маршрут в hash: #/<id>/<вкладка>[/<поток>][?from=<нс>&to=<нс>]; поток и
// интервал — у вкладок «Поток» (зум карточки) и «Осциллограмма» (окно).
// Hash, а не history API: сервер отдаёт index.html на любые пути, но с hash
// ссылку можно открыть и из файла сборки, и из dev-сервера одинаково.

export type Tab = "overview" | "stream" | "events" | "osc";

export interface Route {
  id: string | null;
  tab: Tab;
  stream: number | null;
  from: number | null;
  to: number | null;
}

const TABS: Tab[] = ["overview", "stream", "events", "osc"];

/** Вкладки с потоком и интервалом в маршруте. */
export function hasStream(t: Tab): boolean {
  return t === "stream" || t === "osc";
}

export const EMPTY_ROUTE: Route = { id: null, tab: "overview", stream: null, from: null, to: null };

function num(s: string | null): number | null {
  if (s === null || s === "") return null;
  const v = Number(s);
  return Number.isFinite(v) ? v : null;
}

export function parseHash(hash: string): Route {
  const h = hash.replace(/^#/, "");
  const [path, query = ""] = h.split("?", 2);
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts.length === 0) return { ...EMPTY_ROUTE };
  const tab = TABS.includes(parts[1] as Tab) ? (parts[1] as Tab) : "overview";
  const q = new URLSearchParams(query);
  const stream = hasStream(tab) ? num(parts[2] ?? null) : null;
  const from = num(q.get("from"));
  const to = num(q.get("to"));
  const ok = from !== null && to !== null && to > from;
  return { id: parts[0], tab, stream, from: ok ? from : null, to: ok ? to : null };
}

export function formatHash(r: Route): string {
  if (!r.id) return "#/";
  let h = `#/${encodeURIComponent(r.id)}/${r.tab}`;
  if (hasStream(r.tab) && r.stream !== null) h += `/${r.stream}`;
  if (r.from !== null && r.to !== null) h += `?from=${Math.floor(r.from)}&to=${Math.ceil(r.to)}`;
  return h;
}
