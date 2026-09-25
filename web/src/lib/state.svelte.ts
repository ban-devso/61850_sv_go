// Состояние приложения (руны Svelte 5): текущий анализ, пояс, тема,
// интервал с карты, маршрут.

import type {
  AnalysisListItem,
  AnalysisSummary,
  Basis,
  EventItem,
  Stream,
  TimelineMark,
} from "./types";
import { analysisZone, UTC, type Zone } from "./time";
import { formatHash, hasStream, parseHash, type Route, type Tab } from "./router";
import * as api from "./api";
import { eventZoom } from "./series";
import type { Norm } from "./phasor";

export type Theme = "auto" | "light" | "dark";
export type TzMode = "analysis" | "utc";

function load<T extends string>(key: string, allowed: readonly T[], def: T): T {
  try {
    const v = localStorage.getItem(key);
    if (v && (allowed as readonly string[]).includes(v)) return v as T;
  } catch {
    /* хранилище недоступно */
  }
  return def;
}

function store(key: string, v: string): void {
  try {
    localStorage.setItem(key, v);
  } catch {
    /* хранилище недоступно */
  }
}

export interface ToastMsg {
  id: number;
  text: string;
  code?: string;
  /** Дополнительные строки для копирования: подпись и текст. */
  extra?: { label: string; text: string }[];
  ms: number;
}

/** Интервал фильтра (карта событий), нс. */
export type Range = [number, number];

export type OscView = "wave" | "phasors" | "compare";

export interface OscState {
  view: OscView;
  /** Момент векторов, нс; null — начало окна. */
  at: number | null;
  /** Потоки векторной диаграммы; пусто — поток осциллограммы. */
  phasorStreams: number[];
  basis: Basis;
  periods: number;
  /** Нормировка длин векторов. */
  norm: Norm;
  /** Опорный канал векторов; null — Ua первого потока. */
  ref: { stream: number; channel: number } | null;
  /** Поток b сравнения; null — пара по умолчанию. */
  compareB: number | null;
}

const OSC_DEFAULT: OscState = {
  view: "wave",
  at: null,
  phasorStreams: [],
  basis: "smpcnt",
  periods: 1,
  norm: "common",
  ref: null,
  compareB: null,
};

class App {
  analyses = $state<AnalysisListItem[]>([]);
  route = $state<Route>(parseHash(location.hash));

  summary = $state<AnalysisSummary | null>(null);
  streams = $state.raw<Stream[]>([]);
  zoneAnalysis = $state<Zone>(UTC);
  loadError = $state<string | null>(null);
  loading = $state(false);

  marks = $state.raw<TimelineMark[]>([]);
  /** Событий файла (stream −1) без фильтра кода карты. */
  fileEvents = $state(0);
  /** Фильтр карты по коду события: пусто — все коды. */
  mapCode = $state("");
  /** Всего событий на карте (с учётом mapCode). */
  mapTotal = $state(0);

  tzMode = $state<TzMode>(load("sva.tz", ["analysis", "utc"] as const, "analysis"));
  theme = $state<Theme>(load("sva.theme", ["auto", "light", "dark"] as const, "auto"));
  /** Растёт при смене темы: графики на canvas перечитывают цвета. */
  themeTick = $state(0);

  range = $state<Range | null>(null);
  /** Настройки вкладки «Осциллограмма» (живут, пока открыт анализ). */
  osc = $state<OscState>({ ...OSC_DEFAULT });
  modalOpen = $state(false);
  toasts = $state<ToastMsg[]>([]);

  zone = $derived<Zone>(this.tzMode === "utc" ? UTC : this.zoneAnalysis);
  report = $derived(this.summary?.report ?? null);
  files = $derived(this.summary?.report?.files ?? []);
  /** Начало и конец захвата по файлам, нс. */
  span = $derived.by<Range | null>(() => {
    const f = this.files;
    if (!f.length) return null;
    let a = Infinity;
    let b = -Infinity;
    for (const x of f) {
      if (x.sv_frames === 0 && x.frames === 0) continue;
      a = Math.min(a, x.first_ts);
      b = Math.max(b, x.last_ts);
    }
    return Number.isFinite(a) && b > a ? [a, b] : null;
  });

  private toastId = 0;
  private loadCtl: AbortController | null = null;

  constructor() {
    window.addEventListener("hashchange", () => {
      this.route = parseHash(location.hash);
    });
  }

  navigate(r: Partial<Route>, replace = false): void {
    const next: Route = { ...this.route, ...r };
    if (!hasStream(next.tab)) {
      next.stream = null;
      next.from = null;
      next.to = null;
    }
    const h = formatHash(next);
    if (h === location.hash) return;
    if (replace) history.replaceState(null, "", h);
    else history.pushState(null, "", h);
    this.route = next;
  }

  setTab(tab: Tab): void {
    if (tab === "stream") {
      const s = this.route.stream ?? this.streams[0]?.index ?? 0;
      this.navigate({ tab, stream: s, from: null, to: null });
    } else if (tab === "osc") {
      // Окно — последнее открытое, иначе из зума карточки потока
      const o = this.oscLast;
      const s = this.route.stream ?? o?.stream ?? this.streams[0]?.index ?? 0;
      const keep = o && o.stream === s;
      this.navigate({
        tab,
        stream: s,
        from: keep ? o.from : this.route.from,
        to: keep ? o.to : this.route.to,
      });
    } else this.navigate({ tab });
  }

  /** Последнее окно осциллограммы: вернуться к нему со вкладки. */
  oscLast: { stream: number; from: number | null; to: number | null } | null = null;

  /** Осциллограмма потока на интервале (из зума карточки или события). */
  openOsc(stream: number, win?: Range | null): void {
    this.navigate({ tab: "osc", stream, from: win?.[0] ?? null, to: win?.[1] ?? null });
  }

  /** Карточка потока; zoom — видимый интервал, нс. */
  openStream(stream: number, zoom?: Range | null): void {
    this.navigate({ tab: "stream", stream, from: zoom?.[0] ?? null, to: zoom?.[1] ?? null });
  }

  /** Поток на месте события: интервал события с полями по краям. */
  openEvent(e: Pick<EventItem, "stream" | "start_ts" | "end_ts">): void {
    if (e.stream < 0) {
      this.toast("Событие файла не относится к потоку: откройте его в Wireshark по фильтру");
      return;
    }
    this.openStream(e.stream, eventZoom(e.start_ts, e.end_ts));
  }

  setTz(m: TzMode): void {
    this.tzMode = m;
    store("sva.tz", m);
  }

  setTheme(t: Theme): void {
    this.theme = t;
    store("sva.theme", t);
    applyTheme(t);
    this.themeTick++;
  }

  toast(text: string, opts: Partial<Omit<ToastMsg, "id" | "text">> = {}): void {
    const id = ++this.toastId;
    const t: ToastMsg = { id, text, ms: opts.ms ?? 4000, code: opts.code, extra: opts.extra };
    this.toasts = [...this.toasts.slice(-2), t];
    setTimeout(() => this.dismiss(id), t.ms);
  }

  dismiss(id: number): void {
    this.toasts = this.toasts.filter((t) => t.id !== id);
  }

  async refreshList(): Promise<void> {
    try {
      this.analyses = await api.listAnalyses();
    } catch {
      /* сервер недоступен — список остаётся прежним */
    }
  }

  /** Загружает сводку, потоки и карту анализа id. */
  async open(id: string): Promise<void> {
    this.loadCtl?.abort();
    const ctl = new AbortController();
    this.loadCtl = ctl;
    this.loading = true;
    this.loadError = null;
    if (this.summary?.id !== id) {
      this.summary = null;
      this.streams = [];
      this.marks = [];
      this.fileEvents = 0;
      this.mapCode = "";
      this.range = null;
      this.oscLast = null;
      this.osc = { ...OSC_DEFAULT };
    }
    try {
      const s = await api.getAnalysis(id, ctl.signal);
      if (ctl.signal.aborted) return;
      this.summary = s;
      if (s.report) this.zoneAnalysis = analysisZone(s.report.run.timezone);
      if (s.state !== "done") return;
      const st = await api.getStreams(id, ctl.signal);
      if (ctl.signal.aborted) return;
      this.zoneAnalysis = analysisZone(st.timezone);
      this.streams = st.streams;
      this.loadMarks(id, ctl.signal);
    } catch (e) {
      if (!ctl.signal.aborted) this.loadError = e instanceof Error ? e.message : String(e);
    } finally {
      if (this.loadCtl === ctl) this.loading = false;
    }
  }

  /** Фильтр карты по коду: перезагружает отметки. */
  setMapCode(code: string): void {
    this.mapCode = code;
    const id = this.summary?.id;
    if (!id || this.summary?.state !== "done") return;
    this.marksCtl?.abort();
    const ctl = new AbortController();
    this.marksCtl = ctl;
    this.loadMarks(id, ctl.signal);
  }

  private marksCtl: AbortController | null = null;

  private async loadMarks(id: string, signal: AbortSignal): Promise<void> {
    const codes = this.mapCode ? [this.mapCode] : undefined;
    try {
      // 1500 корзин по ширине: карта редко шире, при сужении отметки
      // сливаются при отрисовке
      const [t, files] = await Promise.all([
        api.getTimeline(id, 1500, signal, codes),
        api.countIssues(id, { stream: [-1] }, signal),
      ]);
      if (signal.aborted) return;
      this.marks = t.marks;
      this.mapTotal = t.total;
      this.fileEvents = files;
    } catch (e) {
      if (!signal.aborted)
        this.toast("Карта событий не загрузилась: " + (e instanceof Error ? e.message : e));
    }
  }

  /** После завершения анализа из модального окна или истории. */
  async finished(s: AnalysisSummary): Promise<void> {
    await this.refreshList();
    if (this.route.id === s.id) await this.open(s.id);
  }
}

export function applyTheme(t: Theme): void {
  const el = document.documentElement;
  if (t === "auto") delete el.dataset.theme;
  else el.dataset.theme = t;
}

export const app = new App();
