// Модель API [docs/06-web-api.md]; поля потоков и событий — как в JSON
// отчёта (internal/report, schema_version "1").

export type Severity = "E" | "W" | "I";
export type AnalysisState = "running" | "done" | "failed" | "canceled";
export type Stage = "reading" | "finishing" | "done";

export interface Progress {
  bytes: number;
  total_bytes: number;
  frames: number;
  stage: Stage;
  elapsed_ns: number;
}

export interface AnalysisListItem {
  id: string;
  name: string;
  files: string[];
  state: AnalysisState;
  created: string;
  progress: Progress;
}

export interface TimeZoneInfo {
  name: string;
  abbrev: string;
  offset: string;
}

export interface RunInfo {
  analyzed_at: string;
  analyzed_at_ts: number;
  duration_ns: number;
  timezone: TimeZoneInfo;
}

export interface FileInfo {
  index: number;
  name: string;
  path: string;
  size: number;
  frames: number;
  sv_frames: number;
  first: string;
  last: string;
  first_ts: number;
  last_ts: number;
  backwards: number;
  timing: { time_back: number; max_back_ns: number };
  capture: { clusters: number; losses: number; start_artifact: boolean };
}

export type SevCounts = Record<Severity, number>;

export interface ReportSummary {
  schema_version: string;
  tool: { name: string; version: string };
  run: RunInfo;
  files: FileInfo[];
  counts: Record<string, number>;
  counts_by_severity: SevCounts;
  overflow: boolean;
  streams_total: number;
  events_total: number;
}

export interface AnalysisSummary {
  id: string;
  name: string;
  state: AnalysisState;
  error?: string;
  progress: Progress;
  source: "upload" | "local";
  detail: boolean;
  report?: ReportSummary;
}

/** Источник: файл и LAN ("none", "A", "B", "other", "A+B"; file −1 — объединённый). */
export interface Source {
  file: number;
  lan: string;
}

export interface HistBin {
  lo_ns: number;
  hi_ns: number;
  n: number;
}

export interface PhaseSegment {
  start_frame: number;
  end_frame: number;
  start_ts: number;
  end_ts: number;
  samples: number;
  median_ns: number;
}

export interface LanMetrics {
  frames: number;
  seq_gaps: number;
  seq_lost: number;
  lsdu_bad: number;
}

export interface Stream {
  index: number;
  svid: string;
  src: string;
  src_vendor: string;
  dst: string;
  appid: string;
  vlan_id: number | null;
  vlan_priority: number | null;
  source: Source;
  frames: number;
  asdus: number;
  noasdu: number;
  rate: number;
  rate_by: string;
  rate_estimate: number;
  rate_mismatch: boolean;
  rate_flags: string[];
  max_smpcnt: number;
  first: string;
  last: string;
  first_ts: number;
  last_ts: number;
  start_delay_ns: number;
  end_early_ns: number;
  smpcnt0: {
    count: number;
    first: string;
    first_ts: number;
    last: string;
    last_ts: number;
    times_ns: number[] | null;
    truncated: boolean;
  };
  counter: {
    min_smpcnt: number;
    max_smpcnt: number;
    order_ok: boolean;
    gaps: number;
    backs: number;
    restarts: number;
    duplicates: number;
    out_of_range: number;
    noasdu_min: number;
    noasdu_max: number;
    noasdu_changes: number;
    tags: string;
    tags_varied: boolean;
    channels_min: number;
    channels_max: number;
    has_smprate: boolean;
    has_refrtm: boolean;
    has_gmidentity: boolean;
    format: { length_bad: number; field_size: number; noasdu_mismatch: number };
    confrev_first: number;
    confrev_last: number;
  };
  timing: {
    intervals: number;
    dt_min_ns: number;
    dt_max_ns: number;
    dt_p50_ns: number;
    dt_p99_ns: number;
    histogram: HistBin[] | null;
    jitter: number;
    pauses: number;
    pause_time_ns: number;
    whole_second_pauses: number;
    negative_dt: number;
  };
  sync: { first: number; last: number; changes: number; time_ns: number[] };
  prp: {
    rct: boolean;
    lans: string;
    a: LanMetrics;
    b: LanMetrics;
    wrong_lan: number;
    pairs: number;
    only_a: number;
    only_b: number;
    one_lan_share: number;
  };
  phase: {
    samples: number;
    median_ns: number;
    min_ns: number;
    max_ns: number;
    jumps: number;
    segments: PhaseSegment[] | null;
  };
  capture: { losses: number; start_artifact: boolean };
  events: SevCounts;
}

export interface StreamsResponse {
  timezone: TimeZoneInfo | string;
  streams: Stream[];
}

export interface EventItem {
  index: number;
  code: string;
  severity: Severity;
  message: string;
  /** Индекс потока; −1 — событие файла. */
  stream: number;
  svid?: string;
  src?: string;
  src_vendor?: string;
  source: Source;
  /** Файл и LAN кадра начала: номера кадров — в этом файле. */
  frame: Source;
  start: string;
  end: string;
  start_ts: number;
  end_ts: number;
  start_frame: number;
  end_frame: number;
  count: number;
  before: number;
  after: number;
  dt_ns: number;
  lost_by_cnt: number;
  lost_by_time: number;
  seconds: number;
  seq_gap: number;
  flags: string[];
  phase_before_ns: number | null;
  phase_after_ns: number | null;
}

export interface IssuesResponse {
  total: number;
  offset: number;
  limit: number;
  items: EventItem[];
}

export type IssueSort = "time" | "-time" | "sev" | "code" | "stream";

export interface IssueFilter {
  stream?: number[];
  code?: string[];
  sev?: Severity[];
  from?: number;
  to?: number;
  q?: string;
  sort?: IssueSort;
}

export type Metric = "dt" | "dev" | "state" | "phase";

export interface SeriesResponse {
  stream: number;
  metric: Metric;
  level_ns: number;
  from: number;
  to: number;
  x: number[];
  min?: (number | null)[];
  max?: (number | null)[];
  sync?: (number | null)[];
  lan_a?: (number | null)[];
  lan_b?: (number | null)[];
  frame?: number[];
}

/**
 * Отметка карты событий: событие или несколько событий потока одной
 * серьёзности в одной корзине карты. code пуст, index −1 — если событий
 * в отметке несколько.
 */
export interface TimelineMark {
  stream: number;
  sev: Severity;
  code: string;
  start_ts: number;
  end_ts: number;
  count: number;
  index: number;
}

/**
 * Предлагаемое расширение контракта: `GET …/timeline?px=N` — карта событий
 * без выгрузки самих событий. Время [from, to] делится на px корзин шириной
 * bucket_ns; rows — число событий потока в корзине по серьёзности (массив
 * длины px; отсутствует, если событий этой серьёзности нет; поток без
 * событий в rows не входит); long — события длиннее корзины, в rows не
 * считаются; перекрытые (с точностью до корзины) события потока одной
 * серьёзности слиты в один интервал с count > 1, code "" при разных кодах,
 * index −1. События файла (stream −1) в карту не входят, в total — входят.
 */
export interface TimelineResponse {
  from: number;
  to: number;
  bucket_ns: number;
  total: number;
  rows: { stream: number; E?: number[]; W?: number[]; I?: number[] }[];
  long: TimelineMark[];
}
