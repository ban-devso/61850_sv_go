// Модель API [docs/06-web-api.md]; поля потоков и событий — как в JSON
// отчёта (internal/report, schema_version "1").

export type Severity = "E" | "W" | "I";
export type AnalysisState = "running" | "done" | "failed" | "canceled";
/** queued — ждёт слота (одновременно не больше GOMAXPROCS анализов). */
export type Stage = "queued" | "reading" | "finishing" | "done";
export type AnalysisSource = "upload" | "local";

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
  source: AnalysisSource;
  state: AnalysisState;
  /** RFC 3339 в поясе анализа. */
  created: string;
  /** Метка создания, нс Unix. */
  created_ts: number;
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
  /** Роль файла по имени интерфейса. */
  role?: "lan_a" | "lan_b" | "lre" | "none";
}

export type SevCounts = Record<Severity, number>;

/** Имя и версия инструмента (GET /api/version, поле tool отчёта). */
export interface ToolVersion {
  name: string;
  version: string;
}

export interface ReportSummary {
  schema_version: string;
  tool: ToolVersion;
  run: RunInfo;
  files: FileInfo[];
  counts: Record<string, number>;
  counts_by_severity: SevCounts;
  overflow: boolean;
  streams_total: number;
  events_total: number;
}

/** GET /api/analyses/{id} и событие done SSE: элемент списка и итоги. */
export interface AnalysisSummary extends AnalysisListItem {
  error?: string;
  /** Детальный ряд (кадры поштучно) доступен — анализ с диска. */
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
    jitter_common?: number;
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
  /** Датасет, quality и HSR (P1). */
  dataset?: DatasetMetrics;
  /** Конфигурация и идентификация (P1). */
  identity?: IdentityMetrics;
}

/** Число ASDU по признакам quality: reserved, invalid, questionable, test… */
export type QualityCounts = Record<string, number>;

export interface QualityMetrics {
  /** ASDU с разобранным quality (у объединённого A+B — 0). */
  asdus: number;
  /** ASDU, где хотя бы у одного канала invalid или reserved. */
  invalid: number;
  questionable: number;
  attrs: QualityCounts;
  /** Только каналы, где признаки встречались. */
  channels: { channel: number; asdus: QualityCounts }[] | null;
  derived_channels: number[] | null;
  /** Событий QUALITY до агрегации. */
  changes: number;
}

export interface DatasetMetrics {
  size_changes: number;
  quality: QualityMetrics;
  hsr: { frames: number; lsdu_bad: number; lane_a?: number; lane_b?: number };
}

export interface IdentityMetrics {
  simulate_frames: number;
  confrev_changes: number;
  smpsynch_reserved: number;
  /** gmIdentity при smpSynch = 2. */
  gm_identities: string[] | null;
  gm_truncated: boolean;
}

export interface StreamsResponse {
  timezone: TimeZoneInfo;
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
  /** Канал seqData с 1 у QUALITY; 0 — событие не о канале. */
  channel?: number;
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
  /** state: признаки quality точки — битовая маска (Q_* в codes.ts), null — нет кадров. */
  quality?: (number | null)[];
  frame?: number[];
}

/**
 * Отметка карты событий: событие или несколько событий потока одной
 * серьёзности в одной корзине карты. code пуст, index −1 — если это
 * корзина (событий может быть несколько); long — длинное событие из
 * `long` ответа timeline.
 */
export interface TimelineMark {
  stream: number;
  sev: Severity;
  code: string;
  start_ts: number;
  end_ts: number;
  count: number;
  index: number;
  long?: boolean;
}

/** Длинное событие карты [06, «Карта событий»]. */
export interface TimelineLong {
  stream: number;
  /** Индекс первого события слитой группы. */
  index: number;
  code: string;
  /** Наибольшая серьёзность группы. */
  severity: Severity;
  start_ts: number;
  end_ts: number;
  /** Слитые перекрытые события одного потока и кода: count > 1. */
  count: number;
}

/**
 * `GET …/timeline?from=&to=&px=&sev=&code=` [06, «Карта событий»]: время
 * [from, to] делится на px корзин шириной bucket_ns; rows — по потокам
 * (по возрастанию, −1 — события файла) число событий, пересекающих корзину,
 * по серьёзности (ключ опущен, если все нули); длинные события в rows тоже
 * считаются. long — события длиннее корзины, по времени начала.
 */
export interface TimelineResponse {
  from: number;
  to: number;
  bucket_ns: number;
  total: number;
  rows: TimelineRow[];
  long: TimelineLong[];
}

export interface TimelineRow {
  stream: number;
  E?: number[];
  W?: number[];
  I?: number[];
}

// ── Этап 6 [06, «Этап 6»] ─────────────────────────────────────────────

/** Фаза канала по 9-2LE: A, B, C, N; "" — не известна (не 8 каналов). */
export type Phase = "A" | "B" | "C" | "N" | "";

/** Канал датасета; index — номер в seqData с 0. */
export interface WaveChannel {
  index: number;
  name: string;
  /** "A", "V" (масштаб 9-2LE) или "raw". */
  unit: string;
  phase: Phase;
}

/** Ряд значений каналов: отсчёты (bucket_ns 0) или корзины min/max. */
export interface WaveSeries {
  bucket_ns: number;
  x: number[];
  /** min[канал][точка]; null — разрыв или пустая корзина. */
  min: (number | null)[][];
  max: (number | null)[][];
}

export interface WaveformResponse extends WaveSeries {
  stream: number;
  data_stream: number;
  from: number;
  to: number;
  rate: number;
  no_asdu: number;
  scaled: boolean;
  scale_note?: string;
  channels: WaveChannel[];
  samples: number;
  quality: (number | null)[];
  smp_cnt?: (number | null)[];
  frame?: (number | null)[];
}

export interface FreqInfo {
  ref: number;
  x: number[];
  hz: (number | null)[];
  mean: number | null;
  min: number | null;
  max: number | null;
  rejected: number;
}

export interface RmsResponse extends WaveSeries {
  stream: number;
  data_stream: number;
  from: number;
  to: number;
  rate: number;
  grid: number;
  window: number;
  scaled: boolean;
  scale_note?: string;
  channels: WaveChannel[];
  /** Среднее RMS по полным окнам, по каналам. */
  mean: (number | null)[];
  freq: FreqInfo;
}

export type Basis = "smpcnt" | "frame";

export interface PhasorStream {
  stream: number;
  data_stream: number;
  sv_id: string;
  synced: boolean;
  phase_us: number | null;
  scaled: boolean;
  channels: WaveChannel[];
  samples: number;
  expected: number;
  mag: (number | null)[];
  angle: (number | null)[];
  raw_angle: (number | null)[];
  error?: string;
}

export interface PhasorsResponse {
  at: number;
  window_ns: number;
  grid: number;
  periods: number;
  basis: Basis;
  ref: { stream: number; channel: number };
  streams: PhasorStream[];
  warnings: string[];
}

export interface CompareStats {
  n: number;
  mean: number | null;
  std: number | null;
  min: number | null;
  max: number | null;
}

export interface CompareDiff {
  max_abs: number | null;
  rms: number | null;
  rms_a: number | null;
}

export interface CompareResponse extends WaveSeries {
  a: number;
  b: number;
  data_a: number;
  data_b: number;
  from: number;
  to: number;
  rate: number;
  scaled: boolean;
  scale_note?: string;
  channels: WaveChannel[];
  pairs: number;
  only_a: number;
  only_b: number;
  unpaired: number | null;
  delay_us: CompareStats;
  diff: CompareDiff[];
  warnings: string[];
}
