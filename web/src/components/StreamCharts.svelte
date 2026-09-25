<script lang="ts">
  // Графики потока (uPlot) с синхронным зумом по X: Δt (лог. шкала,
  // полоса min…max), отклонение smpCnt, полосы smpSynch и LAN A/B, фаза
  // smpCnt = 0. Ряды — GET …/series с px = ширина графика; после зума ряд
  // перезапрашивается с задержкой (debounce), если нужен более мелкий уровень.
  import { untrack } from "svelte";
  import uPlot from "uplot";
  import { app, type Range } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { alpha, MONO_FONT, tokens, type Tok } from "../lib/colors";
  import { SYNC_TITLES } from "../lib/codes";
  import { needsRefetch, type Loaded } from "../lib/series";
  import { nominalDtNs } from "../lib/streams";
  import { tickLabel } from "../lib/ticks";
  import { fmtD, fmtN, formatDuration, formatTs } from "../lib/time";
  import type { EventItem, SeriesResponse, Stream } from "../lib/types";

  let {
    stream,
    zoom,
    events,
    onzoom,
  }: {
    stream: Stream;
    zoom: Range | null;
    events: EventItem[];
    onzoom: (r: Range | null) => void;
  } = $props();

  let elDt: HTMLDivElement;
  let elDev: HTMLDivElement;
  let elState: HTMLDivElement;
  let elPhase: HTMLDivElement;

  let readout = $state(
    "Наведите курсор на график. Выделите участок мышью — увеличить, двойной клик — весь поток.",
  );
  let loading = $state(false);
  let error = $state<string | null>(null);
  let levelNs = $state<number | null>(null);
  let points = $state(0);

  // Ось X — секунды от начала потока: метки в нс больше 2⁵³ и в double
  // неточны, а uPlot считает в double
  let base = 0;
  const rel = (ts: number) => (ts - base) / 1e9;
  const abs = (x: number) => base + x * 1e9;

  let charts: uPlot[] = [];
  let applying = false;
  let loaded: Loaded | null = null;
  let requested: Range | null = null;
  let ctl: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let data: Record<string, SeriesResponse | null> = {
    dt: null,
    dev: null,
    state: null,
    phase: null,
  };

  // Детальный ряд (кадры поштучно) — только анализ с диска и поток одного
  // файла: у объединённого A+B сервер отдаёт пирамиду [06, «Ряды»]
  const detail = () => !!app.summary?.detail && stream.source.file >= 0;

  function full(): Range {
    return [stream.first_ts, Math.max(stream.last_ts, stream.first_ts + 1e6)];
  }

  function plotWidth(): number {
    return Math.max(200, (elDt?.clientWidth ?? 1000) - 58);
  }

  // Подпись лог. оси Δt: значение в мкс → «250», «10 мс», «1 с»
  function usLabel(v: number): string {
    if (v < 1000) return fmtN(v);
    if (v < 1e6) return `${fmtN(v / 1000)} мс`;
    return `${fmtN(v / 1e6)} с`;
  }

  // Деления оси отклонения smpCnt: крайние значения и 0, без сгущения у нуля.
  // Шкала — [min(−10, 1,2·min), max(10, 1,2·max)]: крайнее деление — ±10 или
  // экстремум данных
  function devSplits(u: uPlot): number[] {
    const min = u.scales.y.min ?? -10;
    const max = u.scales.y.max ?? 10;
    const out = [0];
    const lo = min < -12 ? Math.ceil(min / 1.2) : Math.ceil(min);
    const hi = max > 12 ? Math.floor(max / 1.2) : Math.floor(max);
    if (lo < 0) out.unshift(lo);
    if (hi > 0) out.push(hi);
    return out;
  }

  function axisStyle(c: Tok) {
    return {
      stroke: c("muted"),
      grid: { stroke: c("grid"), width: 1 },
      ticks: { stroke: c("grid"), width: 1, size: 4 },
      font: `11px ${MONO_FONT}`,
    };
  }

  function xAxis(c: Tok, show: boolean): uPlot.Axis {
    return {
      ...axisStyle(c),
      show,
      size: show ? 26 : 0,
      space: 110,
      values: (_u, splits, _ai, _fs, incr) =>
        splits.map((v) => tickLabel(abs(v), incr * 1e9, app.zone)),
    };
  }

  // Подсветка событий потока на всех графиках
  function shade(u: uPlot) {
    const c = tokens();
    const ctx = u.ctx;
    const { left, top, width, height } = u.bbox;
    const col = { E: c("err"), W: c("warn"), I: c("info") };
    const min = u.scales.x.min ?? 0;
    const max = u.scales.x.max ?? 0;
    ctx.save();
    ctx.beginPath();
    ctx.rect(left, top, width, height);
    ctx.clip();
    for (const e of events) {
      const a = rel(e.start_ts);
      const b = rel(e.end_ts);
      if (b < min || a > max) continue;
      const x0 = u.valToPos(a, "x", true);
      const x1 = u.valToPos(b, "x", true);
      ctx.fillStyle = alpha(col[e.severity], 0.14);
      ctx.fillRect(
        x0 - uPlot.pxRatio,
        top,
        Math.max(2 * uPlot.pxRatio, x1 - x0 + 2 * uPlot.pxRatio),
        height,
      );
    }
    ctx.restore();
  }

  function nominalLine(u: uPlot) {
    const nom = nominalDtNs(stream) / 1000;
    if (!nom) return;
    const c = tokens();
    const ctx = u.ctx;
    const { left, width } = u.bbox;
    const y = Math.round(u.valToPos(nom, "y", true)) + 0.5;
    ctx.save();
    ctx.strokeStyle = c("accent");
    ctx.lineWidth = uPlot.pxRatio;
    ctx.setLineDash([4 * uPlot.pxRatio, 3 * uPlot.pxRatio]);
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(left + width, y);
    ctx.stroke();
    ctx.restore();
  }

  function onSetScale(u: uPlot, key: string) {
    if (key !== "x" || applying) return;
    const { min, max } = u.scales.x;
    if (min == null || max == null) return;
    applying = true;
    for (const o of charts) if (o !== u) o.setScale("x", { min, max });
    applying = false;
    const r: Range = [abs(min), abs(max)];
    const f = full();
    onzoom(r[0] <= f[0] + 1e3 && r[1] >= f[1] - 1e3 ? null : r);
    clearTimeout(timer);
    timer = setTimeout(() => {
      if (needsRefetch(loaded, r[0], r[1], plotWidth(), detail())) load(r);
      else redrawAll();
    }, 200);
  }

  function reset() {
    clearTimeout(timer);
    onzoom(null);
    load(full());
  }

  function bisect(xs: number[], v: number): number {
    let lo = 0;
    let hi = xs.length - 1;
    if (hi < 0) return -1;
    while (lo < hi) {
      const m = (lo + hi + 1) >> 1;
      if (xs[m] <= v) lo = m;
      else hi = m - 1;
    }
    return lo;
  }

  function onCursor(u: uPlot) {
    const left = u.cursor.left;
    if (left == null || left < 0) return;
    const ts = abs(u.posToVal(left, "x"));
    const parts: string[] = [formatTs(ts, app.zone)];
    const at = (s: SeriesResponse | null) => (s && s.x.length ? bisect(s.x, ts) : -1);
    const dt = data.dt;
    const i = at(dt);
    if (dt && dt.x.length === 0) parts.push("нет кадров в окне");
    if (dt && i >= 0) {
      const lo = dt.min?.[i];
      const hi = dt.max?.[i];
      parts.push(
        lo == null || hi == null
          ? "нет кадров"
          : lo === hi
            ? `Δt ${fmtD(hi, 1)} мкс`
            : `Δt ${fmtD(lo, 1)}…${fmtD(hi, 1)} мкс`,
      );
      if (dt.frame?.[i] !== undefined) parts.push(`кадр № ${fmtN(dt.frame[i])}`);
    }
    const dev = data.dev;
    const j = at(dev);
    if (dev && j >= 0) {
      const lo = dev.min?.[j];
      const hi = dev.max?.[j];
      const f = (v: number) => (v > 0 ? "+" : "") + fmtN(v);
      if (lo != null && hi != null) parts.push(`smpCnt ${lo === hi ? f(hi) : f(lo) + "…" + f(hi)}`);
    }
    const st = data.state;
    const k = at(st);
    if (st && k >= 0) {
      const sy = st.sync?.[k];
      if (sy != null) parts.push(`smpSynch ${SYNC_TITLES[sy] ?? sy}`);
      const a = st.lan_a?.[k];
      const b = st.lan_b?.[k];
      if (a != null || b != null) parts.push(`LAN ${a ? "A" : "–"}${b ? "B" : "–"}`);
    }
    const ph = data.phase;
    const p = at(ph);
    const phv = ph && p >= 0 ? ph.max?.[p] : null;
    if (phv != null) parts.push(`φ ${fmtD(phv, 1)} мкс`);
    readout = parts.join(" · ");
  }

  function build() {
    for (const u of charts) u.destroy();
    charts = [];
    const c = tokens();
    base = stream.first_ts;
    const cursor: uPlot.Cursor = {
      sync: { key: "sva-stream" },
      drag: { x: true, y: false },
      points: { show: false },
      bind: {
        dblclick: () => () => {
          reset();
          return null;
        },
      },
    };
    const hooks = {
      setScale: [onSetScale],
      setCursor: [onCursor],
      drawClear: [shade],
    };
    const common = (height: number) => ({
      width: Math.max(200, elDt.clientWidth),
      height,
      cursor,
      legend: { show: false },
    });
    const empty = [[], [], []] as unknown as uPlot.AlignedData;

    charts.push(
      new uPlot(
        {
          ...common(170),
          scales: {
            x: { time: false },
            y: {
              distr: 3,
              log: 10,
              range: (_u, min, max) => {
                const lo = Math.max(0.1, Number.isFinite(min) ? min : 1);
                const hi = Math.max(lo * 10, Number.isFinite(max) ? max : 1000);
                return [
                  Math.pow(10, Math.floor(Math.log10(lo))),
                  Math.pow(10, Math.ceil(Math.log10(hi * 1.5))),
                ];
              },
            },
          },
          axes: [
            xAxis(c, false),
            {
              ...axisStyle(c),
              size: 64,
              values: (_u, v) => v.map((q) => (q == null ? "" : usLabel(q))),
            },
          ],
          series: [
            {},
            { stroke: alpha(c("accent"), 0.9), width: 1, spanGaps: false },
            { stroke: alpha(c("accent"), 0.9), width: 1, spanGaps: false },
          ],
          bands: [{ series: [2, 1], fill: alpha(c("accent"), 0.22) }],
          hooks: { ...hooks, draw: [nominalLine] },
        },
        empty,
        elDt,
      ),
    );
    charts.push(
      new uPlot(
        {
          ...common(110),
          scales: {
            x: { time: false },
            y: {
              distr: 4,
              asinh: 1,
              range: (_u, a, b) => [Math.min(-10, (a ?? 0) * 1.2), Math.max(10, (b ?? 0) * 1.2)],
            },
          },
          axes: [
            xAxis(c, false),
            {
              ...axisStyle(c),
              size: 64,
              splits: devSplits,
              // фильтр uPlot для asinh оставляет подписи только у 1, 2, 5 × 10ⁿ
              // (прочие — null, и подписи были бы «0»): показываем все деления
              filter: (_u, v) => v,
              values: (_u, v) => v.map((q) => (q == null ? "" : fmtN(Math.round(q)))),
            },
          ],
          series: [{}, { stroke: c("accent"), width: 1.25 }, { stroke: c("accent"), width: 1.25 }],
          bands: [{ series: [2, 1], fill: alpha(c("accent"), 0.3) }],
          hooks,
        },
        empty,
        elDev,
      ),
    );
    const step = uPlot.paths.stepped!({ align: 1 });
    const band = (col: string, to: number): uPlot.Series => ({
      stroke: col,
      fill: alpha(col, 0.55),
      width: 1,
      fillTo: to,
      paths: step,
      spanGaps: false,
    });
    const prp = stream.prp.rct;
    const labels = prp ? ["LAN B", "LAN A", "smpSynch"] : ["", "Кадры", "smpSynch"];
    charts.push(
      new uPlot(
        {
          ...common(96),
          scales: { x: { time: false }, y: { range: [0, 3] } },
          axes: [
            xAxis(c, false),
            {
              ...axisStyle(c),
              size: 64,
              grid: { show: false },
              ticks: { show: false },
              splits: () => [0.5, 1.5, 2.5],
              values: () => labels,
            },
          ],
          series: [
            {},
            band(c("err"), 2.18), // smpSynch 0
            band(c("warn"), 2.18), // 1 — local
            band(c("ok"), 2.18), // 2 — global
            band(c("info"), 2.18), // прочие
            band(c("accent"), 1.18),
            band(c("accent"), 0.18),
          ],
          hooks,
        },
        [[], [], [], [], [], [], []] as unknown as uPlot.AlignedData,
        elState,
      ),
    );
    charts.push(
      new uPlot(
        {
          ...common(130),
          scales: {
            x: { time: false },
            y: {
              range: (_u, a, b) => [Math.min(a ?? 0, b ?? 0) - 20, Math.max(a ?? 0, b ?? 0) + 20],
            },
          },
          axes: [
            xAxis(c, true),
            {
              ...axisStyle(c),
              size: 64,
              values: (_u, v) => v.map((q) => fmtD(q, Number.isInteger(q) ? 0 : 1)),
            },
          ],
          series: [
            {},
            {
              stroke: c("accent"),
              width: 0,
              paths: () => null,
              points: { show: true, size: 5, fill: c("accent"), stroke: c("accent") },
            },
            {
              stroke: c("accent"),
              width: 0,
              paths: () => null,
              points: { show: true, size: 5, fill: c("accent"), stroke: c("accent") },
            },
          ],
          hooks,
        },
        empty,
        elPhase,
      ),
    );
  }

  function redrawAll() {
    for (const u of charts) u.redraw(false, false);
  }

  const xs = (s: SeriesResponse) => s.x.map(rel);
  const n = (a: (number | null)[] | undefined, len: number) => a ?? new Array(len).fill(null);

  async function load(r: Range) {
    requested = r;
    ctl?.abort();
    const my = new AbortController();
    ctl = my;
    const id = app.summary!.id;
    const px = plotWidth();
    loading = true;
    error = null;
    // Корзина пирамиды шире видимого края: запрашиваем с полями, чтобы
    // крайние точки не обрезались
    try {
      const [dt, dev, st, ph] = await Promise.all(
        (["dt", "dev", "state", "phase"] as const).map((m) =>
          api.getSeries(id, stream.index, m, r[0], r[1], px, my.signal),
        ),
      );
      if (my.signal.aborted) return;
      data = { dt, dev, state: st, phase: ph };
      loaded = { from: r[0], to: r[1], level_ns: dt.level_ns };
      levelNs = dt.level_ns;
      points = dt.x.length;
      applying = true;
      const L = dt.x.length;
      // log-шкала: нули и отрицательные — вне шкалы
      const pos = (a: (number | null)[] | undefined) =>
        n(a, L).map((v) => (v == null ? null : Math.max(0.1, v)));
      charts[0].setData([xs(dt), pos(dt.min), pos(dt.max)] as uPlot.AlignedData, false);
      charts[1].setData(
        [xs(dev), n(dev.min, dev.x.length), n(dev.max, dev.x.length)] as uPlot.AlignedData,
        false,
      );
      const S = st.x.length;
      const sync = n(st.sync, S);
      const lane = (a: (number | null)[] | undefined, y: number) =>
        n(a, S).map((v) => (v ? y : null));
      const present = lane(
        sync.map((v) => (v == null ? null : 1)),
        1.82,
      );
      const lanA = st.lan_a && st.lan_a.some((v) => v != null) ? lane(st.lan_a, 1.82) : present;
      const lanB =
        st.lan_b && st.lan_b.some((v) => v != null)
          ? lane(st.lan_b, 0.82)
          : new Array(S).fill(null);
      charts[2].setData(
        [
          st.x.map(rel),
          sync.map((v) => (v === 0 ? 2.82 : null)),
          sync.map((v) => (v === 1 ? 2.82 : null)),
          sync.map((v) => (v === 2 ? 2.82 : null)),
          sync.map((v) => (v != null && v > 2 ? 2.82 : null)),
          lanA,
          lanB,
        ] as uPlot.AlignedData,
        false,
      );
      charts[3].setData(
        [xs(ph), n(ph.min, ph.x.length), n(ph.max, ph.x.length)] as uPlot.AlignedData,
        false,
      );
      // Шкала Y у uPlot пересчитывается по данным видимого интервала X
      for (const u of charts) u.setScale("x", { min: rel(r[0]), max: rel(r[1]) });
      applying = false;
    } catch (e) {
      if (!my.signal.aborted) error = e instanceof Error ? e.message : String(e);
    } finally {
      applying = false;
      if (ctl === my) loading = false;
    }
  }

  // Пересоздать графики при смене потока или темы
  $effect(() => {
    void stream.index;
    void app.themeTick;
    untrack(() => {
      build();
      loaded = null;
      load(zoom ?? full());
    });
    return () => {
      ctl?.abort();
      clearTimeout(timer);
      for (const u of charts) u.destroy();
      charts = [];
    };
  });

  // Зум извне: «открыть на месте события», смена маршрута
  $effect(() => {
    const z = zoom ?? full();
    untrack(() => {
      const u = charts[0];
      if (!u) return;
      const near = (a: Range) => Math.abs(a[0] - z[0]) < 1e3 && Math.abs(a[1] - z[1]) < 1e3;
      if (requested && near(requested)) return;
      const min = u.scales.x.min;
      const max = u.scales.x.max;
      if (min != null && max != null && near([abs(min), abs(max)])) return;
      load(z);
    });
  });

  // Смена пояса: перерисовать подписи оси
  $effect(() => {
    void app.zone;
    untrack(() => {
      for (const u of charts) u.redraw(false, true);
    });
  });

  // Ширина: подогнать графики и при расширении догрузить точки
  $effect(() => {
    let w = elDt.clientWidth;
    const ro = new ResizeObserver(() => {
      const nw = elDt.clientWidth;
      if (!nw || nw === w) return;
      w = nw;
      for (const u of charts) u.setSize({ width: nw, height: u.height });
      clearTimeout(timer);
      timer = setTimeout(() => {
        const u = charts[0];
        if (!u || u.scales.x.min == null || u.scales.x.max == null) return;
        const r: Range = [abs(u.scales.x.min), abs(u.scales.x.max)];
        if (needsRefetch(loaded, r[0], r[1], plotWidth(), detail())) load(r);
      }, 250);
    });
    ro.observe(elDt);
    return () => ro.disconnect();
  });

  // События потока пришли позже графиков — перерисовать подсветку
  $effect(() => {
    void events;
    untrack(redrawAll);
  });

  const levelText = $derived(
    levelNs === null
      ? ""
      : levelNs === 0
        ? `кадры поштучно (${fmtN(points)})`
        : `${fmtN(points)} точек · min…max на ${formatDuration(levelNs)}`,
  );
</script>

<div class="readout" aria-live="off">{readout}</div>
<div class="chart-t">
  Интервал между кадрами Δt <span
    >мкс, лог. шкала · полоса = min…max на точку · пунктир — номинал</span
  >
</div>
<div class="chart" bind:this={elDt}></div>
<div class="chart-t">
  Отклонение smpCnt от ожидаемого <span>отсчёты: + пропуск, − повтор или шаг назад</span>
</div>
<div class="chart" bind:this={elDev}></div>
<div class="chart-t">
  Состояние <span
    >smpSynch (зелёный — Global, жёлтый — Local, красный — нет) и кадры по сетям PRP</span
  >
</div>
<div class="chart" bind:this={elState}></div>
<div class="chart-t">Момент smpCnt = 0 относительно начала секунды φ <span>мкс</span></div>
<div class="chart" bind:this={elPhase}></div>
<p class="hint">
  {#if error}<span class="err">Ряды не загрузились: {error}</span>
  {:else if loading}Загрузка рядов…
  {:else}{levelText}{#if levelNs !== 0 && app.summary?.source === "upload"}
      · для загруженного файла детальнее 1 мс не бывает{:else if levelNs !== 0 && stream.source.file < 0}
      · у объединённого потока A+B детальнее 1 мс не бывает{/if}{/if}
</p>

<style>
  .readout {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
    min-height: 18px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .chart-t {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    align-items: baseline;
    font-size: 12.5px;
    font-weight: 500;
    margin: 10px 0 2px;
  }
  .chart-t span {
    font-weight: 400;
    color: var(--muted);
    font-size: 12px;
    text-align: right;
  }
  .chart {
    min-width: 0;
    min-height: 20px;
  }
  .hint {
    font-size: 12px;
    color: var(--faint);
    margin: 8px 0 0;
  }
  .err {
    color: var(--err);
  }
</style>
