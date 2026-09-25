<script lang="ts" module>
  /** Линия графика: отсчёты (min == max) или полоса min…max корзин. */
  export interface Line {
    key: string;
    label: string;
    /** Имя CSS-переменной цвета (ph-a, ch-1, …). */
    color: string;
    dash?: boolean;
    width?: number;
    min: (number | null)[];
    max: (number | null)[];
    /** Подпись значения под курсором. */
    fmt: (v: number) => string;
  }
</script>

<script lang="ts">
  // График мгновенных значений / RMS / частоты на uPlot: общий курсор
  // (sync) у всех графиков окна, выделение мышью — новое окно (сервер
  // перечитывает участок), клик — момент для векторов. Разрывы (null)
  // рвут линию. Подписи и значения под курсором — в легенде над графиком
  // (кнопки: скрыть или показать линию).
  import { untrack } from "svelte";
  import uPlot from "uplot";
  import { app } from "../lib/state.svelte";
  import { alpha, MONO_FONT, tokens, type Tok } from "../lib/colors";
  import { tickLabel } from "../lib/ticks";
  import { formatClock } from "../lib/time";

  let {
    title,
    unit = "",
    x,
    lines,
    band = false,
    points = false,
    range,
    height = 200,
    sync = "sva-osc",
    marker = null,
    markerNs = 0,
    showX = true,
    empty = "",
    onselect,
    onpick,
    fmtAxis,
  }: {
    title: string;
    unit?: string;
    /** Метки точек, нс Unix. */
    x: number[];
    lines: Line[];
    /** Корзины min…max (bucket_ns > 0): полоса вместо линии. */
    band?: boolean;
    /** Точки без линии (частота по периодам). */
    points?: boolean;
    /** Видимый интервал, нс. */
    range: [number, number];
    height?: number;
    sync?: string;
    /** Момент векторов, нс: вертикальная линия и полоса окна ДПФ. */
    marker?: number | null;
    markerNs?: number;
    showX?: boolean;
    /** Текст вместо графика, если данных нет. */
    empty?: string;
    onselect?: (r: [number, number]) => void;
    onpick?: (ts: number) => void;
    fmtAxis?: (v: number) => string;
  } = $props();

  let el: HTMLDivElement;
  let u: uPlot | null = null;
  let hidden = $state<Record<string, boolean>>({});
  let cursorIdx = $state<number | null>(null);
  let cursorTs = $state<number | null>(null);
  let dragged = false;

  // Ось X — секунды от начала окна: метки в нс больше 2⁵³
  // Хуки uPlot читают только обычные переменные: после уничтожения
  // компонента чтение $derived и props дало бы устаревшие значения
  let base = 0;
  let end = 1;
  let mk: number | null = null;
  let mkNs = 0;
  let cb: {
    onselect?: (r: [number, number]) => void;
    onpick?: (ts: number) => void;
    fmtAxis?: (v: number) => string;
  } = {};
  const rel = (ts: number) => (ts - base) / 1e9;
  const abs = (v: number) => base + v * 1e9;

  function axisStyle(c: Tok) {
    return {
      stroke: c("muted"),
      grid: { stroke: c("grid"), width: 1 },
      ticks: { stroke: c("grid"), width: 1, size: 4 },
      font: `11px ${MONO_FONT}`,
    };
  }

  function drawMarker(p: uPlot) {
    const marker = mk;
    const markerNs = mkNs;
    if (marker == null) return;
    const c = tokens();
    const ctx = p.ctx;
    const { top, height: h, left, width } = p.bbox;
    const x0 = p.valToPos(rel(marker), "x", true);
    const x1 = p.valToPos(rel(marker + markerNs), "x", true);
    ctx.save();
    ctx.beginPath();
    ctx.rect(left, top, width, h);
    ctx.clip();
    if (markerNs > 0) {
      ctx.fillStyle = alpha(c("accent"), 0.1);
      ctx.fillRect(x0, top, Math.max(1, x1 - x0), h);
    }
    ctx.strokeStyle = c("accent");
    ctx.lineWidth = 1.5 * uPlot.pxRatio;
    ctx.beginPath();
    ctx.moveTo(Math.round(x0) + 0.5, top);
    ctx.lineTo(Math.round(x0) + 0.5, top + h);
    ctx.stroke();
    ctx.restore();
  }

  function seriesOf(c: Tok): uPlot.Series[] {
    const out: uPlot.Series[] = [{}];
    for (const l of lines) {
      const col = c(l.color) || c("accent");
      const s: uPlot.Series = {
        stroke: col,
        width: l.width ?? 1.5,
        dash: l.dash ? [5, 3] : undefined,
        spanGaps: false,
        show: !hidden[l.key],
        points: points ? { show: true, size: 5, fill: col, stroke: col } : { show: false },
        paths: points ? () => null : undefined,
      };
      out.push(s);
      if (band) out.push({ ...s, width: 1 });
    }
    return out;
  }

  function dataOf(): uPlot.AlignedData {
    const xs = x.map(rel);
    const d: (number | null)[][] = [];
    for (const l of lines) {
      if (band) d.push(l.min, l.max);
      else d.push(l.max);
    }
    return [xs, ...d] as uPlot.AlignedData;
  }

  function build() {
    base = range[0];
    end = range[1];
    u?.destroy();
    u = null;
    if (!el || !x.length) return;
    const c = tokens();
    const bands: uPlot.Band[] = band
      ? lines.map((l, i) => ({
          series: [2 + 2 * i, 1 + 2 * i] as [number, number],
          fill: alpha(c(l.color) || c("accent"), 0.3),
        }))
      : [];
    u = new uPlot(
      {
        width: Math.max(200, el.clientWidth),
        height,
        legend: { show: false },
        // Одинаковые поля у всех графиков окна: оси X совпадают по пикселям
        padding: [8, 36, 0, 0],
        cursor: {
          sync: { key: sync, setSeries: false },
          drag: { x: true, y: false, setScale: false },
          points: { show: false },
        },
        select: { show: true, left: 0, top: 0, width: 0, height: 0 },
        scales: {
          x: { time: false, range: () => [0, rel(end)] },
          y: {
            range: (_u, lo, hi) => {
              if (lo == null || hi == null || !Number.isFinite(lo) || !Number.isFinite(hi))
                return [-1, 1];
              if (lo === hi) return [lo - 1, hi + 1];
              const pad = (hi - lo) * 0.06;
              return [lo - pad, hi + pad];
            },
          },
        },
        axes: [
          {
            ...axisStyle(c),
            show: showX,
            size: showX ? 26 : 0,
            space: 110,
            values: (_u, splits, _ai, _fs, incr) =>
              splits.map((v) => tickLabel(abs(v), incr * 1e9, app.zone)),
          },
          {
            ...axisStyle(c),
            size: 64,
            values: (_u, v) =>
              v.map((q) => (q == null ? "" : cb.fmtAxis ? cb.fmtAxis(q) : String(q))),
          },
        ],
        series: seriesOf(c),
        bands,
        hooks: {
          draw: [drawMarker],
          setCursor: [
            (p) => {
              const i = p.cursor.idx;
              cursorIdx = i == null ? null : i;
              const left = p.cursor.left;
              cursorTs = left == null || left < 0 ? null : abs(p.posToVal(left, "x"));
            },
          ],
          setSelect: [
            (p) => {
              const w = p.select.width;
              if (w < 4) return;
              dragged = true;
              const a = abs(p.posToVal(p.select.left, "x"));
              const b = abs(p.posToVal(p.select.left + w, "x"));
              p.setSelect({ left: 0, top: 0, width: 0, height: 0 }, false);
              if (b - a > 1000) cb.onselect?.([a, b]);
            },
          ],
        },
      },
      dataOf(),
      el,
    );
    u.over.addEventListener("click", (e) => {
      if (dragged) {
        dragged = false;
        return;
      }
      if (!cb.onpick || !u) return;
      const r = u.over.getBoundingClientRect();
      cb.onpick(abs(u.posToVal(e.clientX - r.left, "x")));
    });
  }

  // Пересоздать при смене данных, вида (полоса/линия) и темы
  $effect(() => {
    void x;
    void lines;
    void band;
    void range;
    void app.themeTick;
    untrack(build);
  });

  $effect(() => () => {
    u?.destroy();
    u = null;
  });

  $effect(() => {
    cb = { onselect, onpick, fmtAxis };
  });

  // Момент векторов и пояс — только перерисовка
  $effect(() => {
    mk = marker;
    mkNs = markerNs;
    void app.zone;
    untrack(() => u?.redraw(false, true));
  });

  $effect(() => {
    let w = el.clientWidth;
    const ro = new ResizeObserver(() => {
      const nw = el.clientWidth;
      if (!nw || nw === w || !u) return;
      w = nw;
      u.setSize({ width: nw, height: u.height });
    });
    ro.observe(el);
    return () => ro.disconnect();
  });

  function toggle(k: string, i: number) {
    hidden = { ...hidden, [k]: !hidden[k] };
    if (!u) return;
    const show = !hidden[k];
    if (band) {
      u.setSeries(1 + 2 * i, { show });
      u.setSeries(2 + 2 * i, { show });
    } else u.setSeries(1 + i, { show });
  }

  function valueAt(l: Line): string {
    const i = cursorIdx;
    if (i == null) return "";
    const lo = l.min[i];
    const hi = l.max[i];
    if (lo == null || hi == null) return "—";
    return lo === hi || !band ? l.fmt(hi) : `${l.fmt(lo)}…${l.fmt(hi)}`;
  }
</script>

<div class="wc">
  <div class="head">
    <span class="t"
      >{title}{#if unit}<span class="u">{unit}</span>{/if}</span
    >
    <span class="lg" role="group" aria-label={"Линии графика «" + title + "»"}>
      {#each lines as l, i (l.key)}
        <button
          type="button"
          class="chipbtn"
          aria-pressed={!hidden[l.key]}
          title={hidden[l.key] ? "Показать линию" : "Скрыть линию"}
          onclick={() => toggle(l.key, i)}
        >
          <i class={l.dash ? "dash" : ""} style:--c={`var(--${l.color})`}></i>{l.label}
          {#if cursorIdx != null}<span class="v mono">{valueAt(l)}</span>{/if}
        </button>
      {/each}
      {#if cursorTs != null}<span class="ts mono">{formatClock(cursorTs, app.zone)}</span>{/if}
    </span>
  </div>
  {#if !x.length}
    <div class="none faint" style:height={height + "px"}>{empty || "Нет отсчётов в окне"}</div>
  {/if}
  <div class="chart" bind:this={el} hidden={!x.length}></div>
</div>

<style>
  .wc {
    min-width: 0;
  }
  .head {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 12px;
    align-items: baseline;
    justify-content: space-between;
    margin: 10px 0 4px;
  }
  .t {
    font-size: 12.5px;
    font-weight: 500;
  }
  .u {
    font-weight: 400;
    color: var(--muted);
    margin-left: 6px;
    font-size: 12px;
  }
  .lg {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    align-items: center;
  }
  .chipbtn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 12px;
    padding: 1px 8px;
    cursor: pointer;
    font-size: 12px;
  }
  .chipbtn[aria-pressed="false"] {
    opacity: 0.45;
  }
  .chipbtn i {
    width: 14px;
    height: 3px;
    border-radius: 2px;
    background: var(--c);
  }
  .chipbtn i.dash {
    background: repeating-linear-gradient(90deg, var(--c) 0 5px, transparent 5px 8px);
  }
  .v {
    font-size: 11.5px;
    color: var(--muted);
  }
  .ts {
    font-size: 11.5px;
    color: var(--faint);
    margin-left: 4px;
  }
  .chart {
    min-width: 0;
    min-height: 20px;
  }
  .none {
    display: grid;
    place-items: center;
    font-size: 13px;
    border: 1px dashed var(--line);
    border-radius: 8px;
  }
</style>
