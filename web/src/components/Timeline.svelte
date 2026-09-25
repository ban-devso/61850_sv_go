<script lang="ts">
  // Карта событий по времени захвата: строки — потоки, отметки — события
  // по серьёзности. Протянуть мышью — интервал фильтра, клик по отметке —
  // поток на месте события.
  import { app } from "../lib/state.svelte";
  import { alpha, MONO_FONT, tokens } from "../lib/colors";
  import { codeTitle, plural, SEV_CLASS, SEV_RANK, SEV_SHORT } from "../lib/codes";
  import { rowOrder, sourceLabel, worst } from "../lib/streams";
  import { timeTicks, tickLabel } from "../lib/ticks";
  import { fmtN, formatDuration, formatTs } from "../lib/time";
  import type { SevCounts, TimelineMark } from "../lib/types";

  let { perStream }: { perStream: Map<number, SevCounts> } = $props();

  let wrap: HTMLDivElement;
  let canvas: HTMLCanvasElement;
  let width = $state(0);
  let brush = $state<{ a: number; b: number } | null>(null);
  let hover = $state<TimelineMark | null>(null);
  let tip = $state<{ x: number; y: number } | null>(null);

  const rows = $derived(rowOrder(app.streams));
  // События файла (VLAN_PRIORITY, SVID_CONFLICT…) — отдельная строка снизу
  const fileRow = $derived(app.marks.some((m) => m.stream < 0));
  const nRows = $derived(rows.length + (fileRow ? 1 : 0));
  const RH = $derived(nRows > 16 ? 22 : 30);
  const AXIS = 22;
  const height = $derived(nRows * RH + AXIS);
  const rowOf = $derived(
    new Map([...rows.map((s, i) => [s.index, i] as const), [-1, rows.length] as const]),
  );
  const span = $derived(app.span);

  // Отметки по строкам (для поиска под курсором) и в порядке отрисовки:
  // длинные снизу, затем I → W → E, чтобы ошибки были сверху
  const byRow = $derived.by(() => {
    const out: TimelineMark[][] = Array.from({ length: nRows }, () => []);
    for (const m of app.marks) {
      const r = rowOf.get(m.stream);
      if (r !== undefined) out[r].push(m);
    }
    return out;
  });
  const drawOrder = $derived.by(() => {
    const a = app.marks.filter((m) => rowOf.has(m.stream) && (m.stream >= 0 || fileRow));
    a.sort(
      (x, y) =>
        SEV_RANK[y.sev] - SEV_RANK[x.sev] || y.end_ts - y.start_ts - (x.end_ts - x.start_ts),
    );
    return a;
  });

  function X(t: number): number {
    if (!span) return 0;
    return ((t - span[0]) / (span[1] - span[0])) * (width - 1);
  }
  function T(x: number): number {
    if (!span) return 0;
    const v = span[0] + (Math.max(0, Math.min(width - 1, x)) / (width - 1)) * (span[1] - span[0]);
    return v;
  }

  $effect(() => {
    const ro = new ResizeObserver(() => (width = wrap.clientWidth));
    ro.observe(wrap);
    width = wrap.clientWidth;
    return () => ro.disconnect();
  });

  function draw() {
    if (!canvas || !width || !span) return;
    const W = width;
    const H = height;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    canvas.style.width = W + "px";
    canvas.style.height = H + "px";
    const ctx = canvas.getContext("2d")!;
    const c = tokens();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const n = nRows;
    for (let i = 1; i < n; i += 2) {
      ctx.fillStyle = c("panel-2");
      ctx.fillRect(0, i * RH, W, RH);
    }
    // сетка и подписи времени
    const { step, ticks } = timeTicks(span[0], span[1], W, 110);
    ctx.font = `11px ${MONO_FONT}`;
    ctx.textAlign = "center";
    ctx.lineWidth = 1;
    for (const t of ticks) {
      const x = Math.round(X(t)) + 0.5;
      ctx.strokeStyle = c("grid");
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, n * RH);
      ctx.stroke();
      ctx.fillStyle = c("faint");
      ctx.fillText(tickLabel(t, step, app.zone), Math.min(W - 40, Math.max(40, x)), H - 6);
    }
    // отметки; точечные сливаются по пикселю: в пикселе строки рисуется
    // одна отметка самой высокой серьёзности
    const col = { E: c("err"), W: c("warn"), I: c("info") };
    const drawn = new Uint8Array(n * Math.ceil(W));
    const range = app.range;
    for (const m of drawOrder) {
      const r = rowOf.get(m.stream)!;
      const y = r * RH;
      const x0 = X(m.start_ts);
      const x1 = X(m.end_ts);
      const dim = range && (m.end_ts < range[0] || m.start_ts > range[1]);
      ctx.globalAlpha = dim ? 0.3 : 1;
      if (x1 - x0 > 6) {
        ctx.fillStyle = alpha(col[m.sev], 0.16);
        ctx.fillRect(x0, y + 3, x1 - x0, RH - 6);
        ctx.fillStyle = col[m.sev];
        ctx.fillRect(x0, y + RH - 6, x1 - x0, 3);
      } else {
        const px = Math.max(0, Math.min(Math.ceil(W) - 1, Math.round(x0)));
        const k = r * Math.ceil(W) + px;
        const lvl = 3 - SEV_RANK[m.sev]; // E=3, W=2, I=1
        if (drawn[k] >= lvl) continue;
        drawn[k] = lvl;
        const w = Math.max(3, x1 - x0);
        ctx.fillStyle = col[m.sev];
        ctx.fillRect(Math.round(x0 - 1), y + 5, w, RH - 12);
      }
    }
    ctx.globalAlpha = 1;
    if (hover) {
      const r = rowOf.get(hover.stream);
      if (r !== undefined) {
        const x0 = X(hover.start_ts);
        const x1 = X(hover.end_ts);
        ctx.strokeStyle = c("text");
        ctx.lineWidth = 1.5;
        ctx.strokeRect(Math.round(x0) - 2.5, r * RH + 3.5, Math.max(5, x1 - x0) + 4, RH - 7);
        ctx.lineWidth = 1;
      }
    }
    const sel = brush
      ? [Math.min(brush.a, brush.b), Math.max(brush.a, brush.b)]
      : range
        ? [X(range[0]), X(range[1])]
        : null;
    if (sel) {
      ctx.fillStyle = alpha(c("accent"), 0.14);
      ctx.fillRect(sel[0], 0, sel[1] - sel[0], n * RH);
      ctx.strokeStyle = c("accent");
      ctx.beginPath();
      ctx.moveTo(sel[0] + 0.5, 0);
      ctx.lineTo(sel[0] + 0.5, n * RH);
      ctx.moveTo(sel[1] - 0.5, 0);
      ctx.lineTo(sel[1] - 0.5, n * RH);
      ctx.stroke();
    }
  }

  let raf = 0;
  $effect(() => {
    // зависимости перерисовки
    void [width, height, drawOrder, brush, hover, app.range, app.zone, app.themeTick, span];
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(raf);
  });

  function hitTest(x: number, y: number): TimelineMark | null {
    const r = Math.floor(y / RH);
    const list = byRow[r];
    if (!list || !span) return null;
    const perPx = (span[1] - span[0]) / Math.max(1, width - 1);
    const t0 = T(x) - 4 * perPx;
    const t1 = T(x) + 4 * perPx;
    let best: TimelineMark | null = null;
    for (const m of list) {
      if (m.start_ts > t1 || Math.max(m.end_ts, m.start_ts + 3 * perPx) < t0) continue;
      if (
        !best ||
        SEV_RANK[m.sev] < SEV_RANK[best.sev] ||
        (SEV_RANK[m.sev] === SEV_RANK[best.sev] &&
          m.end_ts - m.start_ts < best.end_ts - best.start_ts)
      )
        best = m;
    }
    return best;
  }

  function pos(e: PointerEvent): { x: number; y: number } {
    const b = canvas.getBoundingClientRect();
    return { x: e.clientX - b.left, y: e.clientY - b.top };
  }

  function down(e: PointerEvent) {
    if (e.button !== 0) return;
    const p = pos(e);
    brush = { a: p.x, b: p.x };
    canvas.setPointerCapture(e.pointerId);
  }
  function move(e: PointerEvent) {
    const p = pos(e);
    if (brush) {
      brush = { a: brush.a, b: Math.max(0, Math.min(width, p.x)) };
      tip = null;
      return;
    }
    const h = hitTest(p.x, p.y);
    hover = h;
    tip = h ? p : null;
  }
  function up(e: PointerEvent) {
    if (!brush) return;
    const p = pos(e);
    const d = Math.abs(brush.b - brush.a);
    const a = Math.min(brush.a, brush.b);
    const b = Math.max(brush.a, brush.b);
    brush = null;
    if (d > 4) {
      app.range = [T(a), T(b)];
      return;
    }
    const h = hitTest(p.x, p.y);
    if (h) app.openEvent(h);
  }
  function leave() {
    if (!brush) {
      hover = null;
      tip = null;
    }
  }

  const tipLeft = $derived(
    tip ? (tip.x + 14 + 320 > width ? Math.max(0, tip.x - 334) : tip.x + 14) : 0,
  );
  const hoverStream = $derived(hover ? app.streams.find((s) => s.index === hover!.stream) : null);
</script>

<div class="tl" style:--rh={RH + "px"}>
  <div class="labels">
    {#each rows as s (s.index)}
      {@const w = worst(perStream.get(s.index))}
      <button
        type="button"
        title={`${s.svid} · ${s.src} · ${sourceLabel(s.source, app.files)}`}
        onclick={() => app.openStream(s.index)}
      >
        <span class={"dot " + (w ? SEV_CLASS[w] : "")}></span>
        <span class="sv">{s.svid}</span>
        <span class="src">{sourceLabel(s.source, app.files).replace("LAN ", "")}</span>
      </button>
    {/each}
    {#if fileRow}
      <button
        type="button"
        class="file-row"
        title="События файла без потока: VLAN_PRIORITY, SVID_CONFLICT, CAPTURE_TIME_BACK…"
        onclick={() => app.setTab("events")}
      >
        <span class="dot"></span>
        <span class="sv">события файла</span>
      </button>
    {/if}
  </div>
  <div class="cw" bind:this={wrap}>
    <p class="sr-only">
      Карта событий: {rows.length} потоков, {fmtN(app.marks.length)} отметок{app.mapCode
        ? `, код ${app.mapCode}`
        : ""}. Те же события с фильтрами — на вкладке «События».
    </p>
    <canvas
      bind:this={canvas}
      aria-hidden="true"
      onpointerdown={down}
      onpointermove={move}
      onpointerup={up}
      onpointerleave={leave}
      onpointercancel={() => (brush = null)}
    ></canvas>
    {#if hover && tip}
      <div class="tip" style:left={tipLeft + "px"} style:top={tip.y + 14 + "px"}>
        <div class="tip-h">
          <span class={"pill " + SEV_CLASS[hover.sev]}>{SEV_SHORT[hover.sev]}</span>
          <b
            >{hover.code
              ? codeTitle(hover.code)
              : `${fmtN(hover.count)} ${plural(hover.count, "событие", "события", "событий")}`}</b
          >
        </div>
        <div class="mono">
          {#if hover.stream < 0}событие файла{:else}{hoverStream?.svid ?? "—"}{#if hoverStream}
              · {sourceLabel(hoverStream.source, app.files)}{/if}{/if}
        </div>
        <div class="mono">
          {formatTs(hover.start_ts, app.zone)}{#if hover.end_ts > hover.start_ts}
            · {formatDuration(hover.end_ts - hover.start_ts)}{/if}
        </div>
        {#if hover.code && hover.count > 1}<div>{fmtN(hover.count)} событий в отметке</div>{/if}
        <div class="faint">
          {hover.stream < 0
            ? "Событие файла: подробности — на вкладке «События»"
            : "Клик — открыть поток на этом месте"}
        </div>
      </div>
    {/if}
  </div>
</div>
{#if app.mapCode && app.marks.length === 0}
  <p class="note faint">Событий с кодом {app.mapCode} нет.</p>
{/if}

<style>
  .tl {
    display: grid;
    grid-template-columns: 170px minmax(0, 1fr);
    gap: 0 10px;
  }
  .labels {
    display: flex;
    flex-direction: column;
  }
  .labels button {
    height: var(--rh);
    border: 0;
    background: none;
    text-align: left;
    padding: 0 4px;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 6px;
    border-radius: 5px;
    min-width: 0;
  }
  .labels button:hover {
    background: var(--panel-2);
  }
  .file-row .sv {
    font-family: var(--font);
    color: var(--muted);
    font-style: italic;
  }
  .sv {
    font-family: var(--mono);
    font-size: 12px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .src {
    font-size: 11px;
    color: var(--faint);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .cw {
    position: relative;
    min-width: 0;
  }
  canvas {
    display: block;
    cursor: crosshair;
    touch-action: none;
  }
  .tip {
    position: absolute;
    z-index: 5;
    pointer-events: none;
    background: var(--panel);
    border: 1px solid var(--line);
    box-shadow: var(--shadow);
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 12.5px;
    max-width: 320px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .tip-h {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .note {
    font-size: 12px;
    margin: 6px 0 0;
  }
  @media (max-width: 860px) {
    .tl {
      grid-template-columns: 110px minmax(0, 1fr);
    }
    .src {
      display: none;
    }
  }
</style>
