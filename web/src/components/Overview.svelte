<script lang="ts">
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { fmtN, formatBytes, formatClock, formatDuration } from "../lib/time";
  import { worst } from "../lib/streams";
  import type { SevCounts } from "../lib/types";
  import Timeline from "./Timeline.svelte";
  import StreamTable from "./StreamTable.svelte";
  import RangeChip from "./RangeChip.svelte";

  const r = $derived(app.report!);

  // Счётчики по потокам: без интервала — из отчёта, с интервалом — по
  // отметкам карты (при неполной карте — приблизительно)
  const perStream = $derived.by(() => {
    const m = new Map<number, SevCounts>();
    const range = app.range;
    if (!range) {
      for (const s of app.streams) m.set(s.index, s.events);
      return m;
    }
    for (const s of app.streams) m.set(s.index, { E: 0, W: 0, I: 0 });
    for (const k of app.marks) {
      if (k.end_ts < range[0] || k.start_ts > range[1]) continue;
      const c = m.get(k.stream);
      if (c) c[k.sev] += k.count;
    }
    return m;
  });

  // Цифры по серьёзности в интервале — с сервера (фильтр issues, total)
  let inRange = $state<SevCounts | null>(null);
  $effect(() => {
    const range = app.range;
    const id = app.summary?.id;
    inRange = null;
    if (!range || !id) return;
    const ctl = new AbortController();
    Promise.all(
      (["E", "W", "I"] as const).map((sev) =>
        api
          .getIssues(id, { sev: [sev], from: range[0], to: range[1] }, 0, 1, ctl.signal)
          .then((x) => x.total),
      ),
    )
      .then(([E, W, I]) => (inRange = { E, W, I }))
      .catch(() => {});
    return () => ctl.abort();
  });

  const sev = $derived(app.range ? inRange : r.counts_by_severity);
  const bad = $derived(app.streams.filter((s) => worst(perStream.get(s.index)) === "E").length);
  const span = $derived(app.span);
  const size = $derived(r.files.reduce((a, f) => a + f.size, 0));
  const tzName = $derived(app.zone.kind === "iana" ? app.zone.name : app.zone.label);
  const note = $derived(app.range ? "в выбранном интервале" : "событий в отчёте");
</script>

<div class="kpis">
  <div class="kpi">
    <div class="l">Потоки</div>
    <div class="v">{fmtN(app.streams.length)}</div>
    <div class="s">{bad} с ошибками{app.range ? " в интервале" : ""}</div>
  </div>
  <div class="kpi err">
    <div class="l">Ошибки</div>
    <div class="v">{sev ? fmtN(sev.E) : "…"}</div>
    <div class="s">{note}</div>
  </div>
  <div class="kpi warn">
    <div class="l">Предупреждения</div>
    <div class="v">{sev ? fmtN(sev.W) : "…"}</div>
    <div class="s">{note}</div>
  </div>
  <div class="kpi">
    <div class="l">Информация</div>
    <div class="v">{sev ? fmtN(sev.I) : "…"}</div>
    <div class="s">{note}</div>
  </div>
  <div class="kpi">
    <div class="l">Длительность</div>
    <div class="v">{span ? formatDuration(span[1] - span[0]) : "—"}</div>
    <div class="s">
      {#if span}{formatClock(span[0], app.zone).slice(0, 8)} – {formatClock(
          span[1],
          app.zone,
        ).slice(0, 8)}{/if}
    </div>
  </div>
  <div class="kpi">
    <div class="l">Файлы</div>
    <div class="v">{r.files.length}</div>
    <div class="s" title={r.files.map((f) => f.name).join("\n")}>
      {formatBytes(size)} · {tzName}
    </div>
  </div>
</div>

<div class="panel">
  <div class="panel-h">
    <h2>Карта событий по времени захвата</h2>
    <RangeChip />
  </div>
  <div class="panel-b">
    {#if app.marksPartial}
      <p class="partial">
        На карте {fmtN(app.marks.length)} из {fmtN(app.marksTotal)} событий, сначала ошибки: сервер не
        отдаёт сводную карту (<code>/timeline</code>).
      </p>
    {/if}
    <Timeline {perStream} />
    <div class="legend-row" style="margin-top:10px">
      <span><i style="background:var(--err)"></i>ошибка</span>
      <span><i style="background:var(--warn)"></i>предупреждение</span>
      <span><i style="background:var(--info)"></i>информация</span>
      <span
        >Широкая заливка — длительное событие. Протяните мышью — отфильтровать интервал, клик по
        отметке — открыть поток.</span
      >
    </div>
  </div>
</div>

<div class="panel">
  <div class="panel-h">
    <h2>Потоки</h2>
    <p>Клик по строке — карточка потока</p>
  </div>
  <div class="panel-b" style="padding-inline:0;padding-bottom:4px">
    <StreamTable {perStream} />
  </div>
</div>

<style>
  .kpis {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 10px;
  }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 10px 12px;
    min-width: 0;
  }
  .l {
    font-size: 12px;
    color: var(--muted);
  }
  .v {
    font-size: 22px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    letter-spacing: -0.01em;
    margin-top: 2px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .s {
    font-size: 12px;
    color: var(--faint);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .kpi.err .v {
    color: var(--err);
  }
  .kpi.warn .v {
    color: var(--warn);
  }
  .partial {
    font-size: 12.5px;
    color: var(--warn);
    margin: 0 0 8px;
  }
  @media (max-width: 1180px) {
    .kpis {
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }
  }
  @media (max-width: 520px) {
    .kpis {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
