<script lang="ts">
  import { app } from "../lib/state.svelte";
  import { codeTitle } from "../lib/codes";
  import * as api from "../lib/api";
  import { fmtN, formatBytes, formatClock, formatDuration } from "../lib/time";
  import { worst } from "../lib/streams";
  import type { SevCounts } from "../lib/types";
  import Timeline from "./Timeline.svelte";
  import StreamTable from "./StreamTable.svelte";
  import RangeChip from "./RangeChip.svelte";

  const r = $derived(app.report!);

  // Счётчики в интервале карты — с сервера: timeline с одной корзиной на
  // интервал даёт точные числа по потокам и серьёзности
  let inRange = $state<api.RangeCounts | null>(null);
  $effect(() => {
    const range = app.range;
    const id = app.summary?.id;
    inRange = null;
    if (!range || !id) return;
    const ctl = new AbortController();
    api
      .rangeCounts(id, range[0], range[1], ctl.signal)
      .then((c) => (inRange = c))
      .catch(() => {});
    return () => ctl.abort();
  });

  // Счётчики по потокам: без интервала — из отчёта
  const perStream = $derived.by(() => {
    const m = new Map<number, SevCounts>();
    const zero: SevCounts = { E: 0, W: 0, I: 0 };
    for (const s of app.streams)
      m.set(s.index, app.range ? (inRange?.byStream.get(s.index) ?? zero) : s.events);
    return m;
  });

  const sev = $derived(app.range ? (inRange?.total ?? null) : r.counts_by_severity);
  const bad = $derived(app.streams.filter((s) => worst(perStream.get(s.index)) === "E").length);
  const span = $derived(app.span);
  const size = $derived(r.files.reduce((a, f) => a + f.size, 0));
  const tzName = $derived(app.zone.kind === "iana" ? app.zone.name : app.zone.label);
  const note = $derived(app.range ? "в выбранном интервале" : "событий в отчёте");
  const codes = $derived(Object.keys(r.counts ?? {}).sort());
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
    <span class="map-f">
      <select
        aria-label="Код события на карте"
        value={app.mapCode}
        onchange={(e) => app.setMapCode((e.target as HTMLSelectElement).value)}
      >
        <option value="">Все коды</option>
        {#each codes as c (c)}
          <option value={c}>{c} — {codeTitle(c)} ({fmtN(r.counts[c])})</option>
        {/each}
      </select>
      <RangeChip />
    </span>
  </div>
  <div class="panel-b">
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
  .map-f {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .map-f select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 7px;
    padding: 4px 8px;
    font-size: 12.5px;
    max-width: 320px;
  }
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
