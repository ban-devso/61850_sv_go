<script lang="ts">
  // Сравнение двух потоков [06, «Сравнение потоков compare»]: основной и
  // резервный MU или LAN A / LAN B одного MU. Отсчёты выравниваются по
  // smpCnt; графики a, b (waveform) и разности b − a, статистика пар и
  // задержки кадра b относительно a.
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { assignments } from "../lib/assign.svelte";
  import { channelColorVar, channelViews, type ChannelView } from "../lib/channels";
  import { fmtMag } from "../lib/phasor";
  import { rowOrder, sourceLabel } from "../lib/streams";
  import { fmtD, fmtN, formatDuration } from "../lib/time";
  import type { CompareResponse, Stream, WaveformResponse, WaveSeries } from "../lib/types";
  import WaveChart, { type Line } from "./WaveChart.svelte";

  let {
    stream,
    win,
    onwin,
  }: {
    stream: Stream;
    win: [number, number];
    onwin: (w: [number, number]) => void;
  } = $props();

  const o = $derived(app.osc);
  const options = $derived(rowOrder(app.streams));
  const optLabel = (s: Stream) => `${s.svid} · ${sourceLabel(s.source, app.files)}`;

  /** Пара по умолчанию: тот же MU в другой LAN, иначе другой поток. */
  function pairOf(a: Stream): number | null {
    const same = app.streams.filter(
      (s) => s.svid === a.svid && s.src === a.src && s.index !== a.index && s.source.file >= 0,
    );
    const other = same.find((s) => s.source.file !== a.source.file) ?? same[0];
    if (other) return other.index;
    return options.find((s) => s.index !== a.index && s.rate === a.rate)?.index ?? null;
  }

  const bIdx = $derived(
    o.compareB !== null && o.compareB !== stream.index ? o.compareB : pairOf(stream),
  );
  const sb = $derived(bIdx === null ? null : (app.streams.find((s) => s.index === bIdx) ?? null));

  let width = $state(0);
  const px = $derived(Math.max(200, Math.round(width - 64)));
  let cmp = $state.raw<CompareResponse | null>(null);
  let wa = $state.raw<WaveformResponse | null>(null);
  let wb = $state.raw<WaveformResponse | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(false);

  $effect(() => {
    const id = app.summary?.id;
    const [from, to] = win;
    const a = stream.index;
    const b = bIdx;
    const p = px;
    if (!id || b === null || !width) return;
    const ctl = new AbortController();
    loading = true;
    error = null;
    Promise.all([
      api.getCompare(id, a, b, from, to, p, ctl.signal),
      api.getWaveform(id, a, from, to, p, ctl.signal),
      api.getWaveform(id, b, from, to, p, ctl.signal),
    ])
      .then(([c, x, y]) => {
        cmp = c;
        wa = x;
        wb = y;
      })
      .catch((e) => {
        if (ctl.signal.aborted) return;
        error = e instanceof Error ? e.message : String(e);
        cmp = null;
      })
      .finally(() => {
        if (!ctl.signal.aborted) loading = false;
      });
    return () => ctl.abort();
  });

  const rolesA = $derived(assignments.get(stream.svid, stream.src, cmp?.channels.length ?? 0));
  const views = $derived(cmp ? channelViews(cmp.channels, rolesA) : []);

  // Фильтр каналов графиков: вид (все токи / напряжения) или один канал
  let filter = $state("U");
  const picked = $derived.by<ChannelView[]>(() => {
    if (filter === "U" || filter === "I") {
      const vs = views.filter((v) => v.kind === filter);
      if (vs.length) return vs;
    }
    const one = views.filter((v) => String(v.index) === filter);
    return one.length ? one : views;
  });

  function linesOf(s: WaveSeries, vs: ChannelView[], suffix = ""): Line[] {
    return vs.map((v) => ({
      key: String(v.index),
      label: v.label + suffix,
      color: channelColorVar(v),
      dash: v.phase === "N",
      width: v.phase === "N" ? 1 : 1.5,
      min: s.min[v.index] ?? [],
      max: s.max[v.index] ?? [],
      fmt: (q: number) => fmtD(q, Math.abs(q) >= 100 ? 1 : 3),
    }));
  }

  const unit = $derived(
    cmp?.scaled
      ? picked.every((v) => v.kind === "I")
        ? "А"
        : picked.every((v) => v.kind === "U")
          ? "В"
          : "А, В"
      : "raw",
  );
  const fmtAxis = (v: number) => fmtN(Math.round(v * 1000) / 1000);
  const pct = (a: number | null, b: number | null) =>
    a == null || b == null || !b ? "—" : fmtD((100 * a) / b, 2) + " %";
</script>

<div class="ctl">
  <label>
    a
    <select
      value={String(stream.index)}
      onchange={(e) => app.openOsc(Number(e.currentTarget.value), win)}
    >
      {#each options as s (s.index)}<option value={String(s.index)}>{optLabel(s)}</option>{/each}
    </select>
  </label>
  <label>
    b
    <select
      value={bIdx === null ? "" : String(bIdx)}
      onchange={(e) => (o.compareB = Number(e.currentTarget.value))}
    >
      {#each options.filter((s) => s.index !== stream.index) as s (s.index)}
        <option value={String(s.index)}
          >{optLabel(s)}{s.svid === stream.svid && s.src === stream.src
            ? " — тот же MU"
            : ""}</option
        >
      {/each}
    </select>
  </label>
  <label>
    Каналы
    <select bind:value={filter}>
      {#if views.some((v) => v.kind === "U")}<option value="U">все напряжения</option>{/if}
      {#if views.some((v) => v.kind === "I")}<option value="I">все токи</option>{/if}
      {#each views as v (v.index)}<option value={String(v.index)}>{v.label}</option>{/each}
    </select>
  </label>
</div>

{#if cmp?.warnings.length}
  <div class="warnbox" role="alert">
    {#each cmp.warnings as w, i (i)}<div>⚠ {w}</div>{/each}
  </div>
{/if}

<div class="cmp-grid">
  <div class="panel">
    <div class="panel-b" bind:clientWidth={width}>
      {#if bIdx === null}
        <div class="empty">Нет второго потока с той же частотой</div>
      {:else if error}
        <div class="error-box" role="alert">Сравнение не выполнено: {error}</div>
      {:else if !cmp || !wa || !wb}
        <div class="empty" aria-busy="true">Загрузка…</div>
      {:else}
        <WaveChart
          title={`a · ${optLabel(stream)}`}
          {unit}
          x={wa.x}
          lines={linesOf(wa, picked)}
          band={wa.bucket_ns > 0}
          range={win}
          height={150}
          showX={false}
          onselect={onwin}
          {fmtAxis}
        />
        <WaveChart
          title={`b · ${sb ? optLabel(sb) : bIdx}`}
          {unit}
          x={wb.x}
          lines={linesOf(wb, picked)}
          band={wb.bucket_ns > 0}
          range={win}
          height={150}
          showX={false}
          onselect={onwin}
          {fmtAxis}
        />
        <WaveChart
          title="Разность b − a · пары по smpCnt"
          {unit}
          x={cmp.x}
          lines={linesOf(cmp, picked, " b−a")}
          band={cmp.bucket_ns > 0}
          range={win}
          height={170}
          empty="Нет пар отсчётов"
          onselect={onwin}
          {fmtAxis}
        />
        <p class="hint">
          {loading
            ? "Загрузка…"
            : cmp.bucket_ns
              ? `min…max на ${formatDuration(cmp.bucket_ns)}`
              : "отсчёты поштучно"}
          · x — время отсчёта a по метке кадра
        </p>
      {/if}
    </div>
  </div>
  <div class="panel side">
    <div class="panel-h"><h2>Статистика</h2></div>
    <div class="panel-b">
      {#if cmp}
        <dl class="kv" data-compare>
          <dt>Пары</dt>
          <dd class="mono" data-pairs>{fmtN(cmp.pairs)}</dd>
          <dt>Только a · только b</dt>
          <dd class="mono">{fmtN(cmp.only_a)} · {fmtN(cmp.only_b)}</dd>
          <dt>Без пары</dt>
          <dd class="mono">{cmp.unpaired == null ? "—" : fmtD(cmp.unpaired * 100, 2) + " %"}</dd>
          <dt>Задержка b к a</dt>
          <dd class="mono" data-delay={cmp.delay_us.mean ?? ""}>
            {#if cmp.delay_us.n}
              {fmtD(cmp.delay_us.mean ?? 0, 1)} ± {fmtD(cmp.delay_us.std ?? 0, 1)} мкс
            {:else}—{/if}
          </dd>
          <dt>мин … макс</dt>
          <dd class="mono">
            {#if cmp.delay_us.n}{fmtD(cmp.delay_us.min ?? 0, 1)} … {fmtD(cmp.delay_us.max ?? 0, 1)} мкс{:else}—{/if}
          </dd>
          <dt>Единицы</dt>
          <dd>{cmp.scaled ? "А, В (9-2LE)" : "raw"}</dd>
        </dl>
        {#if cmp.scale_note}<p class="note">{cmp.scale_note}</p>{/if}
        <table class="ch">
          <thead>
            <tr>
              <th>Канал</th>
              <th class="num">max |b−a|</th>
              <th class="num">RMS b−a</th>
              <th class="num" title="RMS разности к RMS канала a">к RMS a</th>
            </tr>
          </thead>
          <tbody>
            {#each views as v (v.index)}
              {@const d = cmp.diff[v.index]}
              <tr data-ch={v.label} data-maxabs={d?.max_abs ?? ""}>
                <td>
                  <span class="sw" style:background={`var(--${channelColorVar(v)})`}></span>
                  <span class="mono">{v.label}</span>
                </td>
                <td class="num mono">{fmtMag(d?.max_abs, v.unit)}</td>
                <td class="num mono">{fmtMag(d?.rms, v.unit)}</td>
                <td class="num mono">{pct(d?.rms ?? null, d?.rms_a ?? null)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </div>
</div>

<style>
  .ctl {
    display: flex;
    flex-wrap: wrap;
    gap: 8px 14px;
    align-items: center;
  }
  .ctl label {
    display: inline-flex;
    gap: 6px;
    align-items: center;
    font-size: 12.5px;
    color: var(--muted);
  }
  select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 4px 6px;
    font-family: var(--mono);
    font-size: 12.5px;
    max-width: 340px;
  }
  .warnbox {
    border: 1px solid color-mix(in srgb, var(--warn) 55%, transparent);
    background: color-mix(in srgb, var(--warn) 12%, transparent);
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 13px;
  }
  .cmp-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 340px;
    gap: 16px;
    align-items: start;
  }
  .side {
    min-width: 0;
  }
  dl.kv {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    gap: 6px 12px;
    margin: 0;
    font-size: 13px;
  }
  dl.kv dt {
    color: var(--muted);
  }
  dl.kv dd {
    margin: 0;
    text-align: right;
  }
  .note {
    font-size: 12px;
    color: var(--muted);
  }
  table.ch {
    width: 100%;
    font-size: 12.5px;
    margin-top: 8px;
  }
  table.ch td,
  table.ch th {
    padding: 4px 6px;
  }
  .sw {
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 2px;
    margin-right: 5px;
    vertical-align: -1px;
  }
  .hint {
    font-size: 12px;
    color: var(--faint);
    margin: 8px 0 0;
  }
  @media (max-width: 1180px) {
    .cmp-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
