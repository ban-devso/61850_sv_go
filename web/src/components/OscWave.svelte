<script lang="ts">
  // Осциллограмма окна [06, «waveform», «rms»]: мгновенные значения токов и
  // напряжений на отдельных графиках, RMS по окну в период сети, частота по
  // переходам опорного канала через ноль; таблица окна справа.
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { assignments } from "../lib/assign.svelte";
  import {
    channelColorVar,
    channelViews,
    isStandard,
    refChannel,
    refForCount,
    type ChannelView,
    type Kind,
  } from "../lib/channels";
  import { fmtMag } from "../lib/phasor";
  import { qualityLevel, qualityText } from "../lib/codes";
  import { fmtD, fmtN, formatDuration } from "../lib/time";
  import { gaps, peak } from "../lib/wave";
  import type { RmsResponse, Stream, WaveformResponse, WaveSeries } from "../lib/types";
  import ChannelAssign from "./ChannelAssign.svelte";
  import WaveChart, { type Line } from "./WaveChart.svelte";

  let {
    stream,
    win,
    at,
    atNs,
    onwin,
    onpick,
  }: {
    stream: Stream;
    win: [number, number];
    at: number | null;
    atNs: number;
    onwin: (w: [number, number]) => void;
    onpick: (ts: number) => void;
  } = $props();

  let width = $state(0);
  let wf = $state.raw<WaveformResponse | null>(null);
  let rms = $state.raw<RmsResponse | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(false);

  const roles = $derived(wf ? assignments.get(stream.svid, stream.src, wf.channels.length) : null);
  const views = $derived(wf ? channelViews(wf.channels, roles) : []);
  // Опорный канал RMS (частоты) — до ответа: по числу каналов потока
  const nch = $derived(stream.counter.channels_max);
  const ref = $derived(refForCount(nch, assignments.get(stream.svid, stream.src, nch)));

  // px — ширина области графика (без оси Y)
  const px = $derived(Math.max(200, Math.round(width - 64)));

  $effect(() => {
    const id = app.summary?.id;
    const [from, to] = win;
    const p = px;
    const r = ref;
    const s = stream.index;
    if (!id || !width) return;
    const ctl = new AbortController();
    loading = true;
    error = null;
    Promise.all([
      api.getWaveform(id, s, from, to, p, ctl.signal),
      api.getRms(id, s, from, to, p, r, ctl.signal),
    ])
      .then(([w, rm]) => {
        wf = w;
        rms = rm;
      })
      .catch((e) => {
        if (ctl.signal.aborted) return;
        error = e instanceof Error ? e.message : String(e);
        wf = null;
        rms = null;
      })
      .finally(() => {
        if (!ctl.signal.aborted) loading = false;
      });
    return () => ctl.abort();
  });

  /** Делитель и подпись единицы группы: В → кВ при больших значениях. */
  function unitOf(kind: Kind, scaled: boolean, maxAbs: number): { k: number; label: string } {
    if (!scaled) return { k: 1, label: "raw" };
    if (kind === "U") return maxAbs >= 1000 ? { k: 1e3, label: "кВ" } : { k: 1, label: "В" };
    if (kind === "I") return maxAbs >= 1000 ? { k: 1e3, label: "кА" } : { k: 1, label: "А" };
    return { k: 1, label: "raw" };
  }

  function maxAbs(s: WaveSeries, vs: ChannelView[]): number {
    let m = 0;
    for (const v of vs) m = Math.max(m, peak(s.min[v.index] ?? [], s.max[v.index] ?? []) ?? 0);
    return m;
  }

  function fmtVal(v: number, k: number): string {
    const x = v / k;
    const a = Math.abs(x);
    return fmtD(x, a >= 1000 ? 0 : a >= 100 ? 1 : a >= 10 ? 2 : 3);
  }

  function linesOf(s: WaveSeries, vs: ChannelView[], k: number): Line[] {
    return vs.map((v) => ({
      key: String(v.index),
      label: v.label,
      color: channelColorVar(v),
      dash: v.phase === "N",
      width: v.phase === "N" ? 1 : 1.5,
      min:
        k === 1
          ? (s.min[v.index] ?? [])
          : (s.min[v.index] ?? []).map((q) => (q == null ? null : q / k)),
      max:
        k === 1
          ? (s.max[v.index] ?? [])
          : (s.max[v.index] ?? []).map((q) => (q == null ? null : q / k)),
      fmt: (q: number) => fmtVal(q, 1),
    }));
  }

  const KIND_TITLES: Record<Kind, string> = { I: "Токи", U: "Напряжения", "?": "Каналы" };

  interface Group {
    kind: Kind;
    unit: string;
    wave: Line[];
    rms: Line[];
  }

  const groups = $derived.by<Group[]>(() => {
    if (!wf) return [];
    const out: Group[] = [];
    for (const kind of ["I", "U", "?"] as Kind[]) {
      const vs = views.filter((v) => v.kind === kind);
      if (!vs.length) continue;
      const u = unitOf(kind, wf.scaled, maxAbs(wf, vs));
      out.push({
        kind,
        unit: u.label,
        wave: linesOf(wf, vs, u.k),
        rms: rms ? linesOf(rms, vs, u.k) : [],
      });
    }
    return out;
  });

  const freqLines = $derived.by<Line[]>(() => {
    const f = rms?.freq;
    if (!f) return [];
    return [
      {
        key: "f",
        label: "f",
        color: "accent",
        min: f.hz,
        max: f.hz,
        fmt: (v: number) => fmtD(v, 3) + " Гц",
      },
    ];
  });

  const refView = $derived(views.find((v) => v.index === (rms?.freq.ref ?? refChannel(views))));
  const gapCount = $derived(wf ? gaps(wf.max[views[0]?.index ?? 0] ?? []) : 0);
  const worstQ = $derived.by(() => {
    if (!wf) return null;
    let m = 0;
    for (const q of wf.quality) if (q) m |= q;
    return m;
  });

  const standard = $derived(wf ? isStandard(wf.channels) : true);
  const pickHint = "клик — момент для векторов, выделение мышью — новое окно";
</script>

{#if wf && wf.channels.length && !standard}
  <ChannelAssign
    svid={stream.svid}
    channels={wf.channels}
    roles={roles ?? wf.channels.map(() => "")}
    onchange={(r) => assignments.set(stream.svid, stream.src, r)}
  />
{/if}

<div class="osc-grid">
  <div class="panel">
    <div class="panel-b" bind:clientWidth={width}>
      {#if error}
        <div class="error-box" role="alert">Осциллограмма не загрузилась: {error}</div>
      {:else if !wf}
        <div class="empty" aria-busy="true">Загрузка отсчётов…</div>
      {:else if !wf.samples}
        <div class="empty" data-no-samples>
          В окне нет отсчётов потока: пауза, потеря или поток ещё не начался — сдвиньте окно.
        </div>
      {:else}
        {#each groups as g (g.kind)}
          <WaveChart
            title={KIND_TITLES[g.kind] + (wf.bucket_ns ? " · min…max" : "")}
            unit={g.unit}
            x={wf.x}
            lines={g.wave}
            band={wf.bucket_ns > 0}
            range={win}
            height={200}
            marker={at}
            markerNs={atNs}
            showX={true}
            onselect={onwin}
            {onpick}
            fmtAxis={(v) => fmtVal(v, 1)}
          />
        {/each}
        {#if rms}
          {#each groups as g (g.kind)}
            <WaveChart
              title={"RMS " +
                KIND_TITLES[g.kind].toLowerCase() +
                ` · окно ${rms.window} отсч. (период ${rms.grid} Гц)`}
              unit={g.unit}
              x={rms.x}
              lines={g.rms}
              band={rms.bucket_ns > 0}
              range={win}
              height={120}
              marker={at}
              markerNs={atNs}
              showX={false}
              onselect={onwin}
              {onpick}
              fmtAxis={(v) => fmtVal(v, 1)}
            />
          {/each}
          <WaveChart
            title={`Частота сети · по ${refView?.label ?? "каналу " + (rms.freq.ref + 1)}`}
            unit="Гц"
            x={rms.freq.x}
            lines={freqLines}
            points
            range={win}
            height={110}
            marker={at}
            markerNs={atNs}
            empty="Нет полных периодов: окно короче 2 периодов или сигнала нет"
            onselect={onwin}
            {onpick}
            fmtAxis={(v) => fmtD(v, 2)}
          />
        {/if}
        <p class="hint">
          {#if loading}Загрузка…{:else}
            {wf.bucket_ns
              ? `${fmtN(wf.x.length)} точек · min…max на ${formatDuration(wf.bucket_ns)}`
              : `${fmtN(wf.samples)} отсчётов поштучно`} · разрывы — пропуски линии · {pickHint}
          {/if}
        </p>
      {/if}
    </div>
  </div>

  <div class="panel side">
    <div class="panel-h">
      <h2>Окно</h2>
      {#if rms?.freq.mean != null}<p class="mono" data-freq>f ≈ {fmtD(rms.freq.mean, 3)} Гц</p>{/if}
    </div>
    <div class="panel-b">
      {#if wf}
        <dl class="kv">
          <dt>Отсчётов</dt>
          <dd class="mono">{fmtN(wf.samples)} · {fmtN(wf.rate)} Гц</dd>
          <dt>Разрывов</dt>
          <dd class={"mono" + (gapCount ? " cnt-warn" : "")}>{fmtN(gapCount)}</dd>
          <dt>quality</dt>
          <dd class="mono">
            {#if worstQ == null}—{:else if worstQ === 0}<span class="pill ok">good</span
              >{:else}<span class={"pill " + (qualityLevel(worstQ) === "invalid" ? "err" : "warn")}
                >{qualityText(worstQ)}</span
              >{/if}
          </dd>
          {#if rms}
            <dt>Частота</dt>
            <dd class="mono">
              {#if rms.freq.mean != null}
                {fmtD(rms.freq.mean, 3)} ({fmtD(rms.freq.min ?? 0, 2)}…{fmtD(rms.freq.max ?? 0, 2)})
                Гц
              {:else}—{/if}
              {#if rms.freq.rejected}<span class="faint">
                  · отброшено {rms.freq.rejected}</span
                >{/if}
            </dd>
          {/if}
          <dt>Единицы</dt>
          <dd>
            {#if wf.scaled}А, В <span class="pill warn" title={wf.scale_note}>9-2LE</span>{:else}raw
              (INT32){/if}
          </dd>
        </dl>
        {#if wf.scaled && wf.scale_note}
          <p class="note" data-scale-note>{wf.scale_note}</p>
        {:else if !wf.scaled}
          <p class="note">
            Масштаб 9-2LE — только при 8 каналах; здесь {wf.channels.length}: значения сырые.
          </p>
        {/if}
        <table class="ch">
          <thead>
            <tr><th>Канал</th><th class="num">RMS</th><th class="num">Пик</th></tr>
          </thead>
          <tbody>
            {#each views as v (v.index)}
              <tr>
                <td>
                  <span class="sw" style:background={`var(--${channelColorVar(v)})`}></span>
                  <span class="mono">{v.label}</span>
                </td>
                <td class="num mono">{fmtMag(rms?.mean[v.index], v.unit)}</td>
                <td class="num mono">
                  {fmtMag(peak(wf.min[v.index] ?? [], wf.max[v.index] ?? []), v.unit)}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </div>
</div>

<style>
  .osc-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 300px;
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
    margin: 8px 0;
  }
  table.ch {
    width: 100%;
    font-size: 12.5px;
    margin-top: 6px;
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
    .osc-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
