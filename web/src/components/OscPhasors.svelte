<script lang="ts">
  // Векторная диаграмма [06, «Векторы phasors»]: основная гармоника по ДПФ
  // в момент at на periods периодов сети, несколько потоков на одной
  // диаграмме, углы относительно опорного канала. Длины — токи и напряжения
  // на отдельных шкалах (общая шкала потоков или своя у каждого потока);
  // каналы с амплитудой < 1 % от наибольшей в своей группе — без угла.
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { assignments } from "../lib/assign.svelte";
  import { channelColorVar, refForCount } from "../lib/channels";
  import {
    buildVectors,
    fmtAngle,
    fmtMag,
    NEGLIGIBLE,
    polar,
    refStreamDiff,
    scaleOf,
    vectorLabel,
    type Norm,
    type Vector,
  } from "../lib/phasor";
  import { rowOrder, sourceLabel } from "../lib/streams";
  import { fmtD, fmtN, formatClock, formatTs } from "../lib/time";
  import { PHASOR_MAX_STREAMS } from "../lib/wave";
  import type { Basis, PhasorsResponse, PhasorStream, Stream } from "../lib/types";

  let {
    stream,
    win,
  }: {
    stream: Stream;
    win: [number, number];
  } = $props();

  const o = $derived(app.osc);
  const grid = 50;
  const periodNs = 1e9 / grid;

  const selected = $derived(o.phasorStreams.length ? o.phasorStreams : [stream.index]);
  const streamBy = (i: number) => app.streams.find((s) => s.index === i);

  const windowNs = $derived(o.periods * periodNs);
  // Момент в окне осциллограммы: [начало, конец − окно ДПФ]
  const atLo = $derived(win[0]);
  const atHi = $derived(Math.max(win[0], win[1] - windowNs));
  const at = $derived(Math.min(atHi, Math.max(atLo, o.at ?? win[0])));

  function defaultRef(first: number): { stream: number; channel: number } {
    const s = streamBy(first);
    const n = s?.counter.channels_max ?? 8;
    const c = n === 8 ? 4 : (refForCount(n, s ? assignments.get(s.svid, s.src, n) : null) ?? 0);
    return { stream: first, channel: c };
  }
  const ref = $derived(o.ref && selected.includes(o.ref.stream) ? o.ref : defaultRef(selected[0]));

  let resp = $state.raw<PhasorsResponse | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(false);

  $effect(() => {
    const id = app.summary?.id;
    const q = { streams: selected, at, periods: o.periods, basis: o.basis, ref };
    if (!id) return;
    const ctl = new AbortController();
    loading = true;
    // Небольшая задержка: ползунок момента шлёт значения подряд
    const t = setTimeout(() => {
      api
        .getPhasors(id, q, ctl.signal)
        .then((r) => {
          resp = r;
          error = null;
        })
        .catch((e) => {
          if (ctl.signal.aborted) return;
          error = e instanceof Error ? e.message : String(e);
        })
        .finally(() => {
          if (!ctl.signal.aborted) loading = false;
        });
    }, 120);
    return () => {
      clearTimeout(t);
      ctl.abort();
    };
  });

  const rolesOf = (s: PhasorStream) => {
    const st = streamBy(s.stream);
    return st ? assignments.get(st.svid, st.src, s.channels.length) : null;
  };
  const vectors = $derived(resp ? buildVectors(resp.streams, rolesOf, o.norm) : []);
  const refSlot = $derived(
    resp
      ? Math.max(
          0,
          resp.streams.findIndex((s) => s.stream === resp!.ref.stream),
        )
      : 0,
  );
  let showU = $state(true);
  let showI = $state(true);
  const shown = $derived(
    vectors.filter(
      (v) =>
        !v.weak &&
        v.angle != null &&
        (v.ch.kind === "U" ? showU : v.ch.kind === "I" ? showI : true),
    ),
  );

  // Штрих потока: первый — сплошной, далее — пунктиры
  const DASH = ["", "7 4", "2 3", "9 3 2 3", "4 2", "1 2"];
  const dashOf = (slot: number) => DASH[slot % DASH.length];

  const R = 100;
  function arrow(v: Vector): { line: string; head: string; tip: [number, number] } {
    // Токи — внутренний радиус: не сливаются с напряжениями того же угла
    const r = v.ch.kind === "I" ? R * 0.78 : R;
    const [x, y] = polar(v.len, v.angle ?? 0, r);
    const a = Math.atan2(y, x);
    const h = 7;
    const w = 3.2;
    const bx = x - h * Math.cos(a);
    const by = y - h * Math.sin(a);
    const px = -Math.sin(a) * w;
    const py = Math.cos(a) * w;
    return {
      line: `M0 0 L${bx.toFixed(2)} ${by.toFixed(2)}`,
      head: `${x.toFixed(2)},${y.toFixed(2)} ${(bx + px).toFixed(2)},${(by + py).toFixed(2)} ${(bx - px).toFixed(2)},${(by - py).toFixed(2)}`,
      tip: [x, y],
    };
  }

  const unitFor = (kind: "I" | "U") => vectors.find((v) => v.ch.kind === kind)?.ch.unit ?? "raw";
  const scaleText = $derived.by(() => {
    if (!vectors.length) return "";
    if (o.norm === "stream") return "Длины — доля наибольшей амплитуды своего вида в каждом потоке";
    const parts: string[] = [];
    const u = scaleOf(vectors, "U");
    const i = scaleOf(vectors, "I");
    const q = scaleOf(vectors, "?");
    if (u) parts.push(`U: радиус = ${fmtMag(u, unitFor("U"))}`);
    if (i) parts.push(`I: 0,78 радиуса = ${fmtMag(i, unitFor("I"))}`);
    if (q) parts.push(`каналы: радиус = ${fmtMag(q, "raw")}`);
    return "Шкалы — " + parts.join(" · ");
  });

  const refLabel = $derived.by(() => {
    if (!resp) return "";
    const s = resp.streams.find((x) => x.stream === resp!.ref.stream);
    const v = vectors.find(
      (x) => x.stream === resp!.ref.stream && x.ch.index === resp!.ref.channel,
    );
    return `${s?.sv_id ?? resp.ref.stream} · ${v?.ch.label ?? "канал " + (resp.ref.channel + 1)}`;
  });

  const options = $derived(rowOrder(app.streams));
  const full = $derived(selected.length >= PHASOR_MAX_STREAMS);

  function toggleStream(i: number) {
    const cur = new Set(selected);
    if (cur.has(i)) {
      if (cur.size === 1) return;
      cur.delete(i);
    } else if (cur.size < PHASOR_MAX_STREAMS) cur.add(i);
    // Порядок — как в списке: первый выбранный — опорный по умолчанию
    const first = selected[0];
    const rest = options.map((s) => s.index).filter((x) => cur.has(x) && x !== first);
    o.phasorStreams = cur.has(first) ? [first, ...rest] : rest;
  }

  function sameFile() {
    const f = stream.source.file;
    const same = options.filter((s) => s.source.file === f && s.index !== stream.index);
    o.phasorStreams = [stream.index, ...same.map((s) => s.index)].slice(0, PHASOR_MAX_STREAMS);
  }

  function setRef(v: string) {
    const [s, c] = v.split(":").map(Number);
    o.ref = { stream: s, channel: c };
  }

  function setAt(ts: number) {
    o.at = Math.min(atHi, Math.max(atLo, ts));
  }

  const rateOf = $derived(streamBy(selected[0])?.rate || 4000);
  const optLabel = (s: Stream) => `${s.svid} · ${sourceLabel(s.source, app.files)}`;
  const weakTitle = `угол не определён: амплитуда меньше ${fmtN(NEGLIGIBLE * 100)} % от наибольшей в своей группе (шум канала без сигнала)`;
</script>

<div class="ph-grid">
  <div class="panel">
    <div class="panel-b">
      <div class="ctl">
        <label class="at">
          <span>Момент</span>
          <input
            type="range"
            min="0"
            max={Math.max(0, Math.round((atHi - atLo) / 1000))}
            step={Math.max(1, Math.round(1e6 / rateOf))}
            value={Math.round((at - atLo) / 1000)}
            oninput={(e) => setAt(atLo + Number(e.currentTarget.value) * 1000)}
            aria-valuetext={formatTs(at, app.zone)}
          />
          <span class="mono" data-at>{formatClock(at, app.zone)}</span>
        </label>
        <button class="btn small" type="button" onclick={() => setAt(at - periodNs)}
          >− период</button
        >
        <button class="btn small" type="button" onclick={() => setAt(at + periodNs)}
          >+ период</button
        >
        <label>
          Окно ДПФ
          <select
            value={String(o.periods)}
            onchange={(e) => (o.periods = Number(e.currentTarget.value))}
          >
            {#each [1, 2, 5, 10, 25, 50] as p (p)}
              <option value={String(p)}
                >{p} {p === 1 ? "период" : p < 5 ? "периода" : "периодов"}</option
              >
            {/each}
          </select>
        </label>
      </div>
      <div class="ctl">
        <span class="seg" role="group" aria-label="Шкала времени отсчётов">
          {#each [["smpcnt", "по smpCnt"], ["frame", "по метке кадра"]] as [k, l] (k)}
            <button
              type="button"
              aria-pressed={o.basis === k}
              onclick={() => (o.basis = k as Basis)}>{l}</button
            >
          {/each}
        </span>
        <span class="seg" role="group" aria-label="Нормировка длин">
          {#each [["common", "общая шкала"], ["stream", "шкала потока"]] as [k, l] (k)}
            <button type="button" aria-pressed={o.norm === k} onclick={() => (o.norm = k as Norm)}
              >{l}</button
            >
          {/each}
        </span>
        <label class="chk"><input type="checkbox" bind:checked={showU} /> напряжения</label>
        <label class="chk"><input type="checkbox" bind:checked={showI} /> токи</label>
      </div>
      <p class="explain">
        {#if o.basis === "smpcnt"}
          Время отсчёта — по smpCnt (часы MU, 1PPS): углы синхронных MU сравнимы без задержек MU и
          сети. Сдвиг smpCnt на 2 отсчёта при 4000 Гц даёт 9°.
        {:else}
          Время отсчёта — по меткам кадров захвата: в углах между MU есть разница задержек MU и
          сети; режим для несинхронных MU.
        {/if}
      </p>

      {#if resp?.warnings.length}
        <div class="warnbox" role="alert" data-warnings>
          {#each resp.warnings as w, i (i)}<div>⚠ {w}</div>{/each}
        </div>
      {/if}
      {#if error}
        <div class="error-box" role="alert">Векторы не посчитаны: {error}</div>
      {/if}

      <div class="dia" aria-busy={loading}>
        <svg
          viewBox="-128 -128 256 256"
          role="img"
          aria-label={`Векторная диаграмма, опорный канал ${refLabel}: ` +
            shown.map((v) => `${v.svid} ${vectorLabel(v)}`).join("; ")}
        >
          <circle r={R} class="ring" />
          <circle r={R * 0.78} class="ring faint-ring" />
          <circle r={R / 2} class="ring faint-ring" />
          <line x1={-R - 6} x2={R + 6} y1="0" y2="0" class="axis" />
          <line y1={-R - 6} y2={R + 6} x1="0" x2="0" class="axis" />
          <text x={R + 8} y="4" class="deg">0°</text>
          <text x="0" y={-R - 9} class="deg" text-anchor="middle">90°</text>
          <text x={-R - 8} y="4" class="deg" text-anchor="end">180°</text>
          <text x="0" y={R + 17} class="deg" text-anchor="middle">−90°</text>
          {#each shown as v (v.slot + ":" + v.ch.index)}
            {@const a = arrow(v)}
            <g
              style:--c={`var(--${channelColorVar(v.ch)})`}
              class={v.ch.kind === "I" ? "vec cur" : "vec"}
            >
              <title>{v.svid}: {vectorLabel(v)}</title>
              <path d={a.line} stroke-dasharray={dashOf(v.slot)} />
              <polygon points={a.head} />
              <text x={a.tip[0] * 1.1} y={a.tip[1] * 1.1 + 3} text-anchor="middle"
                >{v.ch.label}{#if resp && resp.streams.length > 1}<tspan class="sub" dy="2"
                    >{v.slot + 1}</tspan
                  >{/if}</text
              >
            </g>
          {/each}
        </svg>
      </div>
      <p class="scale">{scaleText}. Опорный: <b>{refLabel}</b> (угол 0°).</p>
      {#if resp && resp.streams.length > 1}
        <div class="legend-row">
          {#each resp.streams as s, i (s.stream)}
            <span class="lgs">
              <svg width="26" height="8" aria-hidden="true"
                ><line x1="1" x2="25" y1="4" y2="4" stroke-dasharray={dashOf(i)} /></svg
              >
              <sub>{i + 1}</sub>
              {s.sv_id}
            </span>
          {/each}
        </div>
      {/if}
    </div>
  </div>

  <div class="side">
    <div class="panel">
      <div class="panel-h">
        <h2>Потоки</h2>
        <p>{selected.length} из {PHASOR_MAX_STREAMS}</p>
      </div>
      <div class="panel-b">
        <div class="ctl">
          <button class="btn small" type="button" onclick={sameFile}>все потоки этого файла</button>
          <button class="btn small" type="button" onclick={() => (o.phasorStreams = [stream.index])}
            >только этот</button
          >
        </div>
        <label class="refsel">
          Опорный канал
          <select
            value={`${ref.stream}:${ref.channel}`}
            onchange={(e) => setRef(e.currentTarget.value)}
          >
            {#each resp?.streams ?? [] as s (s.stream)}
              <optgroup label={s.sv_id}>
                {#each vectors.filter((v) => v.stream === s.stream) as v (v.ch.index)}
                  <option value={`${s.stream}:${v.ch.index}`}>{s.sv_id} · {v.ch.label}</option>
                {/each}
              </optgroup>
            {/each}
            {#if !resp}<option value={`${ref.stream}:${ref.channel}`}>…</option>{/if}
          </select>
        </label>
        <ul class="streams">
          {#each options as s (s.index)}
            {@const on = selected.includes(s.index)}
            <li>
              <label>
                <input
                  type="checkbox"
                  checked={on}
                  disabled={(!on && full) || (on && selected.length === 1)}
                  onchange={() => toggleStream(s.index)}
                />
                <span class="mono">{optLabel(s)}</span>
                {#if s.sync.last === 0}<span class="pill warn" title="smpSynch = 0">не синхр.</span
                  >{/if}
              </label>
            </li>
          {/each}
        </ul>
      </div>
    </div>
  </div>
</div>

{#if resp}
  <div class="panel">
    <div class="panel-h">
      <h2>Значения</h2>
      <p>
        {formatTs(resp.at, app.zone)} · окно {fmtN(resp.window_ns / 1e6)} мс · {resp.grid} Гц · {resp.basis ===
        "smpcnt"
          ? "по smpCnt"
          : "по меткам кадров"}
      </p>
    </div>
    <div class="tw">
      <table class="vals">
        <thead>
          <tr>
            <th>Поток</th>
            <th>Канал</th>
            <th class="num">Действующее</th>
            <th class="num">Угол к опорному</th>
            {#if resp.streams.length > 1}<th
                class="num"
                title="Разность угла канала с тем же каналом опорного потока"
                >Δ к опорному потоку</th
              >{/if}
          </tr>
        </thead>
        <tbody>
          {#each resp.streams as s, slot (s.stream)}
            {@const vs = vectors.filter((v) => v.slot === slot)}
            {#if s.error}
              <tr class="grp">
                <td class="mono">{s.sv_id}</td>
                <td colspan={resp.streams.length > 1 ? 4 : 3} class="cnt-warn">{s.error}</td>
              </tr>
            {/if}
            {#each s.error ? [] : vs as v, j (v.ch.index)}
              {@const d = refStreamDiff(vectors, v, refSlot)}
              <tr
                class={j === 0 ? "grp" : ""}
                data-stream={s.stream}
                data-svid={s.sv_id}
                data-ch={v.ch.label}
                data-angle={v.angle ?? ""}
                data-diff={d ?? ""}
              >
                <td>
                  {#if j === 0}
                    <span class="mono">{s.sv_id}</span>{#if resp.streams.length > 1}<sub
                        >{slot + 1}</sub
                      >{/if}
                    <span class="sub">
                      φ {s.phase_us == null ? "—" : fmtD(s.phase_us, 0) + " мкс"}
                      {#if !s.synced}<span class="pill warn">не синхронизирован</span>{/if}
                    </span>
                  {/if}
                </td>
                <td>
                  <span class="sw" style:background={`var(--${channelColorVar(v.ch)})`}></span>
                  <span class="mono">{v.ch.label}</span>
                </td>
                <td class="num mono">{fmtMag(v.mag, v.ch.unit)}</td>
                <td class="num mono">
                  {#if v.weak}<span class="faint" title={weakTitle}>угол не определён</span
                    >{:else}{fmtAngle(v.angle)}{/if}
                </td>
                {#if resp.streams.length > 1}
                  <td class="num mono">{slot === refSlot ? "опорный" : fmtAngle(d)}</td>
                {/if}
              </tr>
            {/each}
          {/each}
        </tbody>
      </table>
    </div>
  </div>
{/if}

<style>
  .ph-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 340px;
    gap: 16px;
    align-items: start;
  }
  .ctl {
    display: flex;
    flex-wrap: wrap;
    gap: 8px 12px;
    align-items: center;
    margin-bottom: 8px;
  }
  .ctl label {
    display: inline-flex;
    gap: 6px;
    align-items: center;
    font-size: 12.5px;
    color: var(--muted);
  }
  .at input {
    width: min(360px, 50vw);
  }
  select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 3px 6px;
    font-size: 12.5px;
    max-width: 100%;
  }
  .explain,
  .scale {
    font-size: 12px;
    color: var(--muted);
    margin: 4px 0 8px;
  }
  .warnbox {
    border: 1px solid color-mix(in srgb, var(--warn) 55%, transparent);
    background: color-mix(in srgb, var(--warn) 12%, transparent);
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 13px;
    margin: 6px 0 10px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .dia {
    display: grid;
    place-items: center;
  }
  .dia svg {
    width: min(100%, 520px);
    height: auto;
    overflow: visible;
  }
  .dia[aria-busy="true"] svg {
    opacity: 0.7;
  }
  .ring {
    fill: none;
    stroke: var(--line);
    stroke-width: 1;
  }
  .faint-ring {
    stroke: var(--grid);
    stroke-dasharray: 2 3;
  }
  .axis {
    stroke: var(--grid);
    stroke-width: 1;
  }
  .deg {
    font: 8px var(--mono);
    fill: var(--faint);
  }
  .vec path {
    stroke: var(--c);
    stroke-width: 2.4;
    fill: none;
  }
  .vec.cur path {
    stroke-width: 1.5;
  }
  .vec polygon {
    fill: var(--c);
  }
  .vec text {
    font: 600 8.5px var(--mono);
    fill: var(--c);
  }
  .vec .sub {
    font-size: 6px;
  }
  .lgs {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 12px;
  }
  .lgs line {
    stroke: var(--text);
    stroke-width: 2;
  }
  .side {
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-width: 0;
  }
  .refsel {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12.5px;
    color: var(--muted);
    margin-bottom: 8px;
  }
  .streams {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 360px;
    overflow: auto;
    font-size: 12.5px;
  }
  .streams label {
    display: flex;
    gap: 6px;
    align-items: center;
    padding: 3px 0;
    cursor: pointer;
  }
  .chk {
    cursor: pointer;
  }
  table.vals {
    font-size: 12.5px;
  }
  tr.grp td {
    border-top: 1px solid var(--line);
  }
  .sw {
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 2px;
    margin-right: 5px;
    vertical-align: -1px;
  }
  @media (max-width: 1180px) {
    .ph-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
