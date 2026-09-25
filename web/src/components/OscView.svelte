<script lang="ts">
  // Вкладка «Осциллограмма» [PLAN, этап 6]: поток и окно (из зума карточки,
  // на месте события или вручную, не длиннее 2 с), разделы «Осциллограмма»,
  // «Векторы», «Сравнение» и выгрузка фрагмента pcap окна.
  import { app, type OscView } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { codeTitle, SEV_CLASS, SEV_SHORT } from "../lib/codes";
  import { rowOrder, sourceLabel } from "../lib/streams";
  import { fmtD, formatClock, formatDuration, formatTs } from "../lib/time";
  import { oscWindow, WAVE_MAX_NS, WINDOWS_NS, withLength, type Span } from "../lib/wave";
  import type { EventItem, Stream } from "../lib/types";
  import OscCompare from "./OscCompare.svelte";
  import OscPhasors from "./OscPhasors.svelte";
  import OscWave from "./OscWave.svelte";
  import PcapButton from "./PcapButton.svelte";

  const options = $derived(rowOrder(app.streams));
  const stream = $derived<Stream | null>(
    app.streams.find((s) => s.index === app.route.stream) ?? options[0] ?? null,
  );

  /** Окно по умолчанию: 100 мс с середины потока. */
  function defaultWin(s: Stream): Span {
    const mid = Math.round((s.first_ts + (s.last_ts - s.first_ts) / 2) / 1e6) * 1e6;
    return [mid, mid + 100e6];
  }

  const win = $derived.by<Span | null>(() => {
    if (!stream) return null;
    const r = app.route;
    if (r.from !== null && r.to !== null) return [r.from, r.to];
    return defaultWin(stream);
  });
  const tooLong = $derived(!!win && win[1] - win[0] > WAVE_MAX_NS);
  const span = $derived<Span>(stream ? [stream.first_ts, stream.last_ts] : [0, 1]);

  // Стек окон: «назад» после выделения мышью
  let back = $state<Span[]>([]);

  function setWin(w: Span, push = true) {
    if (!stream) return;
    if (push && win) back = [...back.slice(-19), win];
    app.navigate({ tab: "osc", stream: stream.index, from: w[0], to: w[1] }, true);
  }

  function undo() {
    const w = back[back.length - 1];
    if (!w) return;
    back = back.slice(0, -1);
    setWin(w, false);
  }

  // Запомнить окно: вернуться к нему с другой вкладки
  $effect(() => {
    if (stream && win) app.oscLast = { stream: stream.index, from: win[0], to: win[1] };
  });

  function select(e: Event) {
    const v = Number((e.target as HTMLSelectElement).value);
    back = [];
    app.openOsc(v, win);
  }

  // Начало окна — секунды от начала захвата
  const t0 = $derived(app.span?.[0] ?? span[0]);
  function setStart(v: string) {
    const s = Number(v.replace(",", "."));
    if (!Number.isFinite(s) || !win) return;
    const len = win[1] - win[0];
    setWin([t0 + s * 1e9, t0 + s * 1e9 + len]);
  }
  function setLen(v: string) {
    if (!win) return;
    setWin(withLength(win, Number(v), span));
  }
  function shift(k: number) {
    if (!win) return;
    const len = win[1] - win[0];
    setWin([win[0] + k * len, win[1] + k * len]);
  }

  // События потока — «на месте события»
  let events = $state.raw<EventItem[]>([]);
  $effect(() => {
    const s = stream;
    const id = app.summary?.id;
    events = [];
    if (!s || !id) return;
    const ctl = new AbortController();
    api
      .getIssues(id, { stream: [s.index] }, 0, 200, ctl.signal)
      .then((r) => (events = r.items))
      .catch(() => {});
    return () => ctl.abort();
  });
  const presets = $derived(events.slice(0, 12));

  const views: { k: OscView; l: string }[] = [
    { k: "wave", l: "Осциллограмма" },
    { k: "phasors", l: "Векторы" },
    { k: "compare", l: "Сравнение" },
  ];

  function pick(ts: number) {
    app.osc.at = ts;
  }
  const atNs = $derived(
    app.osc.view === "wave" && app.osc.at !== null ? app.osc.periods * 20e6 : 0,
  );
  const lenOptions = $derived(
    win && !WINDOWS_NS.some((l) => Math.abs(l - (win[1] - win[0])) < 1e3)
      ? [win[1] - win[0], ...WINDOWS_NS]
      : [...WINDOWS_NS],
  );
</script>

{#if !stream || !win}
  <div class="empty">В анализе нет потоков</div>
{:else if !app.summary?.detail}
  <div class="error-box" role="alert">
    <b>Нет данных файла.</b> Анализ загрузки без временной копии (<span class="mono"
      >serve --no-temp-copy</span
    >
    или ошибка записи копии): осциллограмма, векторы, сравнение и фрагмент pcap недоступны. Откройте дамп
    путём на диске или загрузите его заново.
  </div>
{:else}
  <div class="panel">
    <div class="panel-b ctlbar">
      <div class="osc-ctl">
        <label class="sr-only" for="o-sid">Поток</label>
        <select id="o-sid" value={String(stream.index)} onchange={select}>
          {#each options as s (s.index)}
            <option value={String(s.index)}>{s.svid} · {sourceLabel(s.source, app.files)}</option>
          {/each}
        </select>
        <label
          >Начало, с
          <input
            type="number"
            step="0.001"
            value={fmtD((win[0] - t0) / 1e9, 3)
              .replace(",", ".")
              .replace(/\s/g, "")}
            onchange={(e) => setStart(e.currentTarget.value)}
          /></label
        >
        <label
          >Окно
          <select value={String(win[1] - win[0])} onchange={(e) => setLen(e.currentTarget.value)}>
            {#each lenOptions as l (l)}
              <option value={String(l)}>{formatDuration(l)}</option>
            {/each}
          </select></label
        >
        <span class="nav">
          <button class="btn small" type="button" title="Окно раньше" onclick={() => shift(-1)}
            >◀</button
          >
          <button class="btn small" type="button" title="Окно позже" onclick={() => shift(1)}
            >▶</button
          >
          <button
            class="btn small"
            type="button"
            disabled={!back.length}
            title="Предыдущее окно"
            onclick={undo}>Назад</button
          >
        </span>
        <span class="muted win" data-window>
          {formatTs(win[0], app.zone)} – {formatClock(win[1], app.zone)} · {formatDuration(
            win[1] - win[0],
          )}
        </span>
        <span class="pcap">
          <PcapButton from={win[0]} to={win[1]} label="pcap окна" title="Все кадры окна" />
          <PcapButton
            from={win[0]}
            to={win[1]}
            stream={stream.index}
            label="pcap потока"
            title="Только кадры этого потока"
          />
        </span>
      </div>
      {#if presets.length}
        <div class="presets" role="group" aria-label="Окно на месте события">
          <span class="faint">На месте события:</span>
          {#each presets as e (e.index)}
            <button
              class="btn small"
              type="button"
              data-oscat={e.index}
              title={e.message}
              onclick={() => {
                app.osc.at = null;
                setWin(oscWindow(e.start_ts, e.end_ts));
              }}
            >
              <span class={"dot " + SEV_CLASS[e.severity]} aria-label={SEV_SHORT[e.severity]}
              ></span>
              {formatClock(e.start_ts, app.zone).slice(0, 12)} · {codeTitle(e.code)}
            </button>
          {/each}
        </div>
      {/if}
      <div class="seg views" role="group" aria-label="Раздел">
        {#each views as v (v.k)}
          <button
            type="button"
            aria-pressed={app.osc.view === v.k}
            onclick={() => (app.osc.view = v.k)}>{v.l}</button
          >
        {/each}
      </div>
    </div>
  </div>

  {#if tooLong}
    <div class="error-box" role="alert" data-too-long>
      Окно {formatDuration(win[1] - win[0])} длиннее 2 с — уменьшите окно.
      <button class="btn small" type="button" onclick={() => setWin([win[0], win[0] + 200e6])}
        >200 мс с начала</button
      >
      <button class="btn small" type="button" onclick={() => setWin([win[0], win[0] + WAVE_MAX_NS])}
        >первые 2 с</button
      >
    </div>
  {:else if app.osc.view === "wave"}
    <OscWave {stream} {win} at={app.osc.at} {atNs} onwin={(w) => setWin(w)} onpick={pick} />
  {:else if app.osc.view === "phasors"}
    <OscPhasors {stream} {win} />
  {:else}
    <OscCompare {stream} {win} onwin={(w) => setWin(w)} />
  {/if}
{/if}

<style>
  .ctlbar {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .osc-ctl {
    display: flex;
    flex-wrap: wrap;
    gap: 8px 12px;
    align-items: center;
  }
  .osc-ctl label {
    font-size: 12.5px;
    color: var(--muted);
    display: inline-flex;
    gap: 6px;
    align-items: center;
  }
  .osc-ctl input,
  .osc-ctl select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 7px;
    padding: 5px 8px;
    font-family: var(--mono);
    font-size: 12.5px;
    max-width: 100%;
  }
  .osc-ctl input {
    width: 110px;
  }
  .nav,
  .pcap {
    display: inline-flex;
    gap: 4px;
  }
  .win {
    font-size: 12.5px;
  }
  .presets {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
    font-size: 12.5px;
  }
  .views {
    align-self: flex-start;
  }
</style>
