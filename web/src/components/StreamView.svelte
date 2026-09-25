<script lang="ts">
  import { app, type Range } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import {
    codeTitle,
    flagTitle,
    RATE_BY_TITLES,
    SEV_CLASS,
    SEV_SHORT,
    SYNC_TITLES,
  } from "../lib/codes";
  import { channelAttrs, pct, qualitySummary } from "../lib/quality";
  import { nominalDtNs, rowOrder, sourceLabel, worst } from "../lib/streams";
  import { fmtD, fmtN, formatClock, formatDuration, formatTs } from "../lib/time";
  import type { EventItem } from "../lib/types";
  import StreamCharts from "./StreamCharts.svelte";
  import PcapButton from "./PcapButton.svelte";
  import WsButton from "./WsButton.svelte";
  import { clampSpan, oscWindow } from "../lib/wave";

  const options = $derived(rowOrder(app.streams));
  const stream = $derived(
    app.streams.find((s) => s.index === app.route.stream) ?? options[0] ?? null,
  );
  const zoom = $derived<Range | null>(
    app.route.from !== null && app.route.to !== null ? [app.route.from, app.route.to] : null,
  );

  let events = $state.raw<EventItem[]>([]);
  let eventsTotal = $state(0);
  const EVENTS_LIMIT = 500;

  $effect(() => {
    const s = stream;
    const id = app.summary?.id;
    events = [];
    eventsTotal = 0;
    if (!s || !id) return;
    const ctl = new AbortController();
    api
      .getIssues(id, { stream: [s.index] }, 0, EVENTS_LIMIT, ctl.signal)
      .then((r) => {
        events = r.items;
        eventsTotal = r.total;
      })
      .catch(() => {});
    return () => ctl.abort();
  });

  function onzoom(r: Range | null) {
    if (!stream) return;
    app.navigate(
      { tab: "stream", stream: stream.index, from: r?.[0] ?? null, to: r?.[1] ?? null },
      true,
    );
  }

  function select(e: Event) {
    const v = Number((e.target as HTMLSelectElement).value);
    app.openStream(v);
  }

  const w = $derived(stream ? worst(stream.events) : null);
  const optLabel = (s: (typeof options)[number]) =>
    `${s.svid} · ${sourceLabel(s.source, app.files)}`;

  // Гистограмма Δt: корзины отчёта по возрастанию, высота — доля от max
  const hist = $derived.by(() => {
    const h = stream?.timing.histogram ?? [];
    if (!h.length) return null;
    // Хвост паузы (секунды) растянул бы ось: показываем до p99·1.5
    const lim = (stream!.timing.dt_p99_ns || h[h.length - 1].hi_ns) * 1.5;
    const bins = h.filter((b) => b.lo_ns <= lim);
    const max = Math.max(...bins.map((b) => b.n));
    const outside = h.filter((b) => b.lo_ns > lim).reduce((a, b) => a + b.n, 0);
    return { bins, max, lo: bins[0]?.lo_ns ?? 0, hi: bins[bins.length - 1]?.hi_ns ?? 0, outside };
  });

  const q = $derived(stream?.dataset?.quality ?? null);
  const qs = $derived(q ? qualitySummary(q) : null);
  const hsr = $derived(stream?.dataset?.hsr ?? null);
  const ident = $derived(stream?.identity ?? null);
  const evTitle = (e: EventItem) =>
    [e.message, e.channel ? `канал ${e.channel}` : "", ...(e.flags ?? []).map(flagTitle)]
      .filter(Boolean)
      .join(" · ");

  const pcapWin = $derived<Range>(zoom ?? (stream ? [stream.first_ts, stream.last_ts] : [0, 0]));

  const windowText = $derived(
    zoom
      ? `Окно ${formatClock(zoom[0], app.zone)} – ${formatClock(zoom[1], app.zone)} · ${formatDuration(zoom[1] - zoom[0])}`
      : "Весь поток",
  );
</script>

{#if !stream}
  <div class="empty">В анализе нет потоков</div>
{:else}
  <div class="st-head">
    <label class="sr-only" for="st-sel">Поток</label>
    <select id="st-sel" value={String(stream.index)} onchange={select}>
      {#each options as s (s.index)}
        <option value={String(s.index)}>{optLabel(s)}</option>
      {/each}
    </select>
    <span class={"pill " + (w === "E" ? "err" : w === "W" ? "warn" : w === "I" ? "info" : "ok")}>
      {w === "E"
        ? "есть ошибки"
        : w === "W"
          ? "есть предупреждения"
          : w === "I"
            ? "есть замечания"
            : "без замечаний"}
    </span>
    <button class="btn small" type="button" disabled={!zoom} onclick={() => onzoom(null)}
      >Весь поток</button
    >
    <button
      class="btn small"
      type="button"
      title={zoom
        ? "Осциллограмма видимого окна (не длиннее 2 с)"
        : "Осциллограмма: выделите участок графика, иначе — 100 мс с середины потока"}
      onclick={() => app.openOsc(stream.index, zoom ? clampSpan(zoom) : null)}
      >Осциллограмма окна</button
    >
    <PcapButton
      from={pcapWin[0]}
      to={pcapWin[1]}
      label="pcap окна"
      title="Все кадры видимого окна"
    />
    <PcapButton
      from={pcapWin[0]}
      to={pcapWin[1]}
      stream={stream.index}
      label="pcap потока"
      title="Только кадры потока в видимом окне"
    />
    <span class="muted win">{windowText}</span>
  </div>

  <div class="st-grid">
    <div class="panel">
      <div class="panel-b">
        {#key stream.index}
          <StreamCharts {stream} {zoom} {events} {onzoom} />
        {/key}
      </div>
    </div>
    <div class="side-col">
      <div class="panel">
        <div class="panel-h"><h2>Параметры</h2></div>
        <div class="panel-b">
          <dl class="kv">
            <dt>svID</dt>
            <dd class="mono">{stream.svid}</dd>
            <dt>APPID</dt>
            <dd class="mono">{stream.appid}</dd>
            <dt>MAC источника</dt>
            <dd class="mono">{stream.src}</dd>
            <dt>Производитель</dt>
            <dd>{stream.src_vendor || "—"}</dd>
            <dt>MAC назначения</dt>
            <dd class="mono">{stream.dst}</dd>
            <dt>VLAN · приоритет</dt>
            <dd class="mono">
              {stream.vlan_id === null ? "нет тега" : `${stream.vlan_id} · ${stream.vlan_priority}`}
            </dd>
            <dt>Сеть</dt>
            <dd>{sourceLabel(stream.source, app.files)}</dd>
            <dt>Частота</dt>
            <dd class="mono">{fmtN(stream.rate)} Гц</dd>
            <dt>Определена</dt>
            <dd>
              {RATE_BY_TITLES[stream.rate_by] ?? stream.rate_by}{#if stream.rate_mismatch}
                <span
                  class="pill warn"
                  title={`оценка по времени ${fmtD(stream.rate_estimate, 0)} Гц`}
                  >расхождение &gt; 5 %</span
                >{/if}
            </dd>
            <dt>noASDU · кадр/с</dt>
            <dd class="mono">
              {stream.noasdu} · {fmtN(Math.round(stream.rate / Math.max(1, stream.noasdu)))}
            </dd>
            <dt>Каналы</dt>
            <dd class="mono">
              {stream.counter.channels_min === stream.counter.channels_max
                ? stream.counter.channels_min
                : `${stream.counter.channels_min}…${stream.counter.channels_max}`}
            </dd>
            <dt>confRev</dt>
            <dd class="mono">
              {stream.counter.confrev_first === stream.counter.confrev_last
                ? stream.counter.confrev_first
                : `${stream.counter.confrev_first} → ${stream.counter.confrev_last}`}
            </dd>
            <dt>Кадры · ASDU</dt>
            <dd class="mono">{fmtN(stream.frames)} · {fmtN(stream.asdus)}</dd>
            <dt>smpCnt</dt>
            <dd class="mono">
              {stream.counter.min_smpcnt}…{stream.counter.max_smpcnt} · пропусков {stream.counter
                .gaps}
            </dd>
            <dt>smpSynch</dt>
            <dd>
              {SYNC_TITLES[stream.sync.first] ??
                stream.sync.first}{#if stream.sync.first !== stream.sync.last}
                → {SYNC_TITLES[stream.sync.last] ?? stream.sync.last}{/if}{#if stream.sync.changes}
                · смен {stream.sync.changes}{/if}
            </dd>
            <dt>Фаза φ</dt>
            <dd class="mono">
              {stream.phase.samples
                ? `${fmtD(stream.phase.median_ns / 1000, 1)} мкс (${fmtD(stream.phase.min_ns / 1000, 1)}…${fmtD(stream.phase.max_ns / 1000, 1)})`
                : "—"}
            </dd>
            {#if stream.prp.rct}
              <dt>PRP кадры A · B</dt>
              <dd class="mono">{fmtN(stream.prp.a.frames)} · {fmtN(stream.prp.b.frames)}</dd>
              <dt>Разрывы SeqNr A · B</dt>
              <dd class="mono">{stream.prp.a.seq_gaps} · {stream.prp.b.seq_gaps}</dd>
            {/if}
            <dt>Первый кадр</dt>
            <dd class="mono">{formatTs(stream.first_ts, app.zone)}</dd>
            <dt>Последний</dt>
            <dd class="mono">{formatTs(stream.last_ts, app.zone)}</dd>
          </dl>
        </div>
      </div>

      <div class="panel" data-panel="quality">
        <div class="panel-h"><h2>Quality и идентификация</h2></div>
        <div class="panel-b">
          <dl class="kv">
            <dt>quality</dt>
            <dd>
              {#if !q || !q.asdus}<span class="faint"
                  >{stream.source.file < 0 ? "у объединённого A+B — в потоках LAN" : "—"}</span
                >
              {:else if qs?.good}<span class="pill ok">good</span>
              {:else}
                {#if q.invalid}<span class="pill err">invalid {pct(q.invalid, q.asdus)}</span>{/if}
                {#if q.questionable}<span class="pill warn"
                    >questionable {pct(q.questionable, q.asdus)}</span
                  >{/if}
                {#if qs?.flags}<span class="pill info">{qs.flags}</span>{/if}
              {/if}
            </dd>
            {#if q?.channels?.length}
              <dt>По каналам</dt>
              <dd>
                <ul class="qch">
                  {#each q.channels as ch (ch.channel)}
                    <li>
                      <span class="mono">{ch.channel}:</span>
                      {channelAttrs(ch.asdus, q.asdus)}
                    </li>
                  {/each}
                </ul>
              </dd>
            {/if}
            {#if q?.derived_channels?.length}
              <dt>derived</dt>
              <dd class="mono" title="нейтраль, вычисленная MU [05, 2]; событий не даёт">
                каналы {q.derived_channels.join(", ")}
              </dd>
            {/if}
            {#if q?.changes}
              <dt>Смен quality</dt>
              <dd class="mono">{fmtN(q.changes)}</dd>
            {/if}
            {#if stream.dataset?.size_changes}
              <dt>Смен размера датасета</dt>
              <dd class="mono">{fmtN(stream.dataset.size_changes)}</dd>
            {/if}
            {#if hsr?.frames}
              <dt>HSR кадры</dt>
              <dd class="mono">
                {fmtN(hsr.frames)}{#if hsr.lane_a !== undefined}
                  · A {fmtN(hsr.lane_a)} · B {fmtN(hsr.lane_b ?? 0)}{/if}
              </dd>
              <dt>HSR LSDUsize неверен</dt>
              <dd class={"mono" + (hsr.lsdu_bad ? " cnt-warn" : "")}>{fmtN(hsr.lsdu_bad)}</dd>
            {/if}
            <dt>Simulate</dt>
            <dd class="mono">
              {#if ident?.simulate_frames}<span class="pill warn"
                  >{fmtN(ident.simulate_frames)} кадров</span
                >{:else}нет{/if}
            </dd>
            {#if ident?.confrev_changes}
              <dt>Смен confRev</dt>
              <dd class="mono">{fmtN(ident.confrev_changes)}</dd>
            {/if}
            {#if ident?.smpsynch_reserved}
              <dt>smpSynch вне стандарта</dt>
              <dd class="mono">{fmtN(ident.smpsynch_reserved)} кадров</dd>
            {/if}
            <dt>gmIdentity</dt>
            <dd class="mono">
              {#if ident?.gm_identities?.length}
                {#each ident.gm_identities as g (g)}<div>{g}</div>{/each}
                {#if ident.gm_truncated}<div class="faint">…</div>{/if}
              {:else}<span class="faint"
                  >{stream.counter.has_gmidentity ? "нет при smpSynch = 2" : "нет поля"}</span
                >{/if}
            </dd>
          </dl>
        </div>
      </div>

      <div class="panel">
        <div class="panel-h"><h2>Интервалы Δt</h2></div>
        <div class="panel-b">
          <dl class="kv">
            <dt>Номинал</dt>
            <dd class="mono">{fmtD(nominalDtNs(stream) / 1000, 1)} мкс</dd>
            <dt>Мин.</dt>
            <dd class="mono">{fmtD(stream.timing.dt_min_ns / 1000, 1)} мкс</dd>
            <dt>Медиана</dt>
            <dd class="mono">{fmtD(stream.timing.dt_p50_ns / 1000, 1)} мкс</dd>
            <dt>p99</dt>
            <dd class="mono">{fmtD(stream.timing.dt_p99_ns / 1000, 1)} мкс</dd>
            <dt>Макс.</dt>
            <dd class="mono">{formatDuration(stream.timing.dt_max_ns)}</dd>
            <dt>Паузы</dt>
            <dd class="mono">
              {stream.timing.pauses}{#if stream.timing.pauses}
                · {formatDuration(
                  stream.timing.pause_time_ns,
                )}{/if}{#if stream.timing.whole_second_pauses}
                · целых секунд {stream.timing.whole_second_pauses}{/if}
            </dd>
            <dt>Джиттер</dt>
            <dd class="mono">{stream.timing.jitter}</dd>
          </dl>
          {#if hist}
            <div class="hist-bars" role="img" aria-label="Гистограмма интервалов между кадрами">
              {#each hist.bins as b (b.lo_ns)}
                <i
                  style:height={Math.max(1, (b.n / hist.max) * 100) + "%"}
                  title={`${fmtD(b.lo_ns / 1000, 1)}…${fmtD(b.hi_ns / 1000, 1)} мкс: ${fmtN(b.n)}`}
                ></i>
              {/each}
            </div>
            <div class="hist-ax">
              <span>{fmtD(hist.lo / 1000, 0)}</span><span>мкс</span><span
                >{fmtD(hist.hi / 1000, 0)}</span
              >
            </div>
            {#if hist.outside}
              <p class="faint note">правее оси: {fmtN(hist.outside)} интервалов (паузы)</p>
            {/if}
          {/if}
        </div>
      </div>

      <div class="panel">
        <div class="panel-h">
          <h2>События потока</h2>
          {#if eventsTotal > events.length}<p>первые {events.length} из {fmtN(eventsTotal)}</p>{/if}
        </div>
        <div class="panel-b">
          <ul class="mini-ev">
            {#each events as e (e.index)}
              <li>
                <button
                  type="button"
                  class="ev"
                  onclick={() => app.openEvent(e)}
                  title={evTitle(e)}
                >
                  <span class={"pill " + SEV_CLASS[e.severity]}>{SEV_SHORT[e.severity]}</span>
                  <span
                    >{codeTitle(e.code)}{e.channel ? ` · канал ${e.channel}` : ""}{e.count > 1
                      ? ` ×${fmtN(e.count)}`
                      : ""}</span
                  >
                  <span class="t">{formatClock(e.start_ts, app.zone)} · {e.message}</span>
                </button>
                <WsButton event={e} small />
                <button
                  class="btn small"
                  type="button"
                  title="Осциллограмма на месте события"
                  onclick={() => app.openOsc(e.stream, oscWindow(e.start_ts, e.end_ts))}
                  >Осц.</button
                >
              </li>
            {:else}
              <li class="muted none">Событий нет</li>
            {/each}
          </ul>
        </div>
      </div>
    </div>
  </div>
{/if}

<style>
  .st-head {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 14px;
    align-items: center;
  }
  select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 7px;
    padding: 6px 8px;
    font-family: var(--mono);
    font-size: 13px;
    max-width: 100%;
  }
  .win {
    font-size: 12.5px;
  }
  .st-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 320px;
    gap: 16px;
    align-items: start;
  }
  .side-col {
    display: flex;
    flex-direction: column;
    gap: 16px;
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
    word-break: break-word;
  }
  .hist-bars {
    display: flex;
    align-items: flex-end;
    gap: 1px;
    height: 70px;
    margin-top: 10px;
  }
  .hist-bars i {
    flex: 1;
    background: var(--accent);
    opacity: 0.8;
    border-radius: 2px 2px 0 0;
    min-height: 1px;
  }
  .hist-ax {
    display: flex;
    justify-content: space-between;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--faint);
    margin-top: 3px;
  }
  .note {
    font-size: 12px;
    margin: 6px 0 0;
  }
  .mini-ev {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    max-height: 420px;
    overflow: auto;
  }
  .mini-ev li {
    display: flex;
    align-items: flex-start;
    gap: 4px;
    border-bottom: 1px solid var(--grid);
  }
  .ev {
    flex: 1;
    min-width: 0;
    text-align: left;
    border: 0;
    background: none;
    padding: 7px 2px;
    cursor: pointer;
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 2px 8px;
    font-size: 12.5px;
  }
  .ev:hover {
    background: var(--panel-2);
  }
  .t {
    grid-column: 2;
    color: var(--muted);
    font-family: var(--mono);
    font-size: 11.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
  }
  .none {
    font-size: 13px;
    border: 0;
  }
  .qch {
    list-style: none;
    margin: 0;
    padding: 0;
    font-size: 12px;
  }
  dd .pill + .pill {
    margin-left: 4px;
  }
  .mini-ev :global(.btn) {
    margin-top: 6px;
  }
  @media (max-width: 1180px) {
    .st-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
