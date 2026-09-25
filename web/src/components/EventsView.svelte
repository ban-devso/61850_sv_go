<script lang="ts">
  // Таблица событий: серверная пагинация issues, виртуализация строк
  // (в DOM только видимые ± запас), подгрузка страниц при прокрутке.
  import { untrack } from "svelte";
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { codeTitle, flagTitle, SEV_CLASS, SEV_LONG, SEV_SHORT, SEVERITIES } from "../lib/codes";
  import { rowOrder, sourceLabel } from "../lib/streams";
  import { computeWindow, pagesFor, scrollToIndex } from "../lib/virtual";
  import { fmtN, formatDuration, tsParts } from "../lib/time";
  import type { EventItem, IssueFilter, IssueSort, SevCounts, Severity } from "../lib/types";
  import RangeChip from "./RangeChip.svelte";
  import WsButton from "./WsButton.svelte";
  import PcapButton from "./PcapButton.svelte";
  import { oscWindow, pcapWindow } from "../lib/wave";

  const PAGE = 200;
  const ROW_H = 52;
  const MAX_PAGES = 60; // ≈12 000 строк в памяти

  let qInput = $state("");
  let q = $state("");
  let streamSel = $state("");
  let codeSel = $state("");
  let sev = $state<Record<Severity, boolean>>({ E: true, W: true, I: true });
  let sort = $state<IssueSort>("time");

  let qTimer: ReturnType<typeof setTimeout> | undefined;
  function onQ(e: Event) {
    qInput = (e.target as HTMLInputElement).value;
    clearTimeout(qTimer);
    qTimer = setTimeout(() => (q = qInput), 250);
  }

  const filter = $derived.by<IssueFilter>(() => {
    const f: IssueFilter = { sort };
    const s = SEVERITIES.filter((k) => sev[k]);
    if (s.length < 3) f.sev = s.length ? s : ["E"]; // пустой набор — ни одного события, см. empty
    if (streamSel !== "") f.stream = [Number(streamSel)];
    if (codeSel) f.code = [codeSel];
    if (app.range) {
      f.from = app.range[0];
      f.to = app.range[1];
    }
    if (q.trim()) f.q = q.trim();
    return f;
  });
  const noneSev = $derived(SEVERITIES.every((k) => !sev[k]));

  // Страницы: обычный Map вне реактивности + счётчик версий
  let pages = new Map<number, EventItem[]>();
  const inflight = new Set<number>();
  let version = $state(0);
  let total = $state<number | null>(null);
  let error = $state<string | null>(null);
  let gen = 0;
  let ctl = new AbortController();

  let scroller: HTMLDivElement;
  let scrollTop = $state(0);
  let viewport = $state(600);
  let sel = $state(0);

  const count = $derived(noneSev ? 0 : (total ?? 0));
  const win = $derived(
    computeWindow({ scrollTop, viewport, rowHeight: ROW_H, total: count, overscan: 8 }),
  );

  function rowAt(i: number): EventItem | undefined {
    void version;
    return pages.get(Math.floor(i / PAGE))?.[i % PAGE];
  }

  async function fetchPage(p: number, g: number) {
    if (pages.has(p) || inflight.has(p) || !app.summary) return;
    inflight.add(p);
    try {
      const r = await api.getIssues(app.summary.id, filter, p * PAGE, PAGE, ctl.signal);
      if (g !== gen) return;
      pages.set(p, r.items);
      // Ограничение памяти: выбрасываем самые далёкие от окна страницы
      if (pages.size > MAX_PAGES) {
        const cur = Math.floor(win.start / PAGE);
        const far = [...pages.keys()].sort((a, b) => Math.abs(b - cur) - Math.abs(a - cur));
        for (const k of far.slice(0, pages.size - MAX_PAGES)) pages.delete(k);
      }
      total = r.total;
      error = null;
      version++;
    } catch (e) {
      if (g === gen && !ctl.signal.aborted) error = e instanceof Error ? e.message : String(e);
    } finally {
      inflight.delete(p);
    }
  }

  // Смена фильтра — новая выборка с начала
  $effect(() => {
    void filter;
    void noneSev;
    untrack(() => {
      ctl.abort();
      ctl = new AbortController();
      gen++;
      pages = new Map();
      inflight.clear();
      total = null;
      sel = 0;
      version++;
      if (scroller) scroller.scrollTop = 0;
      scrollTop = 0;
      if (!noneSev) fetchPage(0, gen);
    });
  });

  // Подгрузка страниц видимого окна
  $effect(() => {
    void version;
    if (total === null) return;
    for (const p of pagesFor(win.start, win.end, PAGE)) fetchPage(p, gen);
  });

  $effect(() => {
    const ro = new ResizeObserver(() => (viewport = scroller.clientHeight));
    ro.observe(scroller);
    viewport = scroller.clientHeight;
    return () => ro.disconnect();
  });

  let raf = 0;
  function onScroll() {
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(() => (scrollTop = scroller.scrollTop));
  }

  function ensureVisible(i: number) {
    const t = scrollToIndex(i, {
      scrollTop: scroller.scrollTop,
      viewport,
      rowHeight: ROW_H,
      total: count,
    });
    if (t !== null) {
      scroller.scrollTop = t;
      scrollTop = scroller.scrollTop;
    }
  }

  function openRow(i: number) {
    const e = rowAt(i);
    if (e) app.openEvent(e);
  }

  function onKey(e: KeyboardEvent) {
    if (app.modalOpen || e.altKey || e.ctrlKey || e.metaKey) return;
    const t = e.target instanceof Element ? e.target : null;
    if (t?.closest("input, select, textarea, [contenteditable]")) return;
    if (t?.closest("button, a") && e.key === "Enter") return; // Enter на кнопке — её действие
    if (!count) return;
    if (e.key === "j" || e.key === "ArrowDown") {
      sel = Math.min(count - 1, sel + 1);
    } else if (e.key === "k" || e.key === "ArrowUp") {
      sel = Math.max(0, sel - 1);
    } else if (e.key === "PageDown") {
      sel = Math.min(count - 1, sel + Math.max(1, Math.floor(viewport / ROW_H) - 1));
    } else if (e.key === "PageUp") {
      sel = Math.max(0, sel - Math.max(1, Math.floor(viewport / ROW_H) - 1));
    } else if (e.key === "Home" && t === scroller) {
      sel = 0;
    } else if (e.key === "End" && t === scroller) {
      sel = count - 1;
    } else if (e.key === "Enter") {
      e.preventDefault();
      openRow(sel);
      return;
    } else return;
    e.preventDefault();
    ensureVisible(sel);
  }

  // Счётчики серьёзности у переключателей: в интервале — с сервера
  let sevCounts = $state<SevCounts | null>(null);
  $effect(() => {
    const range = app.range;
    const id = app.summary?.id;
    if (!id) return;
    if (!range) {
      sevCounts = app.report?.counts_by_severity ?? null;
      return;
    }
    sevCounts = null;
    const c = new AbortController();
    api
      .rangeCounts(id, range[0], range[1], c.signal)
      .then((r) => (sevCounts = r.total))
      .catch(() => {});
    return () => c.abort();
  });

  const codes = $derived(Object.keys(app.report?.counts ?? {}).sort());
  const streamOpts = $derived(rowOrder(app.streams));
  const streamOf = (i: number) => app.streams.find((s) => s.index === i);

  function sortBy(k: IssueSort) {
    sort =
      k === "time" && sort === "time" ? "-time" : k === "time" && sort === "-time" ? "time" : k;
  }
  const sortMark = (k: IssueSort) =>
    k === "time" ? (sort === "time" ? " ↑" : sort === "-time" ? " ↓" : "") : sort === k ? " ↓" : "";

  const rows = $derived.by(() => {
    void version;
    const out: { i: number; e: EventItem | undefined }[] = [];
    for (let i = win.start; i < win.end; i++) out.push({ i, e: rowAt(i) });
    return out;
  });

  // Подсказка строки: текст события, канал quality и флаги
  function eventTitle(e: EventItem): string {
    const extra: string[] = [];
    if (e.channel) extra.push(`канал ${e.channel}`);
    for (const f of e.flags ?? []) extra.push(flagTitle(f));
    return extra.length ? `${e.message}\n${extra.join(" · ")}` : e.message;
  }

  const fileName = (idx: number) => app.files.find((f) => f.index === idx)?.name ?? "";
</script>

<svelte:window onkeydown={onKey} />

<div class="filters">
  <input
    type="search"
    placeholder="Поиск по описанию, svID, MAC, коду"
    aria-label="Поиск"
    value={qInput}
    oninput={onQ}
  />
  <select aria-label="Поток" bind:value={streamSel}>
    <option value="">Все потоки</option>
    {#if app.fileEvents > 0}<option value="-1">События файла (без потока)</option>{/if}
    {#each streamOpts as s (s.index)}
      <option value={String(s.index)}>{s.svid} · {sourceLabel(s.source, app.files)}</option>
    {/each}
  </select>
  <select aria-label="Код события" bind:value={codeSel}>
    <option value="">Все коды</option>
    {#each codes as c (c)}
      <option value={c}>{c} — {codeTitle(c)}</option>
    {/each}
  </select>
  <span class="sevs" role="group" aria-label="Серьёзность">
    {#each SEVERITIES as k (k)}
      <button
        type="button"
        class="toggle"
        aria-pressed={sev[k]}
        title={SEV_LONG[k]}
        onclick={() => (sev = { ...sev, [k]: !sev[k] })}
      >
        <i style:background={`var(--${SEV_CLASS[k]})`}></i>{SEV_SHORT[k]}
        <span class="mono">{sevCounts ? fmtN(sevCounts[k]) : "…"}</span>
      </button>
    {/each}
  </span>
  <RangeChip />
</div>

<div class="panel">
  <div class="tw">
    <div class="grid">
      <div class="row head" role="group" aria-label="Столбцы и сортировка">
        <div>
          <button type="button" class="sort" onclick={() => sortBy("sev")}
            >Серьёзность{sortMark("sev")}</button
          >
        </div>
        <div>
          <button type="button" class="sort" onclick={() => sortBy("code")}
            >Код{sortMark("code")}</button
          >
        </div>
        <div>
          <button type="button" class="sort" onclick={() => sortBy("stream")}
            >Поток{sortMark("stream")}</button
          >
        </div>
        <div>
          <button type="button" class="sort" onclick={() => sortBy("time")}
            >Начало{sortMark("time")}</button
          >
        </div>
        <div class="num">Длительность</div>
        <div class="num">Кадр №</div>
        <div>Описание</div>
        <div></div>
      </div>
      <div
        class="body"
        bind:this={scroller}
        onscroll={onScroll}
        tabindex="0"
        role="grid"
        aria-rowcount={count}
        aria-colcount={8}
        aria-busy={total === null}
        aria-label="События: j / k — выбор, Enter — открыть поток на месте события"
        aria-activedescendant={count ? `ev-row-${sel}` : undefined}
      >
        <div class="spacer" style:height={win.height + "px"}>
          {#each rows as r (r.i)}
            {@const e = r.e}
            <!-- svelte-ignore a11y_click_events_have_key_events — клавиатура обрабатывается на уровне таблицы (j/k/Enter) -->
            <div
              class={"row" + (r.i === sel ? " sel" : "")}
              id={`ev-row-${r.i}`}
              role="row"
              tabindex="-1"
              aria-rowindex={r.i + 1}
              aria-selected={r.i === sel}
              style:transform={`translateY(${win.top + (r.i - win.start) * ROW_H}px)`}
              onclick={() => {
                sel = r.i;
                openRow(r.i);
              }}
            >
              {#if e}
                {@const p = tsParts(e.start_ts, app.zone)}
                {@const st = streamOf(e.stream)}
                <div role="gridcell">
                  <span class={"pill " + SEV_CLASS[e.severity]}>{SEV_SHORT[e.severity]}</span>
                </div>
                <div role="gridcell">
                  <span class="code">{e.code}</span><span class="sub" title={codeTitle(e.code)}
                    >{#if e.channel}<span class="ch">канал {e.channel}</span>{" · "}{/if}{codeTitle(
                      e.code,
                    )}</span
                  >
                </div>
                <div role="gridcell">
                  <span class="mono">{e.svid || (e.stream < 0 ? "файл" : "—")}</span>
                  <span class="sub"
                    >{st
                      ? sourceLabel(st.source, app.files)
                      : sourceLabel(e.source, app.files)}</span
                  >
                </div>
                <div role="gridcell">
                  <span class="mono">{p.time}</span><span class="sub mono">{p.date}</span>
                </div>
                <div role="gridcell" class="num mono">
                  {e.end_ts > e.start_ts ? formatDuration(e.end_ts - e.start_ts) : "—"}
                  {#if e.count > 1}<span class="sub">×{fmtN(e.count)}</span>{/if}
                </div>
                <div role="gridcell" class="num" title={fileName(e.frame.file)}>
                  <span class="mono">{e.start_frame ? fmtN(e.start_frame) : "—"}</span>
                  {#if e.end_frame > e.start_frame}<span class="sub mono"
                      >… {fmtN(e.end_frame)}</span
                    >{/if}
                </div>
                <div role="gridcell" title={eventTitle(e)}>
                  <span class="desc"
                    >{#each e.flags ?? [] as f (f)}<span class="flag">{flagTitle(f)}</span
                      >{/each}{e.message}</span
                  >
                </div>
                <div role="gridcell" class="acts">
                  <WsButton event={e} small />
                  {#if e.stream >= 0}
                    <button
                      class="btn small"
                      type="button"
                      title="Осциллограмма на месте события"
                      onclick={(ev) => {
                        ev.stopPropagation();
                        app.openOsc(e.stream, oscWindow(e.start_ts, e.end_ts));
                      }}>Осц.</button
                    >
                  {/if}
                  <PcapButton
                    from={pcapWindow(e.start_ts, e.end_ts)[0]}
                    to={pcapWindow(e.start_ts, e.end_ts)[1]}
                    label="pcap"
                    title="Фрагмент pcap вокруг события: все кадры, поля по 40 % (не больше 60 с)"
                  />
                </div>
              {:else}
                <div role="gridcell" class="loading faint">…</div>
              {/if}
            </div>
          {/each}
        </div>
        {#if total === 0 || noneSev}
          <div class="empty">Нет событий под выбранные фильтры</div>
        {/if}
      </div>
    </div>
  </div>
  <div class="foot">
    <span>
      {#if error}<span class="err">Ошибка загрузки: {error}</span>
      {:else if total === null && !noneSev}Загрузка…
      {:else}Показано {fmtN(count)} из {fmtN(app.report?.events_total ?? 0)}{/if}
      {#if app.report?.overflow}
        · событий больше лимита памяти, сохранены счётчики{/if}
    </span>
    <span class="exp">
      Выгрузка всего отчёта:
      <a class="btn small" href={api.exportUrl(app.summary!.id, "xlsx")} download>xlsx</a>
      <a class="btn small" href={api.exportUrl(app.summary!.id, "json")} download>JSON</a>
      <a class="btn small" href={api.exportUrl(app.summary!.id, "csv")} download>CSV</a>
    </span>
  </div>
</div>

<style>
  .filters {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .filters input[type="search"],
  .filters select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 7px;
    padding: 6px 9px;
    font-size: 13px;
    max-width: 100%;
  }
  .filters input[type="search"] {
    width: 260px;
  }
  .filters select {
    max-width: 280px;
  }
  .sevs {
    display: inline-flex;
    gap: 6px;
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 14px;
    padding: 3px 10px;
    cursor: pointer;
    font-size: 12.5px;
  }
  .toggle[aria-pressed="false"] {
    opacity: 0.5;
  }
  .toggle i {
    width: 8px;
    height: 8px;
    border-radius: 50%;
  }
  .grid {
    min-width: 1170px;
    font-size: 13px;
  }
  .row {
    display: grid;
    grid-template-columns: 92px 176px 132px 124px 92px 96px minmax(220px, 1fr) 208px;
    align-items: start;
    height: 52px;
    border-bottom: 1px solid var(--grid);
  }
  .row > div {
    padding: 7px 10px;
    min-width: 0;
    overflow: hidden;
  }
  .head {
    height: auto;
    border-bottom: 1px solid var(--line);
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
  }
  .head > div {
    padding: 8px 10px;
    white-space: nowrap;
  }
  .sort {
    border: 0;
    background: none;
    padding: 0;
    cursor: pointer;
    color: inherit;
    font: inherit;
  }
  .sort:hover {
    color: var(--text);
  }
  .body {
    position: relative;
    overflow-y: auto;
    overflow-x: hidden;
    height: max(360px, calc(100dvh - 300px));
    contain: strict;
  }
  .body:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .spacer {
    position: relative;
  }
  .body .row {
    position: absolute;
    left: 0;
    right: 0;
    top: 0;
    cursor: pointer;
    will-change: transform;
  }
  .body .row:hover {
    background: var(--panel-2);
  }
  .body .row.sel {
    background: var(--accent-weak);
  }
  .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .desc {
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
    font-size: 12.5px;
    line-height: 1.35;
    overflow: hidden;
  }
  .flag {
    display: inline-block;
    font-size: 11px;
    line-height: 1.3;
    padding: 0 6px;
    margin-right: 6px;
    border-radius: 8px;
    background: var(--accent-weak);
    color: var(--accent-2);
  }
  .ch {
    font-family: var(--mono);
    color: var(--text);
  }
  .sub {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .acts {
    display: flex;
    gap: 4px;
    align-items: flex-start;
  }
  .loading {
    grid-column: 1 / -1;
  }
  .empty {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
  }
  .foot {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
    padding: 10px 14px;
    font-size: 12px;
    color: var(--muted);
    border-top: 1px solid var(--line);
    align-items: center;
  }
  .exp {
    display: inline-flex;
    gap: 6px;
    align-items: center;
  }
  .err {
    color: var(--err);
  }
</style>
