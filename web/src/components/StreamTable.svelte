<script lang="ts">
  import { app } from "../lib/state.svelte";
  import { SYNC_CLASS, SYNC_TITLES } from "../lib/codes";
  import { qualityShort } from "../lib/quality";
  import { compareText, sourceLabel, worst } from "../lib/streams";
  import { fmtD, fmtN, formatDuration } from "../lib/time";
  import type { SevCounts, Stream } from "../lib/types";

  let { perStream }: { perStream: Map<number, SevCounts> } = $props();

  type Key =
    | "svid"
    | "src"
    | "dst"
    | "vlan"
    | "rate"
    | "noasdu"
    | "source"
    | "sync"
    | "quality"
    | "frames"
    | "pauses"
    | "phase"
    | "E"
    | "W"
    | "I";

  const cnt = (s: Stream) => perStream.get(s.index) ?? { E: 0, W: 0, I: 0 };

  const COLS: {
    k: Key;
    l: string;
    title?: string;
    num?: boolean;
    v: (s: Stream) => number | string;
  }[] = [
    { k: "svid", l: "Поток", v: (s) => s.svid },
    { k: "src", l: "Источник", v: (s) => s.src },
    { k: "dst", l: "Назначение", v: (s) => s.dst },
    { k: "vlan", l: "VLAN · приор.", v: (s) => (s.vlan_id ?? -1) * 10 + (s.vlan_priority ?? 0) },
    { k: "rate", l: "Частота", num: true, v: (s) => s.rate },
    { k: "noasdu", l: "noASDU", num: true, v: (s) => s.noasdu },
    { k: "source", l: "Сеть", v: (s) => sourceLabel(s.source, app.files) },
    { k: "sync", l: "smpSynch", v: (s) => s.sync.last * 100 + s.sync.changes },
    {
      k: "quality",
      l: "quality",
      title: "Доля ASDU с invalid/reserved или questionable хотя бы в одном канале",
      v: (s) => qualityRank(s),
    },
    { k: "frames", l: "Кадры", num: true, v: (s) => s.frames },
    {
      k: "pauses",
      l: "Паузы",
      num: true,
      title: "Разрывы потока по времени",
      v: (s) => s.timing.pauses,
    },
    {
      k: "phase",
      l: "φ",
      num: true,
      title: "Фаза smpCnt = 0 относительно секунды, медиана",
      v: (s) => s.phase.median_ns,
    },
    { k: "E", l: "Ошибки", num: true, v: (s) => cnt(s).E * 1e6 + cnt(s).W * 1e3 + cnt(s).I },
    { k: "W", l: "Предупр.", num: true, v: (s) => cnt(s).W },
    { k: "I", l: "Инфо", num: true, v: (s) => cnt(s).I },
  ];

  let sort = $state<{ k: Key; d: 1 | -1 }>({ k: "E", d: -1 });

  const rows = $derived.by(() => {
    const col = COLS.find((c) => c.k === sort.k)!;
    return [...app.streams].sort((a, b) => {
      const x = col.v(a);
      const y = col.v(b);
      const r = typeof x === "string" ? compareText(x, String(y)) : x - (y as number);
      return r * sort.d || compareText(a.svid, b.svid) || a.index - b.index;
    });
  });

  function setSort(k: Key) {
    sort = {
      k,
      d: sort.k === k ? (sort.d === 1 ? -1 : 1) : COLS.find((c) => c.k === k)!.num ? -1 : 1,
    };
  }

  function open(s: Stream) {
    app.openStream(s.index);
  }

  function key(e: KeyboardEvent, s: Stream) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      open(s);
    }
  }

  function ariaSort(k: Key): "ascending" | "descending" | "none" {
    return sort.k === k ? (sort.d === 1 ? "ascending" : "descending") : "none";
  }

  const samplesPerPeriod = (s: Stream) => (s.rate > 0 ? s.rate / 50 : 0);

  // Сортировка по quality: сначала invalid, затем questionable и флаги
  function qualityRank(s: Stream): number {
    const q = s.dataset?.quality;
    if (!q || !q.asdus) return -1;
    const flags = qualityShort(q).cls === "info" ? 1 : 0;
    return (q.invalid / q.asdus) * 1e4 + (q.questionable / q.asdus) * 1e2 + flags;
  }

  // Подстрока колонки quality: derived, Simulate, HSR, gmIdentity
  function qualitySub(s: Stream): string {
    const out: string[] = [];
    const d = s.dataset?.quality?.derived_channels;
    if (d?.length) out.push(`derived ${d.join(",")}`);
    if (s.identity?.simulate_frames) out.push("Simulate");
    if (s.dataset?.hsr?.frames) out.push("HSR");
    const gm = s.identity?.gm_identities;
    if (gm?.length) out.push(gm.length > 1 ? `gm ×${gm.length}` : `gm ${gm[0]}`);
    return out.join(" · ");
  }
</script>

<div class="tw">
  <table aria-label="Потоки">
    <thead>
      <tr>
        <th class="stripe" aria-hidden="true"></th>
        {#each COLS as c (c.k)}
          <th class={c.num ? "num" : ""} aria-sort={ariaSort(c.k)} title={c.title}>
            <button type="button" class="sort" onclick={() => setSort(c.k)}>
              {c.l}{sort.k === c.k ? (sort.d > 0 ? " ↑" : " ↓") : ""}
            </button>
          </th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each rows as s (s.index)}
        {@const c = cnt(s)}
        {@const w = worst(c)}
        <tr tabindex="0" onclick={() => open(s)} onkeydown={(e) => key(e, s)}>
          <td class="stripe"><i class={w === "E" ? "err" : w === "W" ? "warn" : ""}></i></td>
          <td><span class="mono">{s.svid}</span><span class="sub mono">APPID {s.appid}</span></td>
          <td><span class="mono">{s.src}</span><span class="sub">{s.src_vendor || "—"}</span></td>
          <td class="mono">{s.dst}</td>
          <td>
            {#if s.vlan_id === null}<span class="faint">нет тега</span>{:else}
              <span class="mono">{s.vlan_id}</span> · <span class="mono">{s.vlan_priority}</span>
            {/if}
          </td>
          <td class="num">
            <span class="mono">{fmtN(s.rate)} Гц</span>
            <span class="sub mono">{fmtN(samplesPerPeriod(s))} отсч./период</span>
          </td>
          <td class="num mono">{s.noasdu}</td>
          <td>
            <span class={s.source.file < 0 ? "pill ok" : "mono"}
              >{sourceLabel(s.source, app.files)}</span
            >
            {#if s.prp.rct && s.source.file < 0}
              <span class="sub">только A {fmtN(s.prp.only_a)} · только B {fmtN(s.prp.only_b)}</span>
            {/if}
          </td>
          <td>
            <span class={"pill " + (SYNC_CLASS[s.sync.last] ?? "info")}
              >{SYNC_TITLES[s.sync.last] ?? s.sync.last}</span
            >
            {#if s.sync.changes > 0}<span class="sub">смен: {s.sync.changes}</span>{/if}
          </td>
          <td>
            {#if qualityShort(s.dataset?.quality).cls}
              {@const qs = qualityShort(s.dataset?.quality)}
              <span class={"pill " + qs.cls}>{qs.text}</span>
            {:else}<span class="faint">—</span>{/if}
            {#if qualitySub(s)}<span class="sub mono">{qualitySub(s)}</span>{/if}
          </td>
          <td class="num mono">{fmtN(s.frames)}</td>
          <td class="num">
            <span class={"mono " + (s.timing.pauses ? "cnt-err" : "zero")}>{s.timing.pauses}</span>
            {#if s.timing.pauses}<span class="sub mono"
                >{formatDuration(s.timing.pause_time_ns)}</span
              >{/if}
          </td>
          <td class="num mono"
            >{s.phase.samples ? fmtD(s.phase.median_ns / 1000, 1) + " мкс" : "—"}</td
          >
          <td class={"num mono " + (c.E ? "cnt-err" : "zero")}>{fmtN(c.E)}</td>
          <td class={"num mono " + (c.W ? "cnt-warn" : "zero")}>{fmtN(c.W)}</td>
          <td class={"num mono " + (c.I ? "" : "zero")}>{fmtN(c.I)}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  td {
    white-space: nowrap;
  }
  tr:focus-visible td {
    background: var(--accent-weak);
  }
  tr:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .pill {
    font-family: var(--mono);
  }
</style>
