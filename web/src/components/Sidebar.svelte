<script lang="ts">
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import type { AnalysisListItem } from "../lib/types";
  import { plural } from "../lib/codes";

  const STATE_TEXT: Record<string, string> = {
    running: "идёт анализ",
    done: "готов",
    failed: "ошибка",
    canceled: "прерван",
  };

  const created = new Intl.DateTimeFormat("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });

  function meta(a: AnalysisListItem): string {
    const parts: string[] = [];
    parts.push(`${a.files.length} ${plural(a.files.length, "файл", "файла", "файлов")}`);
    if (a.source === "local") parts.push("с диска");
    if (a.state === "running" && a.progress?.stage === "queued") {
      parts.push("в очереди");
    } else if (a.state === "running" && a.progress?.total_bytes > 0) {
      parts.push(`${Math.floor((a.progress.bytes / a.progress.total_bytes) * 100)} %`);
    } else parts.push(STATE_TEXT[a.state] ?? a.state);
    const d = new Date(a.created_ts ? a.created_ts / 1e6 : a.created);
    if (!Number.isNaN(d.getTime())) parts.push(created.format(d));
    return parts.join(" · ");
  }

  let version = $state("");
  $effect(() => {
    const ctl = new AbortController();
    api
      .getVersion(ctl.signal)
      .then((v) => (version = `${v.name} ${v.version}`))
      .catch(() => {
        /* сервер недоступен — версия не показывается */
      });
    return () => ctl.abort();
  });

  async function remove(a: AnalysisListItem) {
    if (a.state === "running" && !confirm(`Анализ «${a.name}» ещё идёт. Прервать и удалить?`))
      return;
    try {
      await api.deleteAnalysis(a.id);
      if (app.route.id === a.id) {
        app.summary = null;
        app.navigate({ id: null, tab: "overview" });
      }
      await app.refreshList();
    } catch (e) {
      app.toast("Не удалось удалить: " + (e instanceof Error ? e.message : e));
    }
  }
</script>

<aside class="side" aria-label="Анализы">
  <div class="brand">
    <div class="brand-mark" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 20 20"
        ><path
          d="M1 10 Q3.5 2 6 10 T11 10 T16 10 T19 10"
          fill="none"
          stroke="currentColor"
          stroke-width="1.8"
        /><circle cx="6" cy="10" r="1.4" fill="currentColor" /><circle
          cx="11"
          cy="10"
          r="1.4"
          fill="currentColor"
        /><circle cx="16" cy="10" r="1.4" fill="currentColor" /></svg
      >
    </div>
    <div><b>SV Анализатор</b><span>IEC 61850-9-2 · pcap / pcapng</span></div>
  </div>
  <button class="btn primary" type="button" onclick={() => (app.modalOpen = true)}>
    + Новый анализ
  </button>
  <div class="hist-wrap">
    <h3 id="hist-h">Анализы</h3>
    {#if app.analyses.length === 0}
      <p class="faint none">Анализов пока нет</p>
    {:else}
      <ul class="hist" aria-labelledby="hist-h">
        {#each app.analyses as a (a.id)}
          <li>
            <button
              type="button"
              class="open"
              aria-current={app.route.id === a.id ? "page" : undefined}
              onclick={() => app.navigate({ id: a.id, tab: "overview" })}
            >
              <span class="n">{a.name}</span>
              <span class="m">
                {#if a.state === "running"}<span class="dot info run" aria-hidden="true"
                  ></span>{/if}
                {#if a.state === "failed"}<span class="dot err" aria-hidden="true"></span>{/if}
                {meta(a)}
              </span>
            </button>
            <button
              type="button"
              class="del"
              title="Удалить из истории"
              aria-label={`Удалить анализ ${a.name}`}
              onclick={() => remove(a)}>✕</button
            >
          </li>
        {/each}
      </ul>
    {/if}
  </div>
  <div class="side-foot">
    <p>
      На вкладке «События»: <kbd>j</kbd> <kbd>k</kbd> — по событиям, <kbd>Enter</kbd> — открыть поток.
    </p>
    <p>На графиках: выделение мышью — увеличить, двойной клик — весь поток.</p>
    {#if version}<p class="ver" title="Версия сборки">{version}</p>{/if}
  </div>
</aside>

<style>
  .side {
    background: var(--panel);
    border-right: 1px solid var(--line);
    padding: 18px 16px;
    display: flex;
    flex-direction: column;
    gap: 18px;
    position: sticky;
    top: 0;
    align-self: start;
    height: 100dvh;
    overflow: auto;
  }
  .brand {
    display: flex;
    gap: 10px;
    align-items: center;
  }
  .brand-mark {
    width: 30px;
    height: 30px;
    border-radius: 7px;
    background: var(--accent);
    color: var(--on-accent);
    display: grid;
    place-items: center;
    flex: none;
  }
  .brand-mark svg {
    display: block;
  }
  .brand b {
    display: block;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .brand span {
    display: block;
    font-size: 12px;
    color: var(--muted);
  }
  h3 {
    margin: 0;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--faint);
  }
  .none {
    font-size: 12.5px;
    margin: 8px 0 0;
  }
  .hist {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin: 8px 0 0;
    padding: 0;
    list-style: none;
  }
  .hist li {
    position: relative;
  }
  .open {
    width: 100%;
    text-align: left;
    border: 1px solid transparent;
    background: none;
    border-radius: 7px;
    padding: 8px 26px 8px 9px;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .open:hover {
    background: var(--panel-2);
  }
  .open[aria-current="page"] {
    background: var(--accent-weak);
    border-color: color-mix(in srgb, var(--accent) 35%, transparent);
  }
  .n {
    font-family: var(--mono);
    font-size: 12px;
    word-break: break-all;
  }
  .m {
    font-size: 12px;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 5px;
  }
  .run {
    animation: pulse 1s ease-in-out infinite alternate;
  }
  @keyframes pulse {
    to {
      opacity: 0.3;
    }
  }
  .del {
    position: absolute;
    right: 4px;
    top: 6px;
    border: 0;
    background: none;
    color: var(--faint);
    cursor: pointer;
    border-radius: 50%;
    width: 20px;
    height: 20px;
    line-height: 1;
    font-size: 11px;
    opacity: 0;
  }
  .hist li:hover .del,
  .del:focus-visible {
    opacity: 1;
  }
  .del:hover {
    color: var(--err);
    background: var(--panel);
  }
  .side-foot {
    margin-top: auto;
    font-size: 12px;
    color: var(--muted);
    border-top: 1px solid var(--line);
    padding-top: 12px;
  }
  .side-foot p {
    margin: 0 0 6px;
  }
  .side-foot .ver {
    margin: 10px 0 0;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--faint);
  }
  @media (max-width: 860px) {
    .side {
      position: static;
      height: auto;
      border-right: 0;
      border-bottom: 1px solid var(--line);
    }
    .side-foot,
    .hist-wrap {
      display: none;
    }
  }
  @media (hover: none) {
    .del {
      opacity: 1;
    }
  }
</style>
