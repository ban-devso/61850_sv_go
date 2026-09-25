<script lang="ts">
  import { untrack } from "svelte";
  import { app } from "./lib/state.svelte";
  import Sidebar from "./components/Sidebar.svelte";
  import Header from "./components/Header.svelte";
  import Overview from "./components/Overview.svelte";
  import StreamView from "./components/StreamView.svelte";
  import EventsView from "./components/EventsView.svelte";
  import OscView from "./components/OscView.svelte";
  import NewAnalysis from "./components/NewAnalysis.svelte";
  import RunningPanel from "./components/RunningPanel.svelte";
  import Toasts from "./components/Toasts.svelte";
  import type { Tab } from "./lib/router";
  import { fmtN } from "./lib/time";

  let listLoaded = $state(false);

  $effect(() => {
    app.refreshList().then(() => (listLoaded = true));
  });

  // Без выбранного анализа открывается последний завершённый
  $effect(() => {
    if (!listLoaded || app.route.id) return;
    const last = untrack(() => app.analyses.find((a) => a.state === "done") ?? app.analyses[0]);
    if (last) app.navigate({ id: last.id, tab: "overview" }, true);
  });

  $effect(() => {
    const id = app.route.id;
    if (id) untrack(() => app.open(id));
  });

  // Пока в истории есть идущие анализы — обновлять список
  $effect(() => {
    if (!app.analyses.some((a) => a.state === "running")) return;
    const t = setInterval(() => app.refreshList(), 1500);
    return () => clearInterval(t);
  });

  // Системная тема: при смене перерисовать canvas
  $effect(() => {
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const on = () => app.themeTick++;
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  });

  const tabs: { k: Tab; l: string }[] = [
    { k: "overview", l: "Обзор" },
    { k: "stream", l: "Поток" },
    { k: "events", l: "События" },
    { k: "osc", l: "Осциллограмма" },
  ];
  let tabEls: HTMLButtonElement[] = $state([]);

  function tabKey(e: KeyboardEvent, i: number) {
    let j = -1;
    if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
    if (e.key === "ArrowLeft") j = (i + tabs.length - 1) % tabs.length;
    if (e.key === "Home") j = 0;
    if (e.key === "End") j = tabs.length - 1;
    if (j < 0) return;
    e.preventDefault();
    app.setTab(tabs[j].k);
    tabEls[j]?.focus();
  }

  const done = $derived(app.summary?.state === "done" && !!app.report);
  const eventsTotal = $derived(app.report?.events_total ?? 0);
</script>

<div class="app">
  <Sidebar />
  <main>
    {#if !app.route.id}
      <div class="panel welcome">
        <div class="panel-b">
          <h1>Анализ SV-потоков IEC 61850-9-2</h1>
          <p class="muted">
            Загрузите дамп .pcap или .pcapng — например, пару eth0 / eth1 с двух сетей PRP — или
            укажите путь к файлам на диске.
          </p>
          <button class="btn primary" type="button" onclick={() => (app.modalOpen = true)}>
            + Новый анализ
          </button>
        </div>
      </div>
    {:else if app.loadError && !app.summary}
      <div class="error-box" role="alert">Анализ не загрузился: {app.loadError}</div>
    {:else if !app.summary}
      <div class="empty" aria-busy="true">Загрузка…</div>
    {:else if app.summary.state === "running"}
      <RunningPanel summary={app.summary} />
    {:else if app.summary.state !== "done"}
      <div class="error-box" role="alert">
        <b>{app.summary.state === "canceled" ? "Анализ прерван" : "Анализ завершился с ошибкой"}</b>
        {#if app.summary.error}: {app.summary.error}{/if}
      </div>
    {:else if done}
      <Header />
      <div class="tabs" role="tablist" aria-label="Разделы анализа">
        {#each tabs as t, i (t.k)}
          <button
            bind:this={tabEls[i]}
            role="tab"
            type="button"
            id={"tab-" + t.k}
            aria-controls={"panel-" + t.k}
            aria-selected={app.route.tab === t.k}
            tabindex={app.route.tab === t.k ? 0 : -1}
            onclick={() => app.setTab(t.k)}
            onkeydown={(e) => tabKey(e, i)}
          >
            {t.l}{#if t.k === "events"}<span class="cnt">{fmtN(eventsTotal)}</span>{/if}
          </button>
        {/each}
      </div>
      {#if app.route.tab === "overview"}
        <div role="tabpanel" id="panel-overview" aria-labelledby="tab-overview">
          <Overview />
        </div>
      {:else if app.route.tab === "stream"}
        <div role="tabpanel" id="panel-stream" aria-labelledby="tab-stream">
          <StreamView />
        </div>
      {:else if app.route.tab === "osc"}
        <div role="tabpanel" id="panel-osc" aria-labelledby="tab-osc">
          <OscView />
        </div>
      {:else}
        <div role="tabpanel" id="panel-events" aria-labelledby="tab-events">
          <EventsView />
        </div>
      {/if}
    {/if}
  </main>
</div>

{#if app.modalOpen}
  <NewAnalysis />
{/if}
<Toasts />

<style>
  .welcome h1 {
    margin: 4px 0 8px;
    font-size: 19px;
  }
  .welcome p {
    margin: 0 0 14px;
    max-width: 640px;
  }
</style>
