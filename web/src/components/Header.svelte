<script lang="ts">
  import { app, type Theme } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { plural } from "../lib/codes";
  import { fmtN, formatBytes, formatDuration, formatTs } from "../lib/time";

  const s = $derived(app.summary!);
  const r = $derived(app.report!);
  const svFrames = $derived(r.files.reduce((a, f) => a + f.sv_frames, 0));
  const size = $derived(r.files.reduce((a, f) => a + f.size, 0));
  const span = $derived(app.span);

  const themes: { k: Theme; l: string; t: string }[] = [
    { k: "auto", l: "Авто", t: "Тема как в системе" },
    { k: "light", l: "Светлая", t: "Светлая тема" },
    { k: "dark", l: "Тёмная", t: "Тёмная тема" },
  ];

  let saving = $state(false);
  async function save() {
    saving = true;
    try {
      const res = await api.saveAnalysis(s.id);
      app.toast("JSON отчёта сохранён рядом с дампом:", { code: res.path, ms: 7000 });
    } catch (e) {
      app.toast("Не удалось сохранить: " + (e instanceof Error ? e.message : e));
    } finally {
      saving = false;
    }
  }
</script>

<header class="top">
  <div class="title">
    <h1>{s.name}</h1>
    <div class="meta">
      {#if span}
        <span>{formatTs(span[0], app.zone)} {app.zone.label}</span>
        <span>длительность {formatDuration(span[1] - span[0])}</span>
      {/if}
      <span>
        {r.files.length}
        {plural(r.files.length, "файл", "файла", "файлов")} · {formatBytes(size)}
      </span>
      <span>{fmtN(svFrames)} кадров SV</span>
      {#if r.overflow}
        <span class="pill warn" title="Событий больше лимита памяти: сохранены счётчики"
          >события сверх лимита</span
        >
      {/if}
    </div>
  </div>
  <div class="tools">
    <div class="seg" role="group" aria-label="Часовой пояс">
      <button
        type="button"
        aria-pressed={app.tzMode === "analysis"}
        title={`Пояс анализа: ${app.zoneAnalysis.kind === "iana" ? app.zoneAnalysis.name : app.zoneAnalysis.label}`}
        onclick={() => app.setTz("analysis")}>{app.zoneAnalysis.label}</button
      >
      <button type="button" aria-pressed={app.tzMode === "utc"} onclick={() => app.setTz("utc")}
        >UTC</button
      >
    </div>
    <div class="seg" role="group" aria-label="Тема">
      {#each themes as t (t.k)}
        <button
          type="button"
          aria-pressed={app.theme === t.k}
          title={t.t}
          onclick={() => app.setTheme(t.k)}>{t.l}</button
        >
      {/each}
    </div>
    <a class="btn" href={api.exportUrl(s.id, "xlsx")} download>Экспорт xlsx</a>
    <a class="btn" href={api.exportUrl(s.id, "json")} download>JSON</a>
    <a class="btn" href={api.exportUrl(s.id, "csv")} download>CSV</a>
    {#if s.source === "local"}
      <button
        class="btn"
        type="button"
        disabled={saving}
        onclick={save}
        title="Сохранить JSON отчёта рядом с первым дампом">Сохранить JSON</button
      >
    {/if}
  </div>
</header>

<style>
  .top {
    display: flex;
    flex-wrap: wrap;
    gap: 12px 20px;
    align-items: flex-start;
    justify-content: space-between;
  }
  .title {
    min-width: 0;
  }
  h1 {
    margin: 0;
    font-size: 19px;
    font-weight: 600;
    letter-spacing: -0.01em;
    font-family: var(--mono);
    word-break: break-all;
  }
  .meta {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 14px;
    margin-top: 4px;
    color: var(--muted);
    font-size: 13px;
    align-items: center;
  }
  .tools {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    align-items: center;
  }
</style>
