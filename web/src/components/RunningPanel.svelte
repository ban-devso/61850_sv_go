<script lang="ts">
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import type { AnalysisSummary, Progress } from "../lib/types";
  import ProgressView from "./ProgressView.svelte";

  let { summary }: { summary: AnalysisSummary } = $props();
  let progress = $state<Progress | null>(null);
  let error = $state<string | null>(null);

  $effect(() => {
    const id = summary.id;
    progress = summary.progress ?? null;
    const ctl = new AbortController();
    api.watchAnalysis(
      id,
      {
        progress: (p) => (progress = p),
        done: (s) => app.finished(s),
        error: (m) => {
          error = m;
          app.open(id);
          app.refreshList();
        },
      },
      ctl.signal,
    );
    return () => ctl.abort();
  });

  async function stop() {
    try {
      await api.cancelAnalysis(summary.id);
    } catch (e) {
      app.toast("Не удалось прервать: " + (e instanceof Error ? e.message : e));
    }
  }
</script>

<div class="panel">
  <div class="panel-h"><h2>Идёт анализ</h2></div>
  <div class="panel-b">
    <div class="mono">{summary.name}</div>
    <ProgressView {progress} />
    {#if error}<div class="error-box" role="alert">{error}</div>{/if}
    <div class="f"><button class="btn danger" type="button" onclick={stop}>Остановить</button></div>
  </div>
</div>

<style>
  .f {
    display: flex;
    justify-content: flex-end;
    margin-top: 12px;
  }
</style>
