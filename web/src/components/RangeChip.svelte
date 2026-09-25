<script lang="ts">
  import { app } from "../lib/state.svelte";
  import { formatClock, formatDuration } from "../lib/time";
</script>

{#if app.range}
  <span class="chip">
    Интервал {formatClock(app.range[0], app.zone)} – {formatClock(app.range[1], app.zone)}
    · {formatDuration(app.range[1] - app.range[0])}
    <button type="button" aria-label="Сбросить интервал" onclick={() => (app.range = null)}
      >✕</button
    >
  </span>
{/if}
