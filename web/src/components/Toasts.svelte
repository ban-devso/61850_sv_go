<script lang="ts">
  import { app } from "../lib/state.svelte";
  import { copyText } from "./WsButton.svelte";

  async function copy(text: string) {
    const ok = await copyText(text);
    app.toast(ok ? "Скопировано" : "Не удалось скопировать: выделите текст вручную", { ms: 2000 });
  }
</script>

<div class="toasts" role="status" aria-live="polite">
  {#each app.toasts as t (t.id)}
    <div class="toast">
      <div class="row">
        <span>{t.text}</span>
        <button type="button" class="x" aria-label="Закрыть" onclick={() => app.dismiss(t.id)}
          >✕</button
        >
      </div>
      {#if t.code}<code>{t.code}</code>{/if}
      {#each t.extra ?? [] as x (x.label)}
        <div class="extra">
          <span>{x.label}:</span>
          <code>{x.text}</code>
          <button type="button" class="btn small" onclick={() => copy(x.text)}>Копировать</button>
        </div>
      {/each}
    </div>
  {/each}
</div>

<style>
  .toasts {
    position: fixed;
    right: 16px;
    bottom: calc(16px + env(safe-area-inset-bottom, 0px));
    z-index: 60;
    display: flex;
    flex-direction: column;
    gap: 8px;
    align-items: flex-end;
    pointer-events: none;
  }
  .toast {
    pointer-events: auto;
    background: var(--text);
    color: var(--bg);
    border-radius: 8px;
    padding: 10px 14px;
    max-width: min(520px, calc(100vw - 32px));
    font-size: 13px;
    box-shadow: var(--shadow);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .row {
    display: flex;
    gap: 10px;
    justify-content: space-between;
    align-items: flex-start;
  }
  code {
    font-family: var(--mono);
    font-size: 12px;
    user-select: all;
    word-break: break-all;
  }
  .x {
    border: 0;
    background: none;
    color: inherit;
    cursor: pointer;
    opacity: 0.7;
  }
  .extra {
    display: flex;
    flex-direction: column;
    gap: 4px;
    border-top: 1px solid color-mix(in srgb, var(--bg) 25%, transparent);
    padding-top: 6px;
    align-items: flex-start;
  }
  .extra .btn {
    background: transparent;
    color: inherit;
    border-color: color-mix(in srgb, var(--bg) 40%, transparent);
  }
</style>
