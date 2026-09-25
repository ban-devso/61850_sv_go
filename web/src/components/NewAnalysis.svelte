<script lang="ts">
  import { onMount } from "svelte";
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { fmtN, formatBytes } from "../lib/time";
  import { plural } from "../lib/codes";
  import type { AnalysisSummary, Progress } from "../lib/types";
  import ProgressView from "./ProgressView.svelte";

  type Mode = "files" | "local";
  let mode = $state<Mode>("files");
  let files = $state<File[]>([]);
  let pathsText = $state("");
  let over = $state(false);

  let running = $state(false);
  let isUpload = $state(false);
  let progress = $state<Progress | null>(null);
  let sent = $state(0);
  let sentTotal = $state(0);
  let error = $state<string | null>(null);
  let id: string | null = null;
  let upload: api.Upload | null = null;
  let watchCtl: AbortController | null = null;

  let dialog: HTMLDivElement;
  let prevFocus: HTMLElement | null = null;

  onMount(() => {
    prevFocus = document.activeElement as HTMLElement | null;
    dialog.querySelector<HTMLElement>("[data-autofocus]")?.focus();
    return () => prevFocus?.focus?.();
  });

  const ACCEPT = /\.(pcap|pcapng|cap)$/i;

  function addFiles(list: FileList | File[] | null | undefined) {
    if (!list) return;
    const add = [...list].filter(
      (f) => ACCEPT.test(f.name) || f.type === "application/vnd.tcpdump.pcap",
    );
    const skipped = [...list].length - add.length;
    if (skipped) app.toast(`Пропущено ${skipped}: нужны файлы .pcap, .pcapng или .cap`);
    const names = new Set(files.map((f) => f.name));
    files = [...files, ...add.filter((f) => !names.has(f.name))];
  }

  function drop(e: DragEvent) {
    e.preventDefault();
    over = false;
    addFiles(e.dataTransfer?.files);
  }

  const paths = $derived(
    pathsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const canStart = $derived(mode === "files" ? files.length > 0 : paths.length > 0);
  const sizeTotal = $derived(files.reduce((a, f) => a + f.size, 0));
  const title = $derived(mode === "files" ? files.map((f) => f.name).join(", ") : paths.join(", "));

  async function start() {
    if (!canStart || running) return;
    error = null;
    running = true;
    progress = null;
    sent = 0;
    try {
      if (mode === "files") {
        isUpload = true;
        sentTotal = sizeTotal;
        upload = api.uploadFiles(files, (s, t) => {
          sent = s;
          if (t) sentTotal = t;
        });
        id = await upload.id;
      } else {
        isUpload = false;
        id = (await api.startLocal(paths)).id;
      }
      app.refreshList();
      watchCtl = new AbortController();
      await api.watchAnalysis(
        id,
        {
          progress: (p) => (progress = p),
          done: (s) => finished(s),
          error: (m) => fail(m),
        },
        watchCtl.signal,
      );
    } catch (e) {
      fail(e instanceof Error ? e.message : String(e));
    }
  }

  function finished(s: AnalysisSummary) {
    running = false;
    const r = s.report;
    app.modalOpen = false;
    app.navigate({ id: s.id, tab: "overview" });
    app.finished(s);
    if (r) {
      const n = (v: number, a: string, b: string, c: string) => `${fmtN(v)} ${plural(v, a, b, c)}`;
      app.toast(
        `Анализ завершён: ${n(r.streams_total, "поток", "потока", "потоков")}, ` +
          `${n(r.counts_by_severity.E, "ошибка", "ошибки", "ошибок")}, ` +
          `${n(r.counts_by_severity.W, "предупреждение", "предупреждения", "предупреждений")}`,
      );
    }
  }

  function fail(m: string) {
    running = false;
    if (m !== "прервано") error = m;
    app.refreshList();
  }

  async function stop() {
    watchCtl?.abort();
    upload?.abort();
    if (id) {
      try {
        await api.cancelAnalysis(id);
      } catch {
        /* уже завершён */
      }
    }
    running = false;
    app.refreshList();
    app.toast("Анализ прерван");
    app.modalOpen = false;
  }

  // Скрыть окно, не прерывая анализ: он останется в истории
  function hide() {
    if (running && isUpload && !progress) {
      // отправка ещё идёт из этой вкладки — закрытие окна её не прерывает
      app.toast("Загрузка продолжается, анализ появится в истории");
    }
    watchCtl?.abort();
    app.modalOpen = false;
    if (id) app.navigate({ id, tab: "overview" });
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      if (running) hide();
      else app.modalOpen = false;
    }
    // Фокус не уходит из окна
    if (e.key === "Tab") {
      const f = [
        ...dialog.querySelectorAll<HTMLElement>(
          "button:not([disabled]), input, textarea, [tabindex='0'], label.btn",
        ),
      ];
      if (!f.length) return;
      const first = f[0];
      const last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }
</script>

<div class="overlay" role="presentation" onkeydown={onKey}>
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="m-title" bind:this={dialog}>
    <h2 id="m-title">Новый анализ</h2>
    {#if !running}
      <div class="seg mode" role="group" aria-label="Источник">
        <button
          type="button"
          aria-pressed={mode === "files"}
          onclick={() => (mode = "files")}
          data-autofocus>Загрузить файлы</button
        >
        <button type="button" aria-pressed={mode === "local"} onclick={() => (mode = "local")}
          >Путь на диске</button
        >
      </div>
      {#if mode === "files"}
        <p class="muted hint">Файл читается потоком прямо из загрузки и на диск не сохраняется.</p>
        <div
          class={"drop" + (over ? " over" : "")}
          role="region"
          aria-label="Область для перетаскивания файлов"
          ondragenter={(e) => {
            e.preventDefault();
            over = true;
          }}
          ondragover={(e) => {
            e.preventDefault();
            over = true;
          }}
          ondragleave={() => (over = false)}
          ondrop={drop}
        >
          <div>Перетащите сюда <b>.pcap</b> или <b>.pcapng</b></div>
          <div class="muted small">
            Можно пару файлов с двух сетей PRP, например eth0_… и eth1_…
          </div>
          <label class="btn">
            <input
              type="file"
              accept=".pcap,.pcapng,.cap"
              multiple
              class="sr-only"
              onchange={(e) => {
                addFiles((e.target as HTMLInputElement).files);
                (e.target as HTMLInputElement).value = "";
              }}
            />
            Выбрать файлы
          </label>
        </div>
        {#if files.length}
          <ul class="picked">
            {#each files as f (f.name)}
              <li>
                <span class="mono">{f.name}</span>
                <span class="muted">{formatBytes(f.size)}</span>
                <button
                  type="button"
                  class="x"
                  aria-label={`Убрать ${f.name}`}
                  onclick={() => (files = files.filter((x) => x !== f))}>✕</button
                >
              </li>
            {/each}
          </ul>
        {/if}
      {:else}
        <p class="muted hint">
          Анализ файлов на машине, где запущен svanalyzer: при увеличении графиков доступны кадры
          поштучно, JSON можно сохранить рядом с дампом.
        </p>
        <label class="lbl" for="m-paths">Абсолютные пути, по одному в строке</label>
        <textarea
          id="m-paths"
          rows="3"
          spellcheck="false"
          placeholder="/data/dumps/eth0_dump_01_48_22_01-11-2022.pcap&#10;/data/dumps/eth1_dump_01_48_22_01-11-2022.pcap"
          bind:value={pathsText}></textarea>
      {/if}
      {#if error}<div class="error-box" role="alert">{error}</div>{/if}
      <div class="modal-f">
        <button class="btn" type="button" onclick={() => (app.modalOpen = false)}>Отмена</button>
        <button class="btn primary" type="button" disabled={!canStart} onclick={start}
          >Анализировать</button
        >
      </div>
    {:else}
      <div class="mono fname" {title}>{title}</div>
      <ProgressView {progress} upload={isUpload} {sent} {sentTotal} />
      <div class="modal-f">
        <button class="btn" type="button" onclick={hide} data-autofocus>Скрыть</button>
        <button class="btn danger" type="button" onclick={stop}>Остановить</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: color-mix(in srgb, #000 45%, transparent);
    display: grid;
    place-items: center;
    padding: 16px;
    z-index: 50;
  }
  .modal {
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 12px;
    box-shadow: var(--shadow);
    width: min(600px, 100%);
    padding: 18px;
    max-height: calc(100dvh - 32px);
    overflow: auto;
  }
  h2 {
    margin: 0 0 10px;
    font-size: 16px;
  }
  .hint {
    font-size: 13px;
    margin: 10px 0 0;
  }
  .small {
    font-size: 12.5px;
  }
  .drop {
    margin-top: 12px;
    border: 2px dashed var(--line);
    border-radius: 10px;
    padding: 26px 16px;
    text-align: center;
    display: flex;
    flex-direction: column;
    gap: 10px;
    align-items: center;
  }
  .drop.over {
    border-color: var(--accent);
    background: var(--accent-weak);
  }
  .drop label:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .picked {
    list-style: none;
    padding: 0;
    margin: 12px 0 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .picked li {
    display: flex;
    gap: 10px;
    align-items: center;
    font-size: 13px;
  }
  .picked .mono {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .x {
    border: 0;
    background: none;
    cursor: pointer;
    color: var(--muted);
  }
  .lbl {
    display: block;
    font-size: 12.5px;
    color: var(--muted);
    margin: 12px 0 4px;
  }
  textarea {
    width: 100%;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 7px;
    padding: 8px;
    font-family: var(--mono);
    font-size: 12.5px;
    resize: vertical;
  }
  .error-box {
    margin-top: 12px;
  }
  .fname {
    margin-top: 6px;
    word-break: break-all;
  }
  .modal-f {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 16px;
  }
</style>
