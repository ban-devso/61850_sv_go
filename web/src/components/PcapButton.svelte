<script lang="ts">
  // Скачивание фрагмента pcap [06, «Фрагмент pcap»]: ссылкой (а не fetch в
  // память), после быстрой проверки пределов — ошибки 400/409 сервер
  // отдаёт до тела, их текст показывается тостом.
  import { app } from "../lib/state.svelte";
  import * as api from "../lib/api";
  import { formatDuration } from "../lib/time";
  import { PCAP_MAX_NS } from "../lib/wave";

  let {
    from,
    to,
    stream,
    label,
    title = "",
    small = true,
  }: {
    from: number;
    to: number;
    /** Только кадры потока; не задан — весь трафик интервала. */
    stream?: number;
    label: string;
    title?: string;
    small?: boolean;
  } = $props();

  let busy = $state(false);

  const noFile = $derived(!app.summary?.detail);
  const tooLong = $derived(to - from > PCAP_MAX_NS);
  const why = $derived(
    noFile
      ? "Нет данных файла: анализ загрузки без временной копии — фрагмент недоступен"
      : tooLong
        ? `Интервал ${formatDuration(to - from)} длиннее 60 с — уменьшите окно`
        : "",
  );

  async function download(e: MouseEvent) {
    e.stopPropagation();
    if (why) {
      app.toast(why);
      return;
    }
    const url = api.pcapUrl(app.summary!.id, from, to, stream);
    busy = true;
    try {
      await api.probePcap(url);
      const a = document.createElement("a");
      a.href = url;
      a.download = "";
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const st = err instanceof api.ApiError ? err.status : 0;
      app.toast(
        st === 409 ? "Фрагмент pcap недоступен: " + msg : "Фрагмент pcap не выгружен: " + msg,
        { ms: 7000 },
      );
    } finally {
      busy = false;
    }
  }
</script>

<button
  class={"btn" + (small ? " small" : "")}
  type="button"
  aria-disabled={!!why || busy}
  class:off={!!why}
  title={why ||
    title ||
    `Скачать фрагмент pcap: ${formatDuration(to - from)}${stream !== undefined ? ", только поток" : ", все кадры"}`}
  onclick={download}>{busy ? "pcap…" : label}</button
>

<style>
  .off {
    opacity: 0.5;
  }
</style>
