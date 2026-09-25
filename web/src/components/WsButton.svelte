<script lang="ts" module>
  import { app } from "../lib/state.svelte";
  import { wiresharkFilters } from "../lib/wireshark";
  import type { EventItem } from "../lib/types";

  /** Копирует текст; при запрете буфера возвращает false. */
  export async function copyText(text: string): Promise<boolean> {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // запасной путь для страниц без clipboard API
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try {
        ok = document.execCommand("copy");
      } catch {
        ok = false;
      }
      ta.remove();
      return ok;
    }
  }

  /** Копирует фильтр Wireshark события и показывает оба варианта. */
  export async function copyWireshark(e: EventItem): Promise<void> {
    const f = wiresharkFilters(e, app.files);
    const main = f.byFrames ?? f.byTime;
    const ok = await copyText(main);
    const where = f.byFrames
      ? `по номерам кадров файла ${f.fileName ?? "события"}`
      : "по времени захвата (frame.time_epoch, UTC)";
    app.toast(
      ok ? `Фильтр Wireshark скопирован — ${where}:` : `Скопируйте фильтр вручную — ${where}:`,
      {
        code: main,
        ms: 9000,
        extra: f.byFrames
          ? [{ label: "По времени (для любого файла захвата)", text: f.byTime }]
          : undefined,
      },
    );
  }
</script>

<script lang="ts">
  let { event, small = false }: { event: EventItem; small?: boolean } = $props();
</script>

<button
  class={"btn" + (small ? " small" : "")}
  type="button"
  title="Скопировать фильтр отображения Wireshark"
  onclick={(e) => {
    e.stopPropagation();
    copyWireshark(event);
  }}>Wireshark</button
>
