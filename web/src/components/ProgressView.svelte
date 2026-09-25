<script lang="ts">
  import { fmtD, fmtN, formatBytes, formatDuration } from "../lib/time";
  import type { Progress } from "../lib/types";

  let {
    progress,
    upload = false,
    sent = 0,
    sentTotal = 0,
  }: { progress: Progress | null; upload?: boolean; sent?: number; sentTotal?: number } = $props();

  // Стадии [06, progress.stage]: queued → reading → finishing → done;
  // при загрузке первая — отправка файлов (прогресс клиента)
  const queued = $derived(progress?.stage === "queued");
  const stages = $derived([
    ...(upload ? ["Загрузка"] : []),
    ...(queued ? ["В очереди"] : []),
    "Чтение и разбор",
    "Итоги",
    "Готово",
  ]);
  // Текущая стадия: загрузка идёт, пока сервер не прислал прогресс
  const cur = $derived.by(() => {
    const off = upload ? 1 : 0;
    if (!progress) return 0;
    const q = queued ? 1 : 0;
    if (progress.stage === "queued") return off;
    if (progress.stage === "finishing") return off + q + 1;
    if (progress.stage === "done") return off + q + 2;
    return off + q;
  });

  const total = $derived(progress?.total_bytes || sentTotal || 0);
  const bytes = $derived(Math.max(progress?.bytes ?? 0, upload && !progress ? sent : 0));
  const pct = $derived(total > 0 ? Math.min(100, (bytes / total) * 100) : null);
  const sec = $derived((progress?.elapsed_ns ?? 0) / 1e9);
  const speed = $derived(sec > 0 ? bytes / sec : 0);
  const fps = $derived(sec > 0 && progress ? progress.frames / sec : 0);
  const left = $derived(total > 0 && speed > 0 ? ((total - bytes) / speed) * 1e9 : null);
  const text = $derived.by(() => {
    const p: string[] = [formatBytes(bytes) + (total ? ` из ${formatBytes(total)}` : "")];
    if (progress?.stage === "queued") {
      p.push("ждёт завершения других анализов");
    } else if (progress) {
      p.push(`${fmtN(progress.frames)} кадров`);
      if (sec > 0) {
        p.push(`${fmtD(speed / 1048576, 1)} МБ/с`, `${fmtN(Math.round(fps))} кадр/с`);
        p.push(`прошло ${formatDuration(progress.elapsed_ns)}`);
      }
      if (left !== null && progress.stage === "reading")
        p.push(`осталось ≈ ${formatDuration(left)}`);
    } else if (upload && sent > 0) p.push("отправка файлов");
    return p.join(" · ");
  });
</script>

<div
  class={"bar" + (pct === null ? " indeterminate" : "")}
  role="progressbar"
  aria-label="Ход анализа"
  aria-valuemin="0"
  aria-valuemax="100"
  aria-valuenow={pct === null ? undefined : Math.round(pct)}
>
  <i style:width={(pct ?? 0) + "%"}></i>
</div>
<div class="mono muted stat">
  {text}
</div>
<div class="stages">
  {#each stages as s, i (s)}
    <span class={i < cur ? "done" : i === cur ? "on" : ""}>{s}</span>
  {/each}
</div>

<style>
  .stat {
    min-height: 1.4em;
  }
</style>
