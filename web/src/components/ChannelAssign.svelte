<script lang="ts">
  // Ручное назначение каналов потока не из 8 каналов [PLAN, этап 6]:
  // роль Ia…Un задаёт подпись, цвет фазы, график (токи / напряжения) и
  // опорный канал векторов. Хранится в localStorage по (svID, src MAC,
  // число каналов). Значения остаются сырыми: масштаба 9-2LE нет.
  import { duplicateRoles, ROLES, ROLE_TITLES, type Role } from "../lib/channels";
  import type { WaveChannel } from "../lib/types";

  let {
    svid,
    channels,
    roles,
    onchange,
  }: {
    svid: string;
    channels: WaveChannel[];
    roles: Role[];
    onchange: (r: Role[]) => void;
  } = $props();

  const dup = $derived(duplicateRoles(roles));

  function set(i: number, v: string) {
    const next = [...roles];
    next[i] = v as Role;
    onchange(next);
  }
</script>

<fieldset class="assign">
  <legend>
    Назначение каналов {svid}
    <span class="faint">— {channels.length} каналов: тип не известен без SCL, значения сырые</span>
  </legend>
  {#each channels as c (c.index)}
    <label>
      <span class="mono">{c.name}</span>
      <select value={roles[c.index] ?? ""} onchange={(e) => set(c.index, e.currentTarget.value)}>
        <option value="">{ROLE_TITLES[""]}</option>
        {#each ROLES as r (r)}<option value={r}>{r}</option>{/each}
        <option value="off">{ROLE_TITLES.off}</option>
      </select>
    </label>
  {/each}
  {#if roles.some((r) => r !== "")}
    <button type="button" class="btn small" onclick={() => onchange(channels.map(() => "" as Role))}
      >Сбросить</button
    >
  {/if}
  {#if dup.length}
    <p class="warn" role="status">Роль назначена дважды: {dup.join(", ")}</p>
  {/if}
</fieldset>

<style>
  .assign {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 12px;
    align-items: center;
    border: 1px dashed var(--line);
    border-radius: 8px;
    padding: 6px 10px 8px;
    margin: 0;
  }
  legend {
    font-size: 12.5px;
    padding: 0 4px;
  }
  label {
    display: inline-flex;
    gap: 6px;
    align-items: center;
    font-size: 12.5px;
  }
  select {
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 3px 6px;
    font-size: 12.5px;
  }
  .warn {
    margin: 0;
    color: var(--warn);
    font-size: 12.5px;
    flex-basis: 100%;
  }
</style>
