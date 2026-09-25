// Назначение каналов потока [PLAN, этап 6]: при 8 каналах — Ia…Un по 9-2LE
// с сервера [06, «Общие правила»]; при другом числе каналов сервер отдаёт
// «канал 1…N» без фазы, и назначение задаётся в интерфейсе вручную.
// Ручное назначение хранится в localStorage по (svID, src MAC, число каналов).

import type { Phase, WaveChannel } from "./types";

/** Роль канала: Ia…Un, "" — не назначен, "off" — не использовать. */
export type Role = "Ia" | "Ib" | "Ic" | "In" | "Ua" | "Ub" | "Uc" | "Un" | "" | "off";

export const ROLES: readonly Role[] = ["Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"];

export const ROLE_TITLES: Record<string, string> = {
  "": "не назначен",
  off: "не использовать",
};

/** Вид величины: ток, напряжение или неизвестно. */
export type Kind = "I" | "U" | "?";

/** Канал с учётом назначения: подпись, вид, фаза. */
export interface ChannelView {
  /** Номер в seqData с 0. */
  index: number;
  /** Подпись: Ia…Un или «канал N». */
  label: string;
  kind: Kind;
  phase: Phase;
  /** Единица сервера: A, V или raw. */
  unit: string;
  /** Назначен вручную (а не по 9-2LE с сервера). */
  manual: boolean;
}

/** Каналы с назначением по 9-2LE приходят от сервера только при 8 каналах. */
export function isStandard(chs: readonly WaveChannel[]): boolean {
  return chs.length === 8 && chs.every((c) => c.phase !== "");
}

export function roleKind(r: Role): Kind {
  if (r.startsWith("I")) return "I";
  if (r.startsWith("U")) return "U";
  return "?";
}

export function rolePhase(r: Role): Phase {
  if (r === "" || r === "off") return "";
  return r[1].toUpperCase() as Phase;
}

/** Ключ хранилища назначения: svID, src MAC и число каналов. */
export function assignKey(svid: string, src: string, n: number): string {
  return `sva.ch.${svid}|${src.toLowerCase()}|${n}`;
}

/** Разбор сохранённого назначения; неверное — null. */
export function parseAssign(s: string | null, n: number): Role[] | null {
  if (!s) return null;
  try {
    const v = JSON.parse(s);
    if (!Array.isArray(v) || v.length !== n) return null;
    const ok = new Set<string>([...ROLES, "", "off"]);
    return v.every((x) => typeof x === "string" && ok.has(x)) ? (v as Role[]) : null;
  } catch {
    return null;
  }
}

export function loadAssign(svid: string, src: string, n: number): Role[] | null {
  try {
    return parseAssign(localStorage.getItem(assignKey(svid, src, n)), n);
  } catch {
    return null;
  }
}

export function saveAssign(svid: string, src: string, roles: Role[]): void {
  try {
    const k = assignKey(svid, src, roles.length);
    if (roles.every((r) => r === "")) localStorage.removeItem(k);
    else localStorage.setItem(k, JSON.stringify(roles));
  } catch {
    /* хранилище недоступно: назначение действует до перезагрузки */
  }
}

/**
 * Каналы с назначением: для 8 каналов 9-2LE — как у сервера, иначе — по
 * ручным ролям (нет роли — «канал N», вид неизвестен). Каналы «не
 * использовать» в результат не входят.
 */
export function channelViews(chs: readonly WaveChannel[], roles: Role[] | null): ChannelView[] {
  if (isStandard(chs)) {
    return chs.map((c) => ({
      index: c.index,
      label: c.name,
      kind: c.name.startsWith("I") ? "I" : c.name.startsWith("U") ? "U" : "?",
      phase: c.phase,
      unit: c.unit,
      manual: false,
    }));
  }
  const out: ChannelView[] = [];
  for (const c of chs) {
    const r = roles?.[c.index] ?? "";
    if (r === "off") continue;
    out.push({
      index: c.index,
      label: r || c.name,
      kind: roleKind(r),
      phase: rolePhase(r),
      unit: c.unit,
      manual: r !== "",
    });
  }
  return out;
}

/**
 * Опорный канал для угла и частоты: Ua, иначе первое напряжение, иначе
 * первый канал; −1 — каналов нет.
 */
export function refChannel(views: readonly ChannelView[]): number {
  const ua = views.find((v) => v.label === "Ua");
  if (ua) return ua.index;
  const u = views.find((v) => v.kind === "U");
  if (u) return u.index;
  return views[0]?.index ?? -1;
}

/**
 * Опорный канал потока с n каналами до ответа сервера: при 8 каналах —
 * умолчание сервера (Ua, undefined), иначе — по ручному назначению.
 */
export function refForCount(n: number, roles: Role[] | null): number | undefined {
  if (n === 8) return undefined;
  const chs: WaveChannel[] = Array.from({ length: n }, (_, i) => ({
    index: i,
    name: `канал ${i + 1}`,
    unit: "raw",
    phase: "",
  }));
  const r = refChannel(channelViews(chs, roles));
  return r >= 0 ? r : undefined;
}

/** Повторы ролей (кроме пустых): одна роль у двух каналов — ошибка назначения. */
export function duplicateRoles(roles: readonly Role[]): Role[] {
  const seen = new Set<Role>();
  const dup = new Set<Role>();
  for (const r of roles) {
    if (r === "" || r === "off") continue;
    if (seen.has(r)) dup.add(r);
    seen.add(r);
  }
  return [...dup];
}

/** CSS-переменная цвета фазы по ГОСТ: A — жёлтый, B — зелёный, C — красный, N — синий. */
export function phaseVar(p: Phase): string {
  return p ? "ph-" + p.toLowerCase() : "";
}

// Цвета каналов без назначенной фазы (не совпадают с цветами фаз)
const SPARE = ["ch-1", "ch-2", "ch-3", "ch-4"];

/** Имя CSS-переменной цвета канала: по фазе, без фазы — по номеру. */
export function channelColorVar(v: Pick<ChannelView, "phase" | "index">): string {
  return phaseVar(v.phase) || SPARE[v.index % SPARE.length];
}
