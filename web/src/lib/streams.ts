// Подписи и порядок потоков.

import { ROLE_TITLES } from "./codes";
import type { FileInfo, SevCounts, Severity, Source, Stream } from "./types";

/** Короткое имя файла: eth0 / eth1 / prp0 из «eth0_dump_…», иначе имя целиком. */
export function shortFile(name: string): string {
  const m = /^(eth\d+|prp\d+|lan[ab]|wlan\d+)[_.-]/i.exec(name);
  return m ? m[1] : name;
}

/**
 * «eth0 · LAN A», «prp0 · выход LRE» (без RCT, роль по имени файла),
 * «eth0 (LAN A) · LAN B» (кадр чужой LAN), «LAN A+B» (объединённый поток).
 */
export function sourceLabel(src: Source, files: FileInfo[]): string {
  if (src.file < 0) return src.lan === "A+B" ? "LAN A+B" : "все файлы";
  const f = files.find((x) => x.index === src.file);
  const name = f ? shortFile(f.name) : `файл ${src.file + 1}`;
  const role = f?.role ? ROLE_TITLES[f.role] : undefined;
  if (src.lan === "none" || !src.lan) return role ? `${name} · ${role}` : name;
  const lan = src.lan === "other" ? "LanId ?" : `LAN ${src.lan}`;
  return role && role !== lan ? `${name} (${role}) · ${lan}` : `${name} · ${lan}`;
}

/** Серьёзность худшего события или null. */
export function worst(c: SevCounts | undefined | null): Severity | null {
  if (!c) return null;
  if (c.E > 0) return "E";
  if (c.W > 0) return "W";
  if (c.I > 0) return "I";
  return null;
}

const collator = new Intl.Collator("ru", { numeric: true, sensitivity: "base" });

/** Порядок строк карты: svID (AMU2 < AMU10), затем файл, объединённый — последним. */
export function rowOrder(streams: Stream[]): Stream[] {
  return [...streams].sort((a, b) => {
    const c = collator.compare(a.svid, b.svid) || collator.compare(a.src, b.src);
    if (c) return c;
    const fa = a.source.file < 0 ? 1e9 : a.source.file;
    const fb = b.source.file < 0 ? 1e9 : b.source.file;
    return fa - fb;
  });
}

export function compareText(a: string, b: string): number {
  return collator.compare(a, b);
}

/** Номинальный интервал между кадрами, нс. */
export function nominalDtNs(s: Stream): number {
  return s.rate > 0 ? (1e9 * Math.max(1, s.noasdu)) / s.rate : 0;
}
