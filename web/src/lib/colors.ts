// Цвета темы для canvas (карта, uPlot): читаются из CSS-переменных.

export type Tok = (name: string) => string;

export function tokens(): Tok {
  const cs = getComputedStyle(document.documentElement);
  return (k) => cs.getPropertyValue("--" + k).trim();
}

/** #rrggbb + прозрачность → rgba(). */
export function alpha(hex: string, a: number): string {
  const h = hex.replace("#", "");
  const full =
    h.length === 3
      ? h
          .split("")
          .map((x) => x + x)
          .join("")
      : h.slice(0, 6);
  const n = parseInt(full, 16);
  if (Number.isNaN(n)) return hex;
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
}

export const MONO_FONT = 'ui-monospace, "SF Mono", Menlo, Consolas, monospace';
