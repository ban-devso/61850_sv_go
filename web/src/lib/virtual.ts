// Окно виртуализированного списка с фиксированной высотой строки.
//
// Браузеры не дают блоку быть выше ≈17–33 млн px, поэтому высота
// прокручиваемой области ограничена maxHeight: при большем числе строк
// позиция прокрутки масштабируется в номер строки линейно.

export interface WindowInput {
  scrollTop: number;
  viewport: number;
  rowHeight: number;
  total: number;
  overscan?: number;
  maxHeight?: number;
}

export interface WindowResult {
  /** Первая и последняя (не включая) отрисовываемые строки. */
  start: number;
  end: number;
  /** Позиция первой строки start внутри прокручиваемой области, px. */
  top: number;
  /** Высота прокручиваемой области, px. */
  height: number;
}

export const DEFAULT_MAX_HEIGHT = 8_000_000;

interface Geometry {
  full: number;
  height: number;
  /** Отношение «виртуальных» px к реальным при прокрутке (≥ 1). */
  ratio: number;
}

function geometry(viewport: number, rowHeight: number, total: number, maxHeight: number): Geometry {
  const full = total * rowHeight;
  if (full <= maxHeight) return { full, height: full, ratio: 1 };
  const ratio = (full - viewport) / Math.max(1, maxHeight - viewport);
  return { full, height: maxHeight, ratio };
}

export function computeWindow(inp: WindowInput): WindowResult {
  const { viewport, rowHeight, total } = inp;
  const overscan = inp.overscan ?? 6;
  const g = geometry(viewport, rowHeight, total, inp.maxHeight ?? DEFAULT_MAX_HEIGHT);
  if (total <= 0) return { start: 0, end: 0, top: 0, height: 0 };
  const scrollTop = Math.max(0, Math.min(inp.scrollTop, Math.max(0, g.height - viewport)));
  const virt = scrollTop * g.ratio; // смещение в «полной» высоте
  const first = Math.floor(virt / rowHeight);
  const start = Math.max(0, first - overscan);
  const end = Math.min(total, Math.ceil((virt + viewport) / rowHeight) + overscan);
  // Строка i стоит на scrollTop + (i·h − virt): видимая часть совпадает с
  // полной геометрией, масштабируется только сама прокрутка
  const top = scrollTop + (start * rowHeight - virt);
  return { start, end, top, height: g.height };
}

/**
 * scrollTop, при котором строка index видна целиком (минимальный сдвиг
 * от текущего положения); null — уже видна.
 */
export function scrollToIndex(
  index: number,
  cur: {
    scrollTop: number;
    viewport: number;
    rowHeight: number;
    total: number;
    maxHeight?: number;
  },
): number | null {
  const g = geometry(cur.viewport, cur.rowHeight, cur.total, cur.maxHeight ?? DEFAULT_MAX_HEIGHT);
  const virt = cur.scrollTop * g.ratio;
  const rowTop = index * cur.rowHeight;
  const rowBottom = rowTop + cur.rowHeight;
  if (rowTop >= virt && rowBottom <= virt + cur.viewport) return null;
  const target = rowTop < virt ? rowTop : rowBottom - cur.viewport;
  return Math.max(0, target / g.ratio);
}

/** Номера страниц размера size, покрывающих строки [start, end). */
export function pagesFor(start: number, end: number, size: number): number[] {
  if (end <= start) return [];
  const out: number[] = [];
  for (let p = Math.floor(start / size); p <= Math.floor((end - 1) / size); p++) out.push(p);
  return out;
}
