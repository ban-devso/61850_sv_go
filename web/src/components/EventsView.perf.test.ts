// @vitest-environment happy-dom
// Замер таблицы событий на 100 000 событий: монтирование, первая страница,
// прокрутка в середину и в конец. В DOM должны быть только видимые строки.
import pairJson from "../../mock/fixtures/pair.json";
import { flushSync, mount, unmount } from "svelte";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { filterIssues } from "../../mock/issues.ts";
import { generateBig } from "../../mock/generate.ts";
import { summaryOf, withIndex, type FullReport } from "../../mock/report.ts";
import { app } from "../lib/state.svelte";
import EventsView from "./EventsView.svelte";

const N = 100_000;
const pair = withIndex(structuredClone(pairJson) as unknown as FullReport);
const big = generateBig(pair, N);

const tick = () => new Promise((r) => setTimeout(r, 0));
async function until(cond: () => boolean, ms = 5000) {
  const t = performance.now();
  while (!cond()) {
    if (performance.now() - t > ms) throw new Error("не дождались");
    await tick();
    flushSync();
  }
}

let requests = 0;
let target: HTMLElement;
let cmp: ReturnType<typeof mount>;

beforeAll(() => {
  // Раскладки в happy-dom нет: задаём высоту области прокрутки
  Object.defineProperty(HTMLElement.prototype, "clientHeight", {
    configurable: true,
    get: () => 624,
  });
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://x");
    requests++;
    if (url.pathname.endsWith("/issues")) {
      return new Response(JSON.stringify(filterIssues(big.events, url.searchParams)), {
        status: 200,
      });
    }
    return new Response('{"error":"нет"}', { status: 404 });
  }) as typeof fetch;
  app.summary = {
    id: "big",
    name: "big",
    files: big.files.map((f) => f.name),
    created: "2026-09-25T12:00:00+03:00",
    created_ts: 1790326800000000000,
    state: "done",
    progress: {} as never,
    source: "local",
    detail: true,
    report: summaryOf(big),
  };
  app.streams = big.streams;
  target = document.createElement("div");
  document.body.appendChild(target);
});

afterAll(() => {
  if (cmp) unmount(cmp);
});

describe("таблица событий, 100 000 строк", () => {
  it("монтирование и первая страница", async () => {
    const t = performance.now();
    cmp = mount(EventsView, { target });
    await until(() => target.querySelectorAll(".body .row .code").length > 0);
    const ms = performance.now() - t;
    const rows = target.querySelectorAll(".body .row").length;
    console.log(`монтирование + первая страница: ${ms.toFixed(0)} мс, строк в DOM ${rows}`);
    expect(rows).toBeLessThan(40);
    expect(target.querySelector(".foot")?.textContent).toContain("100");
  });

  it("прокрутка в середину и в конец: подгрузка страницы и рендер окна", async () => {
    const body = target.querySelector<HTMLDivElement>(".body")!;
    for (const at of [N / 2, N - 5]) {
      const before = requests;
      const t = performance.now();
      body.scrollTop = at * 52;
      body.dispatchEvent(new Event("scroll"));
      await until(() => {
        const first = target.querySelector(".body .row.sel, .body .row");
        return (
          !!first && requests > before && target.querySelectorAll(".body .row .code").length > 5
        );
      });
      const ms = performance.now() - t;
      const rows = target.querySelectorAll(".body .row").length;
      const ids = [...target.querySelectorAll(".body .row")].map((r) =>
        Number(r.id.replace("ev-row-", "")),
      );
      console.log(
        `прокрутка к ${at}: ${ms.toFixed(0)} мс, строк в DOM ${rows}, окно ${ids[0]}…${ids[ids.length - 1]}`,
      );
      expect(rows).toBeLessThan(40);
      expect(ids.some((i) => Math.abs(i - at) < 20)).toBe(true);
    }
  });

  it("j/k двигают выделение без перерисовки всей таблицы", async () => {
    const body = target.querySelector<HTMLDivElement>(".body")!;
    const t = performance.now();
    for (let i = 0; i < 200; i++) {
      body.dispatchEvent(new KeyboardEvent("keydown", { key: "j", bubbles: true }));
      flushSync();
    }
    const ms = performance.now() - t;
    console.log(`200 нажатий j: ${ms.toFixed(0)} мс (${(ms / 200).toFixed(2)} мс на нажатие)`);
    expect(target.querySelectorAll(".body .row").length).toBeLessThan(40);
  });
});
