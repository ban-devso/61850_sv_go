// Производительность интерфейса на ≈100 000 событий [PLAN, 4, приёмка]:
// обзор и таблица событий открываются быстрее 1 с, прокрутка таблицы в
// середину и j×100 — без подвисаний, карта рисуется. Дамп — синтетика
// svtest (TestWriteBigDump), путь — SVA_BIG. Запуск — web/e2e/README.md.

import { existsSync } from "node:fs";
import { join } from "node:path";
import {
  api,
  check,
  openBrowser,
  OUT,
  shot,
  startServer,
  waitDone,
  foreignRequests,
} from "./lib.mjs";

const BIG = process.env.SVA_BIG || join(OUT, "big.pcap");
if (!existsSync(BIG)) throw new Error(`нет ${BIG}: см. web/e2e/README.md (TestWriteBigDump)`);

const results = [];
const shots = [];
const { proc, url } = startServer();
const base = await url;
const { browser, page, log } = await openBrowser(base);

// Длинные задачи главного потока (> 50 мс) с начала загрузки страницы
await page.evaluateOnNewDocument(() => {
  window.__long = [];
  new PerformanceObserver((l) => {
    for (const e of l.getEntries()) window.__long.push({ t: e.startTime, d: e.duration });
  }).observe({ type: "longtask", buffered: true });
});

/** Кадры браузера во время действия: наибольший интервал между rAF. */
const frameProbe = () =>
  page.evaluate(() => {
    window.__frames = { max: 0, n: 0, last: performance.now(), on: true };
    const tick = (t) => {
      const f = window.__frames;
      if (!f.on) return;
      f.max = Math.max(f.max, t - f.last);
      f.last = t;
      f.n++;
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
const frameStop = () =>
  page.evaluate(() => {
    window.__frames.on = false;
    return window.__frames;
  });
const longSince = (t) =>
  page.evaluate((t0) => window.__long.filter((e) => e.t >= t0).map((e) => Math.round(e.d)), t);

try {
  const t0 = Date.now();
  const { id } = await api(base, "/api/analyses/local", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ paths: [BIG] }),
  });
  const s = await waitDone(base, id);
  const n = s.report.events_total;
  check(
    s.state === "done" && n >= 100_000,
    `анализ ${BIG}: ${n} событий, ${s.report.streams_total} потоков, ${Date.now() - t0} мс`,
    results,
  );

  // ── Обзор ───────────────────────────────────────────────────────────
  await page.goto(`${base}/#/${id}/overview`);
  await page.waitForFunction(
    () =>
      /[1-9][\d\s ]* отмет/.test(document.querySelector(".tl .cw p.sr-only")?.textContent ?? ""),
    { timeout: 30_000 },
  );
  // карта нарисована: на canvas есть непрозрачные точки цвета ошибки/информации
  const map = await page.evaluate(
    () =>
      new Promise((ok) =>
        requestAnimationFrame(() =>
          requestAnimationFrame(() => {
            const c = document.querySelector(".tl .cw canvas");
            const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
            let colored = 0;
            for (let i = 0; i < d.length; i += 4)
              if (d[i + 3] > 200 && Math.abs(d[i] - d[i + 1]) > 60) colored++;
            const tl = performance
              .getEntriesByType("resource")
              .find((r) => /\/timeline\?/.test(r.name));
            ok({
              now: performance.now(),
              colored,
              marks: document.querySelector(".tl .cw p.sr-only").textContent.trim(),
              tlMs: tl ? Math.round(tl.duration) : -1,
              tlKB: tl ? Math.round(tl.encodedBodySize / 1024) : -1,
            });
          }),
        ),
      ),
  );
  const longOv = await longSince(0);
  check(
    map.now < 1000 && map.colored > 1000,
    `обзор: карта нарисована через ${Math.round(map.now)} мс от начала навигации ` +
      `(${map.marks}; timeline ${map.tlMs} мс, ${map.tlKB} КБ; цветных пикселей ${map.colored}; ` +
      `длинные задачи ${JSON.stringify(longOv)})`,
    results,
  );
  shots.push(await shot(page, "perf-01-overview"));

  // ── Таблица событий ─────────────────────────────────────────────────
  const tEv = await page.evaluate(() => performance.now());
  await page.click("button[role=tab]::-p-text(События)");
  await page.waitForSelector(".body[role=grid] .row .pill");
  const evMs = (await page.evaluate(() => performance.now())) - tEv;
  check(evMs < 1000, `таблица событий открылась за ${Math.round(evMs)} мс`, results);
  shots.push(await shot(page, "perf-02-events"));

  // прокрутка в середину
  await frameProbe();
  const tMid = await page.evaluate(() => performance.now());
  const mid = await page.evaluate(
    () =>
      new Promise((ok) => {
        const s = document.querySelector(".body[role=grid]");
        const t = performance.now();
        s.scrollTop = s.scrollHeight / 2;
        const want = Math.floor(s.scrollTop / 52);
        const wait = () => {
          const r = document.getElementById(`ev-row-${want + 2}`);
          if (r?.querySelector(".pill")) ok({ ms: performance.now() - t, row: want });
          else requestAnimationFrame(wait);
        };
        requestAnimationFrame(wait);
      }),
  );
  const fMid = await frameStop();
  const longMid = await longSince(tMid);
  check(
    mid.ms < 1000 && fMid.max < 200,
    `прокрутка в середину (строка ${mid.row}): строки через ${Math.round(mid.ms)} мс, ` +
      `наибольший кадр ${Math.round(fMid.max)} мс, длинные задачи ${JSON.stringify(longMid)}`,
    results,
  );
  shots.push(await shot(page, "perf-03-events-middle"));

  // j×100 с начала таблицы, End и k×100 с конца
  await page.evaluate(() => {
    const s = document.querySelector(".body[role=grid]");
    s.scrollTop = 0;
    s.focus();
  });
  await page.waitForSelector("#ev-row-0 .pill");
  for (const [key, label, before] of [
    ["j", "j×100 с начала", null],
    ["k", "End и k×100 с конца", "End"],
  ]) {
    if (before) {
      await page.keyboard.press(before);
      await page.waitForFunction(() => {
        const s = document.querySelector(".body[role=grid]");
        const id = s.getAttribute("aria-activedescendant");
        return id && document.getElementById(id)?.querySelector(".pill");
      });
    }
    const start = await page.$eval(".body[role=grid]", (s) =>
      Number(s.getAttribute("aria-activedescendant").slice(7)),
    );
    await frameProbe();
    const tk = await page.evaluate(() => performance.now());
    const w0 = Date.now();
    for (let i = 0; i < 100; i++) await page.keyboard.press(key);
    await page.waitForFunction(() => {
      const s = document.querySelector(".body[role=grid]");
      const id = s.getAttribute("aria-activedescendant");
      return id && document.getElementById(id)?.querySelector(".pill");
    });
    const ms = Date.now() - w0;
    const f = await frameStop();
    const lt = await longSince(tk);
    const end = await page.$eval(".body[role=grid]", (s) =>
      Number(s.getAttribute("aria-activedescendant").slice(7)),
    );
    const moved = key === "j" ? end - start : start - end;
    check(
      moved === 100 && f.max < 200 && lt.every((d) => d < 200),
      `${label}: строка ${start} → ${end} за ${ms} мс (${(ms / 100).toFixed(1)} мс на нажатие), ` +
        `наибольший кадр ${Math.round(f.max)} мс, длинные задачи ${JSON.stringify(lt)}`,
      results,
    );
  }
  shots.push(await shot(page, "perf-04-events-end"));

  const foreign = foreignRequests(log, base);
  check(
    foreign.length === 0,
    `запросы вне ${base}: ${foreign.length ? foreign.join(", ") : "нет"}`,
    results,
  );
  check(
    log.console.length === 0 && log.errors.length === 0 && log.failed.length === 0,
    `консоль: ${[...log.console, ...log.errors, ...log.failed].join(" | ") || "без ошибок"}`,
    results,
  );
} catch (e) {
  check(false, `сценарий прерван: ${e.stack ?? e}`, results);
  console.log("журнал страницы:", [...log.console, ...log.errors, ...log.failed].join("\n"));
  shots.push(await shot(page, "perf-99-failure").catch(() => ""));
} finally {
  await browser.close();
  proc.kill("SIGINT");
}

console.log("\nСкриншоты:\n" + shots.filter(Boolean).join("\n"));
const bad = results.filter((r) => !r.ok);
console.log(`\n${results.length - bad.length}/${results.length} проверок пройдено`);
process.exit(bad.length ? 1 : 0);
