// Приёмка этапа 4 [PLAN, 4.2]: «загрузить пару eth0/eth1 → найти секундную
// паузу на карте → открыть поток на месте события → скопировать фильтр
// Wireshark → выгрузить xlsx» на реальном дампе, плюс темы, пояс MSK/UTC
// и работа офлайн; этап 5 — quality и новые коды на xun.pcap. Запуск —
// web/e2e/README.md.

import { existsSync, readFileSync, readdirSync, rmSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import JSZip from "jszip";
import {
  api,
  check,
  foreignRequests,
  openBrowser,
  OUT,
  ROOT,
  shot,
  sleep,
  startServer,
  waitDone,
} from "./lib.mjs";

const DUMPS = process.env.SVA_DUMPS || join(ROOT, "testdata/real/vodovod/RAS/dumps");
const ETH0 = join(DUMPS, "eth0_dump_01_48_22_01-11-2022.pcap");
const ETH1 = join(DUMPS, "eth1_dump_01_48_22_01-11-2022.pcap");
// Ожидаемое по отчёту на этой паре (svanalyzer analyze): пауза AMU9 в eth0
const SVID = "AMU9";
const SRC = "9c:d3:32:00:a0:e9";
const PAUSE_END_FRAME = 50107;
// P1: quality reserved во всех 8 каналах AME21 [PLAN, этап 5]
const XUN = process.env.SVA_XUN || join(ROOT, "testdata/real/xun.pcap");

for (const f of [ETH0, ETH1]) if (!existsSync(f)) throw new Error(`нет дампа ${f}`);

const results = [];
const shots = [];
const { proc, url } = startServer();
const base = await url;
console.log("сервер:", base);
const { browser, page, log } = await openBrowser(base);

const cdp = await page.createCDPSession();
const dl = join(OUT, "download");
rmSync(dl, { recursive: true, force: true });
mkdirSync(dl, { recursive: true });
await cdp.send("Browser.setDownloadBehavior", {
  behavior: "allow",
  downloadPath: dl,
  eventsEnabled: true,
});

// Ответы рядов dt — для проверки скачка и детального ряда
const dtSeries = [];
page.on("response", async (r) => {
  if (!/\/series\?.*metric=dt/.test(r.url()) || !r.ok()) return;
  try {
    dtSeries.push(await r.json());
  } catch {
    /* ответ отменён */
  }
});
let uploadUrl = null;
page.on("request", (r) => {
  if (r.method() === "POST" && /\/api\/analyses(\?|$)/.test(r.url())) uploadUrl = r.url();
});

const hashId = () => page.evaluate(() => location.hash.split("/")[1] ?? "");
const waitOverview = (notId = "") =>
  page.waitForFunction(
    (not) => {
      const id = location.hash.split("/")[1];
      const p = document.querySelector(".tl .cw p.sr-only")?.textContent ?? "";
      return id && id !== not && /overview/.test(location.hash) && /[1-9]\d* отмет/.test(p);
    },
    { timeout: 120_000 },
    notId,
  );

try {
  // ── 1. Загрузка пары через input type=file (multipart, count=2) ──────
  await page.goto(base + "/", { waitUntil: "networkidle0" });
  await page.click("button::-p-text(Новый анализ)");
  const input = await page.waitForSelector(".modal input[type=file]");
  await input.uploadFile(ETH0, ETH1);
  await page.waitForFunction(() => document.querySelectorAll(".modal .picked li").length === 2);
  shots.push(await shot(page, "01-upload-picked"));
  await page.click(".modal button::-p-text(Анализировать)");
  await waitOverview();
  const upId = await hashId();
  check(/\/api\/analyses\?count=2$/.test(uploadUrl ?? ""), `загрузка: ${uploadUrl}`, results);
  const up = await api(base, `/api/analyses/${upId}`);
  check(
    up.state === "done" && up.source === "upload" && up.files.length === 2,
    `загрузка: анализ ${upId} ${up.state}, source ${up.source}, файлов ${up.files.length}, событий ${up.report?.events_total}`,
    results,
  );
  await sleep(300);
  shots.push(await shot(page, "01-upload-done"));

  // ── 1b. Путь на диске (local) ───────────────────────────────────────
  await page.click("aside button::-p-text(Новый анализ)");
  await page.click(".modal button::-p-text(Путь на диске)");
  await page.type("#m-paths", `${ETH0}\n${ETH1}`);
  shots.push(await shot(page, "01b-local-paths"));
  await page.click(".modal button::-p-text(Анализировать)");
  await waitOverview(upId);
  const id = await hashId();
  const sum = await api(base, `/api/analyses/${id}`);
  check(
    sum.state === "done" && sum.source === "local" && sum.detail === true,
    `путь на диске: анализ ${id} ${sum.state}, detail ${sum.detail}`,
    results,
  );
  check(
    sum.report.events_total === up.report.events_total,
    `загрузка и путь на диске дали одинаково событий: ${sum.report.events_total}`,
    results,
  );

  // ── 2. Секундная пауза на карте ─────────────────────────────────────
  const pauses = await api(
    base,
    `/api/analyses/${id}/issues?code=PUBLISHER_PAUSE&q=${SVID}&limit=50`,
  );
  const files = sum.report.files;
  const pause = pauses.items.find(
    (e) => e.svid === SVID && e.frame.file === files.findIndex((f) => /^eth0/.test(f.name)),
  );
  check(!!pause, `пауза ${SVID} eth0: ${pause?.start} – ${pause?.end}`, results);
  const tl = await api(base, `/api/analyses/${id}/timeline?px=1500`);
  check(
    tl.long.some((l) => l.index === pause.index && l.code === "PUBLISHER_PAUSE"),
    `timeline: пауза в long (${tl.long.length} длинных событий)`,
    results,
  );

  const spanA = Math.min(...files.filter((f) => f.frames).map((f) => f.first_ts));
  const spanB = Math.max(...files.filter((f) => f.frames).map((f) => f.last_ts));
  const cv = await page.$(".tl .cw canvas");
  const cb = await cv.boundingBox();
  const X = (t) => cb.x + ((t - spanA) / (spanB - spanA)) * (cb.width - 1);
  const rowTitle = `${SVID} · ${SRC} · eth0 · LAN A`;
  const lb = await (await page.$(`.tl .labels button[title="${rowTitle}"]`)).boundingBox();
  const y = lb.y + lb.height / 2;
  const mid = (pause.start_ts + pause.end_ts) / 2;
  await page.mouse.move(X(mid), y);
  const tip = await page.waitForSelector(".tl .tip", { timeout: 3000 }).catch(() => null);
  const tipText = tip ? await tip.evaluate((el) => el.textContent) : "";
  check(
    /01:48:22\.99/.test(tipText) && /AMU9/.test(tipText),
    `карта: подсказка паузы «${tipText.replace(/\s+/g, " ").trim()}»`,
    results,
  );
  shots.push(await shot(page, "02-map-pause-hover"));

  // выделение интервала мышью вокруг паузы
  await page.mouse.move(X(pause.start_ts - 150e6), y);
  await page.mouse.down();
  await page.mouse.move(X(pause.end_ts + 150e6), y, { steps: 8 });
  await page.mouse.up();
  await page.waitForFunction(() =>
    /Интервал/.test(document.querySelector(".chip")?.textContent ?? ""),
  );
  await page.waitForFunction(
    () => !/…/.test(document.querySelector(".kpi.err .v")?.textContent ?? "…"),
  );
  const kpi = await page.$eval(".kpi.err .v", (el) => el.textContent.trim());
  check(Number(kpi) >= 10, `карта: в выделенном интервале ошибок ${kpi}`, results);
  shots.push(await shot(page, "02-map-range"));

  // ── 3. Клик по отметке — поток на месте события ─────────────────────
  dtSeries.length = 0;
  await page.mouse.click(X(mid), y);
  await page.waitForFunction(() => /\/stream\/\d+\?from=/.test(location.hash));
  const hash = await page.evaluate(() => location.hash);
  check(
    new RegExp(`/stream/${pause.stream}\\?`).test(hash),
    `поток открыт на месте события: ${hash}`,
    results,
  );
  await page.waitForFunction(() => {
    const h = document.querySelector("p.hint")?.textContent ?? "";
    return /точек|кадры/.test(h);
  });
  await sleep(300);
  const jump = Math.max(...dtSeries.flatMap((s) => s.max.filter((v) => v != null)));
  check(
    jump > 990_000 && jump < 1_010_000,
    `Δt: скачок ${jump} мкс (уровень ${dtSeries.at(-1)?.level_ns} нс)`,
    results,
  );
  // курсор на конец паузы: показание Δt
  const over = await page.$(".chart .u-over");
  const ob = await over.boundingBox();
  const [zf, zt] = hash
    .split("?")[1]
    .split("&")
    .map((kv) => Number(kv.split("=")[1]));
  const XZ = (t, a = zf, b = zt) => ob.x + ((t - a) / (b - a)) * ob.width;
  await page.mouse.move(XZ(pause.end_ts + 2e6), ob.y + ob.height / 2);
  await sleep(150);
  const readout1 = await page.$eval(".readout", (el) => el.textContent);
  check(/1\s?000\s?\d{3}/.test(readout1), `показание: ${readout1}`, results);
  shots.push(await shot(page, "03-stream-pause"));

  // увеличение мышью к концу паузы — детальный ряд (анализ с диска)
  dtSeries.length = 0;
  await page.mouse.move(XZ(pause.end_ts - 250e6), ob.y + 30);
  await page.mouse.down();
  await page.mouse.move(XZ(pause.end_ts + 60e6), ob.y + 30, { steps: 10 });
  await page.mouse.up();
  await page.waitForFunction(
    () => /кадры поштучно/.test(document.querySelector("p.hint")?.textContent ?? ""),
    {
      timeout: 10_000,
    },
  );
  const det = dtSeries.find((s) => s.level_ns === 0);
  const k = det ? det.frame.indexOf(PAUSE_END_FRAME) : -1;
  check(
    k >= 0 && det.max[k] > 990_000,
    `детальный ряд: ${det?.x.length} кадров, кадр ${PAUSE_END_FRAME} Δt ${det?.max[k]} мкс`,
    results,
  );
  const h2 = await page.evaluate(() => location.hash);
  const [df, dt2] = h2
    .split("?")[1]
    .split("&")
    .map((kv) => Number(kv.split("=")[1]));
  await page.mouse.move(XZ(det.x[k] + 20_000, df, dt2), ob.y + ob.height / 2);
  await sleep(150);
  const readout2 = await page.$eval(".readout", (el) => el.textContent);
  check(/кадр № 50\s?107/.test(readout2), `показание: ${readout2}`, results);
  shots.push(await shot(page, "03-stream-detail"));

  // ── 4. Фильтр Wireshark ─────────────────────────────────────────────
  const startClock = pause.start.slice(11, 26); // 01:48:22.999915
  const li = await page.waitForSelector(`.mini-ev li ::-p-text(${startClock})`);
  const btn = await li.evaluateHandle((el) => el.closest("li").querySelector("button.btn"));
  // тосты «Анализ завершён» в правом нижнем углу закрывают кнопку — закрыть
  for (const x of await page.$$(".toast button.x")) await x.click();
  await btn.click();
  await page.waitForSelector(".toast code");
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  const want =
    `eth.src == ${SRC} && sv.svID == "${SVID}" && ` +
    `frame.number >= ${pause.start_frame} && frame.number <= ${PAUSE_END_FRAME}`;
  check(copied === want, `буфер обмена: ${copied}`, results);
  const toastCode = await page.$eval(".toast code", (el) => el.textContent);
  check(toastCode === want, "тост показывает тот же фильтр", results);
  shots.push(await shot(page, "04-wireshark"));

  // ── 5. Выгрузка xlsx ────────────────────────────────────────────────
  const done = new Promise((ok) =>
    cdp.on("Browser.downloadProgress", (e) => e.state === "completed" && ok(e)),
  );
  await page.click("a::-p-text(Экспорт xlsx)");
  await Promise.race([done, sleep(20_000)]);
  const got = readdirSync(dl).filter((f) => f.endsWith(".xlsx"));
  const xlsxName = "61850_9_2_pcap_eth0_dump_01_48_22_01-11-2022.xlsx";
  check(got.includes(xlsxName), `скачан ${got.join(", ")}`, results);
  const zip = await JSZip.loadAsync(readFileSync(join(dl, xlsxName)));
  const wb = await zip.file("xl/workbook.xml").async("string");
  const sheets = [...wb.matchAll(/<sheet [^>]*name="([^"]+)"/g)].map((m) => m[1]);
  check(
    ["Потоки", "Ошибки", "Предупреждения", "Информация"].every((s) => sheets.includes(s)),
    `листы xlsx: ${sheets.join(", ")}`,
    results,
  );
  shots.push(await shot(page, "05-xlsx"));

  // ── 6. P1 на xun.pcap: quality reserved у AME21 [PLAN, этап 5] ─────
  if (existsSync(XUN)) {
    for (const x of await page.$$(".toast button.x")) await x.click();
    const created = await api(base, "/api/analyses/local", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paths: [XUN] }),
    });
    const xs = await waitDone(base, created.id);
    check(xs.state === "done", `xun.pcap: анализ ${created.id} ${xs.state}`, results);
    const xst = await api(base, `/api/analyses/${created.id}/streams`);
    const ame = xst.streams.find((s) => s.svid === "AME21");
    check(!!ame, `xun.pcap: поток AME21 (индекс ${ame?.index})`, results);

    // обзор: колонка quality, строка событий файла, фильтр карты по коду
    await page.evaluate((i) => (location.hash = `#/${i}/overview`), created.id);
    await waitOverview(id);
    const qCell = await page.$$eval(".tw table tbody tr", (trs) =>
      trs
        .filter((tr) => /AME21/.test(tr.textContent))
        .map((tr) => tr.querySelector(".pill.err")?.textContent.trim() ?? ""),
    );
    check(
      qCell.some((t) => /invalid 100/.test(t)),
      `таблица потоков: quality AME21 «${qCell.join(" | ")}»`,
      results,
    );
    const fileRow = await page.$(".tl .labels .file-row");
    check(!!fileRow, "карта: строка «события файла» (VLAN_PRIORITY)", results);
    const tlCodes = [];
    const onTl = (r) => /\/timeline\?.*code=QUALITY/.test(r.url()) && tlCodes.push(r.url());
    page.on("request", onTl);
    await page.select('select[aria-label="Код события на карте"]', "QUALITY");
    await page.waitForFunction(() =>
      /код QUALITY/.test(document.querySelector(".tl .cw p.sr-only")?.textContent ?? ""),
    );
    page.off("request", onTl);
    const marksText = await page.$eval(".tl .cw p.sr-only", (el) => el.textContent);
    check(
      tlCodes.length > 0 && /[1-9]\d* отмет/.test(marksText),
      `карта: фильтр по коду QUALITY (${marksText.replace(/\s+/g, " ").trim()})`,
      results,
    );
    shots.push(await shot(page, "08-xun-map-quality"));
    await page.select('select[aria-label="Код события на карте"]', "");

    // карточка AME21: полоса quality закрашена invalid/reserved
    for (const [theme, name] of [
      ["Светлая", "light"],
      ["Тёмная", "dark"],
    ]) {
      await page.click(`.top button::-p-text(${theme})`);
      await page.evaluate((i, s) => (location.hash = `#/${i}/stream/${s}`), created.id, ame.index);
      await page.waitForSelector('.chart.state[data-quality~="invalid"]', { timeout: 15_000 });
      await sleep(300);
      const px = await page.evaluate(() => {
        const el = document.querySelector(".chart.state");
        const over = el.querySelector(".u-over").getBoundingClientRect();
        const cv = el.querySelector("canvas");
        const cr = cv.getBoundingClientRect();
        const k = cv.width / cr.width;
        const x = (over.left + over.width / 2 - cr.left) * k;
        const y = (over.top + over.height * 0.875 - cr.top) * k; // строка quality: y ∈ [0, 1] из [0, 4]
        const d = cv.getContext("2d").getImageData(Math.round(x), Math.round(y), 1, 1).data;
        return [d[0], d[1], d[2]];
      });
      check(
        px[0] - px[1] > 40 && px[0] - px[2] > 40,
        `карточка AME21 (${name}): полоса quality красная rgb(${px.join(",")})`,
        results,
      );
      const ob2 = await (await page.$(".chart.state .u-over")).boundingBox();
      await page.mouse.move(ob2.x + ob2.width / 2, ob2.y + ob2.height * 0.875);
      const tipQ = await page
        .waitForSelector(".chart.state .tip", { timeout: 3000 })
        .then((el) => el.evaluate((e) => e.textContent))
        .catch(() => "");
      check(
        /quality: reserved \(как invalid\)/.test(tipQ),
        `подсказка «Состояние»: ${tipQ.replace(/\s+/g, " ").trim()}`,
        results,
      );
      const params = await page.$eval('[data-panel="quality"]', (el) => el.textContent);
      check(
        /invalid 100/.test(params) && /reserved 100/.test(params),
        "параметры потока: quality invalid 100 %, reserved по каналам",
        results,
      );
      shots.push(await shot(page, `09-xun-ame21-quality-${name}`));
      const qp = join(OUT, `09-xun-ame21-params-${name}.png`);
      await (await page.$('[data-panel="quality"]')).screenshot({ path: qp });
      shots.push(qp);
    }
    await page.click(".top button::-p-text(Авто)");

    // события: фильтр по коду QUALITY — 8 событий с каналами 1…8
    await page.evaluate((i) => (location.hash = `#/${i}/events`), created.id);
    await page.waitForSelector('select[aria-label="Код события"]');
    await page.select('select[aria-label="Код события"]', "QUALITY");
    await page.waitForFunction(
      () => /Показано 8 из/.test(document.querySelector(".foot")?.textContent ?? ""),
      { timeout: 10_000 },
    );
    const chans = await page.$$eval(".body .row", (rows) =>
      rows
        .map((r) => /канал (\d+)/.exec(r.querySelector(".ch")?.textContent ?? "")?.[1])
        .filter(Boolean)
        .map(Number)
        .sort((a, b) => a - b),
    );
    check(
      chans.join(",") === "1,2,3,4,5,6,7,8",
      `события QUALITY: 8, каналы ${chans.join(", ")}`,
      results,
    );
    shots.push(await shot(page, "10-xun-events-quality"));
    await page.select('select[aria-label="Код события"]', "TIME_JITTER");
    await page.waitForFunction(() =>
      /общая причина/.test(document.querySelector(".body .row .flag")?.textContent ?? ""),
    );
    check(true, "события TIME_JITTER: флаг «общая причина» показан", results);
    shots.push(await shot(page, "11-xun-events-common-cause"));
  } else {
    check(false, `нет дампа ${XUN}`, results);
  }

  // ── Темы и пояс ─────────────────────────────────────────────────────
  await page.evaluate((i) => (location.hash = `#/${i}/overview`), id);
  await waitOverview(upId);
  const meta = () => page.$eval(".top .meta span", (el) => el.textContent.trim());
  await page.click(".top button::-p-text(Светлая)");
  await sleep(200);
  check(
    (await page.evaluate(() => document.documentElement.dataset.theme)) === "light",
    "тема светлая",
    results,
  );
  shots.push(await shot(page, "06-theme-light"));
  await page.click(".top button::-p-text(Тёмная)");
  await sleep(200);
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  check(
    (await page.evaluate(() => document.documentElement.dataset.theme)) === "dark",
    `тема тёмная, фон ${bg}`,
    results,
  );
  shots.push(await shot(page, "06-theme-dark"));
  const msk = await meta();
  await page.click(".top button::-p-text(UTC)");
  await sleep(200);
  const utc = await meta();
  check(
    /01\.11\.2022 01:48:22\.\d{6} MSK/.test(msk) && /31\.10\.2022 22:48:22\.\d{6} UTC/.test(utc),
    `пояс: «${msk}» → «${utc}»`,
    results,
  );
  shots.push(await shot(page, "07-tz-utc"));
  await page.click(".top button::-p-text(MSK)");
  await page.click(".top button::-p-text(Авто)");

  // ── Офлайн и консоль ────────────────────────────────────────────────
  const foreign = foreignRequests(log, base);
  check(
    foreign.length === 0,
    `запросы вне ${base}: ${foreign.length ? foreign.join(", ") : "нет"} (всего ${log.requests.length})`,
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
  shots.push(await shot(page, "99-failure").catch(() => ""));
} finally {
  await browser.close();
  proc.kill("SIGINT");
}

console.log("\nСкриншоты:\n" + shots.filter(Boolean).join("\n"));
const bad = results.filter((r) => !r.ok);
console.log(`\n${results.length - bad.length}/${results.length} проверок пройдено`);
process.exit(bad.length ? 1 : 0);
