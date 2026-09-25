// Приёмка этапа 6 [PLAN, этап 6] на реальных дампах: осциллограмма окна
// AMU9 vodovod 01_48_22 (фазы A, B есть, Uc ≈ 0), сравнение AMU9 LAN A / B
// (разность 0, задержка ~22 мкс), векторы AMU6 / AMU9 против AMU1 на
// dumps/eth0_…23_36_29 (≈ −9° по smpCnt относительно меток кадров),
// ручное назначение каналов AMU11 (4 канала), фрагмент pcap окна и вокруг
// события (валидный pcap), 409 для загрузки без временной копии, темы.
// Запуск — web/e2e/README.md.

import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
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

const REAL = join(ROOT, "testdata/real");
const DUMPS = process.env.SVA_DUMPS || join(REAL, "vodovod/RAS/dumps");
const ETH0 = join(DUMPS, "eth0_dump_01_48_22_01-11-2022.pcap");
const ETH1 = join(DUMPS, "eth1_dump_01_48_22_01-11-2022.pcap");
const MU = process.env.SVA_MU_DUMP || join(REAL, "dumps/eth0_dump_23_36_29_29-10-2022.pcap");
for (const f of [ETH0, ETH1, MU]) if (!existsSync(f)) throw new Error(`нет дампа ${f}`);

const results = [];
const shots = [];
const { proc, url } = startServer();
const base = await url;
console.log("сервер:", base);
const { browser, page, log } = await openBrowser(base);

const cdp = await page.createCDPSession();
const dl = join(OUT, "download6");
rmSync(dl, { recursive: true, force: true });
mkdirSync(dl, { recursive: true });
await cdp.send("Browser.setDownloadBehavior", {
  behavior: "allow",
  downloadPath: dl,
  eventsEnabled: true,
});

// Ответы эндпоинтов этапа 6 — для проверки чисел
const got = { waveform: [], compare: [], phasors: [] };
page.on("response", async (r) => {
  const m = /\/api\/analyses\/[^/]+\/(waveform|compare|phasors)\?/.exec(r.url());
  if (!m || !r.ok()) return;
  try {
    got[m[1]].push({ url: r.url(), body: await r.json() });
  } catch {
    /* ответ отменён */
  }
});

async function local(paths) {
  const c = await api(base, "/api/analyses/local", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ paths }),
  });
  const s = await waitDone(base, c.id);
  if (s.state !== "done") throw new Error(`анализ ${c.id}: ${s.state}`);
  return { id: c.id, streams: (await api(base, `/api/analyses/${c.id}/streams`)).streams };
}

const peak = (w, ch) =>
  Math.max(...[...w.min[ch], ...w.max[ch]].filter((v) => v != null).map(Math.abs));

/** Разбор классического pcap: число записей; ошибка — исключение. */
function parsePcap(buf) {
  const magic = buf.readUInt32LE(0);
  if (magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d) throw new Error(`magic ${magic.toString(16)}`);
  const link = buf.readUInt32LE(20) & 0xffff;
  let off = 24;
  let n = 0;
  let prev = -Infinity;
  let back = 0; // метки назад бывают и в исходных файлах (CAPTURE_TIME_BACK)
  const nano = magic === 0xa1b23c4d;
  while (off < buf.length) {
    if (off + 16 > buf.length) throw new Error(`обрезанный заголовок записи на ${off}`);
    const ts = buf.readUInt32LE(off) * 1e9 + buf.readUInt32LE(off + 4) * (nano ? 1 : 1000);
    const incl = buf.readUInt32LE(off + 8);
    const orig = buf.readUInt32LE(off + 12);
    if (incl > orig || incl > 262144) throw new Error(`длина записи ${incl}/${orig}`);
    if (ts < prev) back++;
    prev = ts;
    off += 16 + incl;
    n++;
  }
  if (off !== buf.length) throw new Error("хвост после последней записи");
  return { n, link, nano, back };
}

async function download(click, re) {
  const before = new Set(readdirSync(dl));
  const done = new Promise((ok) =>
    cdp.on("Browser.downloadProgress", (e) => e.state === "completed" && ok(e)),
  );
  await click();
  await Promise.race([done, sleep(30_000)]);
  await sleep(300);
  const f = readdirSync(dl).find((x) => !before.has(x) && re.test(x));
  return f ? join(dl, f) : null;
}

const closeToasts = async () => {
  for (const x of await page.$$(".toast button.x")) await x.click().catch(() => {});
};

try {
  // ── 1. Осциллограмма окна AMU9 vodovod (из зума карточки потока) ────
  const vod = await local([ETH0, ETH1]);
  const a9 = vod.streams.find((s) => s.svid === "AMU9" && s.source.lan === "A");
  const b9 = vod.streams.find((s) => s.svid === "AMU9" && s.source.lan === "B");
  const pause = (
    await api(base, `/api/analyses/${vod.id}/issues?code=PUBLISHER_PAUSE&stream=${a9.index}`)
  ).items[0];
  const t0 = Math.round((pause.end_ts + 300e6) / 1e6) * 1e6; // после паузы
  await page.goto(`${base}/#/${vod.id}/stream/${a9.index}?from=${t0}&to=${t0 + 40e6}`, {
    waitUntil: "networkidle0",
  });
  await page.click("button::-p-text(Осциллограмма окна)");
  await page.waitForFunction(() => /\/osc\/\d+\?from=/.test(location.hash));
  await page.waitForSelector("[data-scale-note]", { timeout: 20_000 });
  await sleep(400);
  const w = got.waveform.at(-1)?.body;
  check(
    w && w.stream === a9.index && w.scaled && w.channels.length === 8,
    `waveform AMU9: поток ${w?.stream}, каналов ${w?.channels.length}, масштаб ${w?.scaled}, отсчётов ${w?.samples}`,
    results,
  );
  const pk = w ? w.channels.map((c) => [c.name, peak(w, c.index)]) : [];
  const P = Object.fromEntries(pk);
  check(
    P.Ia > 1 && P.Ib > 1 && P.Ua > 50 && P.Ub > 50 && P.Uc < 1 && P.Ic < 0.1,
    `фазы A, B есть, C ≈ 0: ${pk.map(([n, v]) => `${n} ${v.toFixed(3)}`).join(", ")}`,
    results,
  );
  const titles = await page.$$eval(".wc .t", (els) => els.map((e) => e.textContent.trim()));
  check(
    titles.some((t) => /^Токи/.test(t)) && titles.some((t) => /^Напряжения/.test(t)),
    `отдельные графики токов и напряжений: ${titles.join(" | ")}`,
    results,
  );
  const note = await page.$eval("[data-scale-note]", (e) => e.textContent);
  check(/9-2LE/.test(note) && /допущение/.test(note), `оговорка масштаба: «${note}»`, results);
  // цвета фаз по ГОСТ: легенда Ia — жёлтый, Ib — зелёный, Ic — красный, In — синий
  const phaseColors = () =>
    page.$$eval(".wc:first-of-type .chipbtn i", (els) =>
      els.map((e) => getComputedStyle(e).getPropertyValue("--c").trim()),
    );
  await page.click(".top button::-p-text(Светлая)");
  await sleep(400);
  const sw = await phaseColors();
  const rgb = (s) =>
    s.startsWith("#")
      ? [1, 3, 5].map((i) => parseInt(s.slice(i, i + 2), 16))
      : s.match(/\d+/g).slice(0, 3).map(Number);
  const [ya, gb, rc, bn] = sw.map(rgb);
  check(
    ya &&
      ya[0] > 120 &&
      ya[1] > 90 &&
      ya[2] < 60 &&
      gb[1] > gb[0] &&
      gb[1] > gb[2] &&
      rc[0] > rc[1] + 60 &&
      bn[2] > bn[0] + 60,
    `цвета фаз (светлая): ${sw.join(" ")}`,
    results,
  );
  shots.push(await shot(page, "01-osc-amu9"));

  // пик в таблице окна: Uc ≈ 0
  const ucRow = await page.$$eval(".side table.ch tr", (trs) =>
    trs.map((t) => t.textContent.replace(/\s+/g, " ").trim()).filter((t) => /^Uc/.test(t)),
  );
  check(ucRow.length === 1, `таблица окна: ${ucRow[0]}`, results);

  // темная тема
  await page.click(".top button::-p-text(Тёмная)");
  await sleep(600);
  shots.push(await shot(page, "01-osc-amu9-dark"));
  const swd = await phaseColors();
  const lum = (c) => rgb(c).reduce((a, b) => a + b, 0);
  check(
    swd.every((c, i) => lum(c) > lum(sw[i])),
    `тёмная тема: цвета фаз светлее: ${swd.join(" ")}`,
    results,
  );
  await page.click(".top button::-p-text(Авто)");

  // окно больше 2 с — подсказка «уменьшите окно»
  await page.evaluate(
    (i, s, a) => (location.hash = `#/${i}/osc/${s}?from=${a}&to=${a + 2.5e9}`),
    vod.id,
    a9.index,
    t0 - 1e9,
  );
  const tl = await page
    .waitForSelector("[data-too-long]", { timeout: 5000 })
    .then((e) => e.evaluate((x) => x.textContent))
    .catch(() => "");
  check(/уменьшите окно/.test(tl), `окно 2,5 с: «${tl.replace(/\s+/g, " ").trim()}»`, results);
  await page.click("[data-too-long] button::-p-text(200 мс с начала)");
  await page.waitForFunction(
    () => /to=/.test(location.hash) && !document.querySelector("[data-too-long]"),
  );

  // ── 2. Сравнение AMU9 LAN A / LAN B ─────────────────────────────────
  await page.evaluate(
    (i, s, a) => (location.hash = `#/${i}/osc/${s}?from=${a}&to=${a + 500e6}`),
    vod.id,
    a9.index,
    t0,
  );
  await page.click(".views button::-p-text(Сравнение)");
  await page.waitForSelector("[data-pairs]", { timeout: 20_000 });
  await sleep(300);
  const c = got.compare.at(-1)?.body;
  check(
    c && c.a === a9.index && c.b === b9.index,
    `пара по умолчанию: a ${c?.a} (LAN A), b ${c?.b} (LAN B ${b9.index})`,
    results,
  );
  check(
    c && c.pairs > 1900 && c.diff.every((d) => d.max_abs === 0),
    `разность b − a = 0 по всем каналам, пар ${c?.pairs}, только a ${c?.only_a}, только b ${c?.only_b}`,
    results,
  );
  check(
    c && c.delay_us.mean > 10 && c.delay_us.mean < 35,
    `задержка b к a: ${c?.delay_us.mean} ± ${c?.delay_us.std} мкс (${c?.delay_us.min}…${c?.delay_us.max})`,
    results,
  );
  const delayText = await page.$eval("[data-delay]", (e) => e.textContent.trim());
  check(/мкс/.test(delayText), `статистика: задержка «${delayText}»`, results);
  shots.push(await shot(page, "02-compare-amu9-lan-ab"));

  // ── 3. pcap окна (только поток) — валидный файл ────────────────────
  await closeToasts();
  const pf = await download(() => page.click("button::-p-text(pcap потока)"), /AMU9\.pcap$/);
  let pinfo = null;
  try {
    pinfo = pf ? parsePcap(readFileSync(pf)) : null;
  } catch (e) {
    check(false, `pcap не разобран: ${e.message}`, results);
  }
  check(
    pinfo && pinfo.n >= 1900 && pinfo.n <= 2100 && pinfo.link === 1,
    `pcap потока окна 500 мс: ${pf?.split("/").pop()}, записей ${pinfo?.n}, linktype ${pinfo?.link}`,
    results,
  );

  // ── 4. События: «pcap» вокруг паузы и «Осц.» на месте события ───────
  await page.evaluate((i) => (location.hash = `#/${i}/events`), vod.id);
  await page.waitForSelector('select[aria-label="Код события"]');
  await page.select('select[aria-label="Код события"]', "PUBLISHER_PAUSE");
  await page.waitForFunction(() =>
    /Показано \d+ из/.test(document.querySelector(".foot")?.textContent ?? ""),
  );
  await sleep(300);
  const row = await page.waitForSelector(".body .row .acts");
  await closeToasts();
  const ef = await download(
    () =>
      row.evaluate((el) =>
        [...el.querySelectorAll("button")].find((b) => b.textContent === "pcap").click(),
      ),
    /\.pcap$/,
  );
  let einfo = null;
  try {
    einfo = ef ? parsePcap(readFileSync(ef)) : null;
  } catch (e) {
    check(false, `pcap события не разобран: ${e.message}`, results);
  }
  check(
    einfo && einfo.n > 1000,
    `pcap вокруг события: ${ef?.split("/").pop()}, записей ${einfo?.n}, меток назад ${einfo?.back}`,
    results,
  );
  shots.push(await shot(page, "03-events-actions"));
  got.waveform.length = 0;
  await row.evaluate((el) =>
    [...el.querySelectorAll("button")].find((b) => b.textContent === "Осц.").click(),
  );
  await page.waitForFunction(() => /\/osc\/\d+\?from=/.test(location.hash));
  await page.waitForSelector(".wc canvas", { timeout: 20_000 });
  await sleep(500);
  const we = got.waveform.at(-1)?.body;
  const nulls = we ? we.max[0].filter((v) => v == null).length : 0;
  check(
    we && we.to - we.from <= 2e9 && nulls > 0,
    `осциллограмма на месте паузы: окно ${((we?.to - we?.from) / 1e6).toFixed(0)} мс, точек-разрывов ${nulls}`,
    results,
  );
  shots.push(await shot(page, "04-osc-at-pause"));

  // ── 5. Ручное назначение каналов AMU11 (4 канала) ───────────────────
  const a11 = vod.streams.find((s) => s.svid === "AMU11" && s.source.lan === "A");
  const t11 = Math.round((a11.first_ts + 200e6) / 1e6) * 1e6; // до паузы AMU11
  await page.evaluate(
    (i, s, a) => (location.hash = `#/${i}/osc/${s}?from=${a}&to=${a + 40e6}`),
    vod.id,
    a11.index,
    t11,
  );
  await page.click(".views button::-p-text(Осциллограмма)");
  await page.waitForSelector("fieldset.assign select", { timeout: 20_000 });
  const sels = await page.$$("fieldset.assign select");
  const want = ["Ua", "Ub", "Uc", "Un"];
  for (let i = 0; i < sels.length; i++) await sels[i].select(want[i] ?? "off");
  await page.waitForFunction(() =>
    [...document.querySelectorAll(".wc .t")].some((e) => /^Напряжения/.test(e.textContent)),
  );
  const saved = await page.evaluate(() =>
    Object.keys(localStorage).filter((k) => k.startsWith("sva.ch.")),
  );
  check(
    sels.length === 4 && saved.some((k) => /AMU11\|9c:d3:32:00:cb:d3\|4/.test(k)),
    `AMU11: ${sels.length} канала назначены ${want.join(", ")}, ключ ${saved.join(", ")}`,
    results,
  );
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector("fieldset.assign select");
  const kept = await page.$$eval("fieldset.assign select", (s) => s.map((x) => x.value));
  const legend = await page.$$eval(".wc .chipbtn", (b) => b.map((x) => x.textContent.trim()));
  check(
    kept.join(",") === want.join(",") && legend.some((t) => /^Ua/.test(t)),
    `назначение сохранилось после перезагрузки: ${kept.join(", ")}; легенда ${legend.join(" ")}`,
    results,
  );
  shots.push(await shot(page, "05-assign-amu11"));

  // ── 6. Векторы AMU6 / AMU9 против AMU1 (23_36_29) ──────────────────
  const mu = await local([MU]);
  const by = (sv) => mu.streams.find((s) => s.svid === sv);
  const [m1, m6, m9] = [by("AMU1"), by("AMU6"), by("AMU9")];
  const at = Math.round((m1.first_ts + 1.5e9) / 1e6) * 1e6;
  await page.evaluate(
    (i, s, a) => (location.hash = `#/${i}/osc/${s}?from=${a}&to=${a + 40e6}`),
    mu.id,
    m1.index,
    at,
  );
  await page.waitForSelector(".views button", { timeout: 20_000 });
  await page.click(".views button::-p-text(Векторы)");
  await page.waitForSelector(".streams input[type=checkbox]");
  for (const s of [m6, m9]) {
    const lab = `${s.svid} · eth0 · LAN A`;
    const cb = await page.waitForSelector(`.streams label ::-p-text(${lab})`);
    await cb.evaluate((el) => el.closest("label").querySelector("input").click());
  }
  const readAngles = async () => {
    await page.waitForFunction(
      () => document.querySelectorAll('tr[data-svid="AMU9"][data-ch="Ua"]').length === 1,
      { timeout: 20_000 },
    );
    await sleep(600);
    return page.$$eval("tr[data-ch=Ua]", (trs) =>
      Object.fromEntries(
        trs.map((t) => [t.dataset.svid, Number(t.dataset.diff || t.dataset.angle)]),
      ),
    );
  };
  const smp = await readAngles();
  shots.push(await shot(page, "06-phasors-smpcnt"));
  const ps = got.phasors.at(-1)?.body;
  check(
    ps && ps.streams.length === 3 && ps.basis === "smpcnt" && ps.ref.stream === m1.index,
    `phasors: потоки ${ps?.streams.map((s) => s.sv_id).join(", ")}, опорный ${ps?.ref.stream}:${ps?.ref.channel}`,
    results,
  );
  await page.click(".seg button::-p-text(по метке кадра)");
  await page.waitForFunction(() => document.querySelector("[data-warnings]") !== null, {
    timeout: 20_000,
  });
  const frm = await readAngles();
  const warn = await page.$eval("[data-warnings]", (e) => e.textContent.trim());
  shots.push(await shot(page, "07-phasors-frame"));
  for (const sv of ["AMU6", "AMU9"]) {
    const d = smp[sv] - frm[sv];
    check(
      smp[sv] < -8 && smp[sv] > -12.5 && Math.abs(frm[sv]) < 3 && d < -8.5 && d > -9.8,
      `${sv} Ua к AMU1: по smpCnt ${smp[sv].toFixed(2)}°, по метке кадра ${frm[sv].toFixed(2)}°, разность ${d.toFixed(2)}°`,
      results,
    );
  }
  check(/меткам кадров/.test(warn), `предупреждение basis=frame: «${warn}»`, results);
  const weak = await page.$$eval(
    "td span.faint",
    (s) => s.filter((x) => /угол не определён/.test(x.textContent)).length,
  );
  check(weak > 0, `каналы с амплитудой < 1 %: «угол не определён» — ${weak}`, results);
  await page.click(".seg button::-p-text(по smpCnt)");

  // ── 7. Загрузка без временной копии — 409 понятным текстом ─────────
  const s2 = startServer(["--no-temp-copy"]);
  const base2 = await s2.url;
  const fd = new FormData();
  fd.append("files", new Blob([readFileSync(ETH0)]), "eth0_dump_01_48_22_01-11-2022.pcap");
  const up = await (
    await fetch(`${base2}/api/analyses?count=1`, { method: "POST", body: fd })
  ).json();
  await waitDone(base2, up.id);
  const r409 = await fetch(`${base2}/api/analyses/${up.id}/waveform?stream=0&from=1&to=2`);
  const e409 = (await r409.json()).error;
  const page2 = await browser.newPage();
  await page2.goto(`${base2}/#/${up.id}/osc`, { waitUntil: "networkidle0" });
  const box = await page2
    .waitForSelector(".error-box", { timeout: 10_000 })
    .then((e) => e.evaluate((x) => x.textContent.replace(/\s+/g, " ").trim()))
    .catch(() => "");
  check(
    r409.status === 409 && /временной копии/.test(e409) && /Нет данных файла/.test(box),
    `без временной копии: API ${r409.status} «${e409}»; интерфейс «${box.slice(0, 90)}…»`,
    results,
  );
  await page2.screenshot({ path: join(OUT, "08-no-temp-copy.png") });
  shots.push(join(OUT, "08-no-temp-copy.png"));
  await page2.close();
  s2.proc.kill("SIGINT");

  // ── Офлайн и консоль ────────────────────────────────────────────────
  const foreign = foreignRequests(log, base);
  check(foreign.length === 0, `запросы вне ${base}: ${foreign.join(", ") || "нет"}`, results);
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
