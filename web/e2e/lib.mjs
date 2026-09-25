// Общие части сценариев приёмки: запуск svanalyzer serve, headless Chrome
// через puppeteer-core, сбор ошибок консоли и сетевых запросов.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
export const BIN = process.env.SVA_BIN || join(ROOT, "bin/svanalyzer");
export const OUT = resolve(process.env.SVA_E2E_OUT || join(ROOT, "web/e2e/out"));
export const CHROME =
  process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

mkdirSync(OUT, { recursive: true });

/** Запускает serve на свободном порту; разрешается базовым URL. */
export function startServer(extra = []) {
  if (!existsSync(BIN)) throw new Error(`нет ${BIN}: выполните task build`);
  const args = [
    "serve",
    "--no-browser",
    "--addr",
    "127.0.0.1:0",
    "--tz",
    "Europe/Moscow",
    ...extra,
  ];
  const proc = spawn(BIN, args, { stdio: ["ignore", "pipe", "pipe"] });
  const url = new Promise((ok, fail) => {
    let buf = "";
    const on = (d) => {
      buf += d;
      const m = /url=(http:\/\/127\.0\.0\.1:\d+)\//.exec(buf);
      if (m) ok(m[1]);
    };
    proc.stdout.on("data", on);
    proc.stderr.on("data", on);
    proc.on("exit", (c) => fail(new Error(`serve завершился с кодом ${c}: ${buf}`)));
    setTimeout(() => fail(new Error("serve не напечатал адрес за 10 с")), 10_000);
  });
  return { proc, url };
}

/** Браузер и страница с журналом консоли и запросов. */
export async function openBrowser(base, { width = 1440, height = 900 } = {}) {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: true,
    args: ["--no-first-run", "--no-default-browser-check", "--disable-extensions"],
    defaultViewport: { width, height, deviceScaleFactor: 1 },
  });
  const ctx = browser.defaultBrowserContext();
  await ctx.overridePermissions(base, [
    "clipboard-read",
    "clipboard-write",
    "clipboard-sanitized-write",
  ]);
  const page = await browser.newPage();
  const log = { console: [], errors: [], requests: [], failed: [] };
  page.on("console", (m) => {
    const t = m.type();
    if (t === "error" || t === "warn" || t === "warning") log.console.push(`${t}: ${m.text()}`);
  });
  page.on("pageerror", (e) => log.errors.push(String(e)));
  page.on("request", (r) => log.requests.push(r.url()));
  page.on("requestfailed", (r) => {
    // отменённые fetch (AbortController при смене вида) — не ошибка
    const why = r.failure()?.errorText ?? "";
    if (!/ERR_ABORTED/.test(why)) log.failed.push(`${r.url()} ${why}`);
  });
  return { browser, page, log };
}

/** Запросы не к серверу интерфейса (офлайн-проверка). */
export function foreignRequests(log, base) {
  return log.requests.filter((u) => !u.startsWith(base + "/") && !u.startsWith("data:"));
}

export async function shot(page, name) {
  const p = join(OUT, name + ".png");
  await page.screenshot({ path: p });
  return p;
}

export async function api(base, path, init) {
  const r = await fetch(base + path, init);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status} ${await r.text()}`);
  return r.status === 204 ? null : r.json();
}

/** Ждёт завершения анализа id через GET (без SSE). */
export async function waitDone(base, id, timeoutMs = 600_000) {
  const t0 = Date.now();
  for (;;) {
    const s = await api(base, `/api/analyses/${id}`);
    if (s.state !== "running") return s;
    if (Date.now() - t0 > timeoutMs) throw new Error(`анализ ${id} не завершился`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

export function check(ok, text, results) {
  results.push({ ok: !!ok, text });
  console.log(`${ok ? "OK  " : "FAIL"} ${text}`);
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
