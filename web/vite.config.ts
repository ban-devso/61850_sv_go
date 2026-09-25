/// <reference types="vitest/config" />
import { fileURLToPath } from "node:url";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";
import { mockApi } from "./mock/plugin.ts";

// Адрес бэкенда для dev-прокси [06, «Сервер и CLI»]: task web-dev задаёт
// SVANALYZER_API=http://127.0.0.1:8765
const api = process.env.SVANALYZER_API || "http://127.0.0.1:8765";
// SVA_MOCK=1 — отвечать на /api из фикстур (npm run dev:mock), без бэкенда
const mock = process.env.SVA_MOCK === "1";

export default defineConfig({
  base: "/",
  plugins: [svelte(), ...(mock ? [mockApi()] : [])],
  // В тестах компонентов нужна клиентская сборка Svelte, а не серверная
  resolve: process.env.VITEST ? { conditions: ["browser"] } : undefined,
  build: {
    // Сборка встраивается в бинарник через go:embed (internal/web)
    outDir: fileURLToPath(new URL("../internal/web/dist", import.meta.url)),
    emptyOutDir: true,
    target: "es2022",
    assetsDir: "assets",
    chunkSizeWarningLimit: 400,
  },
  server: {
    // localhost: Origin страницы — http://localhost:5173, как --dev-origin
    // в task web-dev
    host: "localhost",
    port: 5173,
    strictPort: true,
    // changeOrigin: Host — адрес сервера, иначе он ответит 403 (защита от
    // DNS rebinding); Origin dev-сервера разрешает serve --dev-origin
    proxy: mock ? undefined : { "/api": { target: api, changeOrigin: true } },
  },
  test: {
    include: ["src/**/*.test.ts", "mock/**/*.test.ts"],
    environment: "node",
  },
});
