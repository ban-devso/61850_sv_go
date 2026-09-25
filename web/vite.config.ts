/// <reference types="vitest/config" />
import { fileURLToPath } from "node:url";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";
import { mockApi } from "./mock/plugin.ts";

// Адрес бэкенда для dev-прокси: SVA_API=http://127.0.0.1:8080 npm run dev
const api = process.env.SVA_API || "http://127.0.0.1:8080";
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
    host: "127.0.0.1",
    proxy: mock ? undefined : { "/api": { target: api, changeOrigin: false } },
  },
  test: {
    include: ["src/**/*.test.ts", "mock/**/*.test.ts"],
    environment: "node",
  },
});
