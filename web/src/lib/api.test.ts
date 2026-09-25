import { afterEach, describe, expect, it, vi } from "vitest";
import { countIssues, issuesQuery, rangeCounts, timelineMarks, uploadOrder } from "./api";

afterEach(() => vi.unstubAllGlobals());

function stubFetch(body: unknown): string[] {
  const urls: string[] = [];
  vi.stubGlobal("fetch", async (u: string) => {
    urls.push(u);
    return new Response(JSON.stringify(body), { status: 200 });
  });
  return urls;
}

describe("загрузка", () => {
  it("меньшие файлы первыми: сервер копирует на диск все части, кроме последней", () => {
    const f = (name: string, n: number) => ({ name, size: n }) as File;
    expect(uploadOrder([f("eth0", 30), f("eth1", 10), f("x", 20)]).map((x) => x.name)).toEqual([
      "eth1",
      "x",
      "eth0",
    ]);
  });
});

describe("счётчики", () => {
  it("countIssues — limit=0", async () => {
    const urls = stubFetch({ total: 7, offset: 0, limit: 0, items: [] });
    expect(await countIssues("a1", { stream: [-1] })).toBe(7);
    expect(urls[0]).toBe("/api/analyses/a1/issues?stream=-1&offset=0&limit=0");
  });
  it("rangeCounts — timeline с одной корзиной", async () => {
    const urls = stubFetch({
      from: 10,
      to: 20,
      bucket_ns: 11,
      total: 6,
      rows: [
        { stream: -1, W: [1] },
        { stream: 3, E: [2], I: [3] },
      ],
      long: [],
    });
    const c = await rangeCounts("a1", 10.4, 19.6);
    expect(urls[0]).toBe("/api/analyses/a1/timeline?px=1&from=10&to=20");
    expect(c.total).toEqual({ E: 2, W: 1, I: 3 });
    expect(c.byStream.get(3)).toEqual({ E: 2, W: 0, I: 3 });
  });
});

describe("issuesQuery", () => {
  it("фильтр в параметры контракта", () => {
    const q = issuesQuery(
      {
        stream: [3, 5],
        code: ["PUBLISHER_PAUSE"],
        sev: ["E", "W"],
        from: 10.4,
        to: 20.2,
        q: " amu9 ",
        sort: "-time",
      },
      400,
      200,
    );
    expect(q.toString()).toBe(
      "stream=3%2C5&code=PUBLISHER_PAUSE&sev=E%2CW&from=10&to=21&q=amu9&sort=-time&offset=400&limit=200",
    );
  });
  it("по умолчанию — только offset и limit", () => {
    expect(issuesQuery({ sort: "time" }, 0, 1).toString()).toBe("offset=0&limit=1");
  });
});

describe("timelineMarks", () => {
  it("корзины и длинные события → отметки, длинные не дублируются точками", () => {
    const m = timelineMarks({
      from: 1000,
      to: 1399,
      bucket_ns: 100,
      total: 4,
      rows: [
        { stream: 1, W: [1, 2, 1, 0] },
        { stream: 2, E: [0, 2, 0, 0], I: [1, 0, 0, 0] },
      ],
      long: [
        {
          stream: 1,
          index: 7,
          code: "TIME_JITTER",
          severity: "W",
          start_ts: 1000,
          end_ts: 1250,
          count: 1,
        },
      ],
    });
    expect(m).toEqual([
      {
        stream: 1,
        sev: "W",
        code: "TIME_JITTER",
        start_ts: 1000,
        end_ts: 1250,
        count: 1,
        index: 7,
        long: true,
      },
      { stream: 1, sev: "W", code: "", start_ts: 1100, end_ts: 1200, count: 1, index: -1 },
      { stream: 2, sev: "E", code: "", start_ts: 1100, end_ts: 1200, count: 2, index: -1 },
      { stream: 2, sev: "I", code: "", start_ts: 1000, end_ts: 1100, count: 1, index: -1 },
    ]);
  });
});
