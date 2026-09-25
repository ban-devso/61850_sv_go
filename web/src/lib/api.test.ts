import { describe, expect, it } from "vitest";
import { issuesQuery, timelineMarks } from "./api";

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
  it("корзины и длинные события → отметки", () => {
    const m = timelineMarks({
      from: 1000,
      to: 1400,
      bucket_ns: 100,
      total: 5,
      rows: [{ stream: 2, E: [0, 2, 0, 0], I: [1, 0, 0, 0] }],
      long: [
        {
          stream: 1,
          sev: "W",
          code: "TIME_JITTER",
          start_ts: 1000,
          end_ts: 1300,
          count: 2,
          index: -1,
        },
      ],
    });
    expect(m).toEqual([
      {
        stream: 1,
        sev: "W",
        code: "TIME_JITTER",
        start_ts: 1000,
        end_ts: 1300,
        count: 2,
        index: -1,
      },
      { stream: 2, sev: "I", code: "", start_ts: 1000, end_ts: 1100, count: 1, index: -1 },
      { stream: 2, sev: "E", code: "", start_ts: 1100, end_ts: 1200, count: 2, index: -1 },
    ]);
  });
});
