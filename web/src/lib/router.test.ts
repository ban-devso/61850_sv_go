import { describe, expect, it } from "vitest";
import { formatHash, parseHash } from "./router";

describe("router", () => {
  it("пусто — без анализа", () =>
    expect(parseHash("")).toMatchObject({ id: null, tab: "overview" }));

  it("карточка потока с зумом в нс — туда и обратно", () => {
    const h = "#/a1/stream/12?from=1667256502599623000&to=1667256504400910000";
    const r = parseHash(h);
    expect(r).toEqual({
      id: "a1",
      tab: "stream",
      stream: 12,
      from: 1667256502599623000,
      to: 1667256504400910000,
    });
    expect(formatHash(r)).toBe(h);
  });

  it("неверный интервал отбрасывается", () => {
    expect(parseHash("#/a1/stream/3?from=10&to=5")).toMatchObject({
      stream: 3,
      from: null,
      to: null,
    });
  });

  it("неизвестная вкладка — обзор", () => expect(parseHash("#/a1/xyz").tab).toBe("overview"));

  it("осциллограмма: поток и окно в маршруте", () => {
    const r = parseHash("#/a1/osc/12?from=100&to=200");
    expect(r).toEqual({ id: "a1", tab: "osc", stream: 12, from: 100, to: 200 });
    expect(formatHash(r)).toBe("#/a1/osc/12?from=100&to=200");
  });

  it("события", () =>
    expect(formatHash({ id: "x y", tab: "events", stream: null, from: null, to: null })).toBe(
      "#/x%20y/events",
    ));
});
