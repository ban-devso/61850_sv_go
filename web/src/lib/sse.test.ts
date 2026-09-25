import { describe, expect, it } from "vitest";
import { SSEParser } from "./sse";

describe("SSEParser", () => {
  it("события progress и done", () => {
    const p = new SSEParser();
    const got = p.feed('event: progress\ndata: {"bytes":10}\n\nevent: done\ndata: {"id":"a1"}\n\n');
    expect(got).toEqual([
      { event: "progress", data: '{"bytes":10}' },
      { event: "done", data: '{"id":"a1"}' },
    ]);
  });

  it("сообщение, разрезанное на куски в любом месте", () => {
    const text = 'event: error\ndata: {"error":"прервано"}\n\n';
    for (let cut = 1; cut < text.length; cut++) {
      const p = new SSEParser();
      const got = [...p.feed(text.slice(0, cut)), ...p.feed(text.slice(cut))];
      expect(got, `разрез ${cut}`).toEqual([{ event: "error", data: '{"error":"прервано"}' }]);
    }
  });

  it("CRLF и CR как концы строк", () => {
    const p = new SSEParser();
    expect([...p.feed("event: a\r\ndata: 1\r\n\r\nevent: b\rdata: 2\r\r"), ...p.end()]).toEqual([
      { event: "a", data: "1" },
      { event: "b", data: "2" },
    ]);
  });

  it("CR в конце куска и LF в следующем — один конец строки", () => {
    const p = new SSEParser();
    const got = [...p.feed("data: x\r"), ...p.feed("\n\r"), ...p.feed("\n")];
    expect(got).toEqual([{ event: "message", data: "x" }]);
  });

  it("многострочные data, комментарии, id, поле без двоеточия", () => {
    const p = new SSEParser();
    expect(p.feed(": keep-alive\nid: 7\ndata: a\ndata:b\ndata\n\n")).toEqual([
      { event: "message", data: "a\nb\n", id: "7" },
    ]);
  });

  it("пустая строка без полей не даёт сообщения", () => {
    expect(new SSEParser().feed("\n\n\n")).toEqual([]);
  });

  it("end() досылает сообщение без завершающей пустой строки", () => {
    const p = new SSEParser();
    expect(p.feed("event: done\ndata: {}")).toEqual([]);
    expect(p.end()).toEqual([{ event: "done", data: "{}" }]);
  });
});
