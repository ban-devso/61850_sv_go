// Разбор text/event-stream [06, «SSE»]. EventSource не подходит: сервер
// шлёт событие с именем `error`, которое у EventSource совпадает с ошибкой
// соединения, а после `done` EventSource переподключается сам. Поэтому поток
// читается через fetch и разбирается здесь.

export interface SSEMessage {
  event: string;
  data: string;
  id?: string;
}

/** Потоковый разборщик: куски текста на входе, готовые сообщения на выходе. */
export class SSEParser {
  private buf = "";
  private event = "";
  private data: string[] = [];
  private id: string | undefined;

  /** Добавляет кусок потока и возвращает завершённые сообщения. */
  feed(chunk: string): SSEMessage[] {
    this.buf += chunk;
    const out: SSEMessage[] = [];
    let start = 0;
    for (;;) {
      // Строка кончается на \n, \r\n или \r
      let i = start;
      while (i < this.buf.length && this.buf[i] !== "\n" && this.buf[i] !== "\r") i++;
      if (i >= this.buf.length) break;
      // \r в конце куска: ждём, не придёт ли \n следующим куском
      if (this.buf[i] === "\r" && i + 1 >= this.buf.length) break;
      const line = this.buf.slice(start, i);
      start = this.buf[i] === "\r" && this.buf[i + 1] === "\n" ? i + 2 : i + 1;
      const msg = this.line(line);
      if (msg) out.push(msg);
    }
    this.buf = this.buf.slice(start);
    return out;
  }

  /** Досылает сообщение, если поток оборвался без пустой строки в конце. */
  end(): SSEMessage[] {
    const out = this.buf ? this.feed("\n") : [];
    const msg = this.line("");
    if (msg) out.push(msg);
    return out;
  }

  private line(line: string): SSEMessage | null {
    if (line === "") {
      if (this.data.length === 0 && !this.event) return null;
      const msg: SSEMessage = { event: this.event || "message", data: this.data.join("\n") };
      if (this.id !== undefined) msg.id = this.id;
      this.event = "";
      this.data = [];
      return msg;
    }
    if (line.startsWith(":")) return null; // комментарий, keep-alive
    const c = line.indexOf(":");
    const field = c < 0 ? line : line.slice(0, c);
    let value = c < 0 ? "" : line.slice(c + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "event":
        this.event = value;
        break;
      case "data":
        this.data.push(value);
        break;
      case "id":
        this.id = value;
        break;
    }
    return null;
  }
}

/**
 * Читает SSE по url до закрытия потока или отмены signal. onMessage
 * вызывается на каждое сообщение; возвращённое true прекращает чтение.
 */
export async function readSSE(
  url: string,
  onMessage: (m: SSEMessage) => boolean | void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch(url, { headers: { Accept: "text/event-stream" }, signal });
  if (!res.ok || !res.body) {
    let text = `HTTP ${res.status}`;
    try {
      const j = await res.json();
      if (j && typeof j.error === "string") text = j.error;
    } catch {
      /* тело не JSON */
    }
    throw new Error(text);
  }
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  const p = new SSEParser();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      const msgs = done ? p.end() : p.feed(value);
      for (const m of msgs) if (onMessage(m) === true) return;
      if (done) return;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
}
