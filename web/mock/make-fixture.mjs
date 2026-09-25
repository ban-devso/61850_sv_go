// Готовит фикстуру mock-сервера из JSON отчёта:
//   go run ./cmd/svanalyzer analyze --tz Europe/Moscow eth0.pcap eth1.pcap > report.json
//   node web/mock/make-fixture.mjs report.json web/mock/fixtures/pair.json
// Пути файлов заменяются на /data/dumps/<имя>, чтобы в git не попали
// пути машины разработчика.
import { readFileSync, writeFileSync } from "node:fs";

const [, , src, dst] = process.argv;
if (!src || !dst) {
  console.error("использование: node make-fixture.mjs <report.json> <fixture.json>");
  process.exit(2);
}
const r = JSON.parse(readFileSync(src, "utf8"));
for (const f of r.files ?? []) f.path = "/data/dumps/" + f.name;
writeFileSync(dst, JSON.stringify(r));
console.log(`${dst}: потоков ${r.streams.length}, событий ${r.events.length}`);
