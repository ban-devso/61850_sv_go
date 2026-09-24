# svanalyzer

Анализатор дампов SV-потоков IEC 61850-9-2 / 9-2LE / IEC 61869-9 (pcap, pcapng)
с локальным web-интерфейсом. Один исполняемый файл без зависимостей: запускает
сервер на `127.0.0.1` и открывает браузер. Для автоматизации есть CLI.

Находит потери и паузы потоков (в том числе паузы в целые секунды при непрерывном
smpCnt), дубли, джиттер, смену синхронизации, рассинхронизацию MU, провалы сетей
PRP и ошибки формата кадра.

> Проект в разработке. Состояние — в [docs/PLAN.md](docs/PLAN.md).

## Разработка

Нужны Go (нужная версия 1.27.1 подтянется сама через `GOTOOLCHAIN=auto`)
и [Task](https://taskfile.dev/).

```bash
task tests        # юнит-тесты
task tests-real   # тесты на реальных дампах (нужен testdata/real)
task lint         # golangci-lint
task format       # gofumpt + gci
task build        # bin/svanalyzer
task build-windows
```

Документация — [docs/](docs/README.md).
