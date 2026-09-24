# 01. Обзор проекта OGT Commander

> Документ описывает legacy-проект **OGT Commander** (Python/PySide6,
> репозиторий `github.com/ban-devso/OGTC`). Исходники анализатора для сверки
> лежат в `legacy/python/`. Для новой реализации важны целевые правила из
> [02, разд. 3](02-sv-analyzer-business-logic.md) и справочник [05](05-iec61850-sv-reference.md).

## Назначение

**OGT Commander** (в метаданных сборки — «61850-SV OpsM GSM Toolkit Commander», v4.0.0.1,
© Bykov 2024) — десктопный инструмент инженера наладки/эксплуатации цифровой подстанции.
Он собран из нескольких независимых утилит под одним окном Qt:

| Функция | Модули | Статус для переписывания |
|---|---|---|
| **Анализатор дампов SV-потоков IEC 61850-9-2 (pcap)** | `pcap_sv_module.pyw`, `IEC61850_class.pyw`, `ui_61850_9_2_pcap.*` | **В скоупе — основная функциональность** |
| Сбор информации об устройствах по telnet | `infodev_module.pyw`, `telnet_module.pyw`, `telnet_chekbox_class.pyw`, `ui_telnet_box.*` | вне скоупа |
| Сбор информации по DAS (ssh) | `infodas_module.pyw` | вне скоупа |
| Опрос сетевых интерфейсов (ssh) | `interface_module.pyw` | вне скоупа |
| Бэкап конфигураций по ssh | `backup_module.pyw`, `backup_telnet.py` | вне скоупа |
| Монитор GSM-модемов и процессов DAS (`iec_controls`, `ex001`) | `gsm_monitor_class.pyw`, `ssh_mon_module.py`, `ui_das_gsm_mon.*` | вне скоупа |
| Главное окно, списки IP из Excel, экспорт логов | `main.pyw`, `ui_main.*` | вне скоупа |

## Технологический стек (текущий)

- Python 3 + **PySide6 6.6** (Qt Widgets), окна без рамки, стили через `setStyleSheet`.
- UI описан в Qt Designer (`*.ui`), генерируется в `ui_*.py` через `generate.bat`
  (`pyside6-uic`, `pyside6-rcc` для `res-cr.qrc` → `res_rc.py`).
- Разбор pcap — **dpkt**; метрики процесса — **psutil**.
- Excel — **pandas + openpyxl**; сеть — **paramiko**, **telnetlib**, **ping3**, **netmiko**.
- Дистрибуция — **PyInstaller** (`OGT Commander.spec`, onefile, windowed) →
  `dist/OGT Commander.exe` (~80 МБ, лежит в git).
- Целевая ОС — Windows (пути вида `W:\IPK_Патч_Core_Linux\...` захардкожены в `.spec`
  и отладочных блоках).

## Структура репозитория

```
main.pyw                 точка входа, MainWindow, открытие дочерних окон
IEC61850_class.pyw       окно анализатора SV + QThread + экспорт xlsx
pcap_sv_module.pyw       ядро анализатора: чтение pcap, разбор SV/PRP, детекторы
test_RMS.py              прототип расчёта RMS по периодам (не подключён)
datasetouimac            база OUI (формат manuf Wireshark, ~50k строк) — не подключена
ui_*.ui / ui_*.py        формы Qt Designer и сгенерированный код
res-cr.qrc / res_rc.py   ресурсы (иконки из icon/)
Script_Style.py          утилита извлечения stylesheet'ов из сгенерированного кода
OGT Commander.spec       конфигурация PyInstaller
MyAppVersionInfo.txt     ресурс версии для exe
requirements.txt         зависимости (UTF-16 LE!)
dist/                    собранный exe (бинарник в git)
__pycache__/, .idea/     артефакты IDE/интерпретатора (в git)
```

## Поток работы пользователя с анализатором

1. Главное окно → кнопка «61850-9-2» → открывается диалог `ExtendedDialog61850`.
2. «Выбрать файл pcap» → `QFileDialog` (фильтр `*.pcap`); при размере > 100 МБ —
   предупреждение о долгой обработке.
3. «Старт» → `PCAPThread.run()` → `pcap_sv_module.start_pcap_analysis(path)`.
4. По завершении в окне заполняются:
   - таблица **потоков** (одна строка на svID);
   - таблица **ошибок и предупреждений** (события между парами пакетов);
   - лог: число ошибок/предупреждений, затраченная ОЗУ и время.
5. «Excel» → файл `61850_9_2_pcap_<имя pcap>.xlsx` рядом с исходным дампом,
   листы `61850_9_2` (потоки) и `Ошибки` (ошибки + предупреждения), автофильтр,
   рамки, автоширина.

Остановка анализа не реализована (кнопка закомментирована, флаг `stop_requested`
проверяется только до старта). Прогресс-бар не подключён.

Бизнес-правила анализа описаны в [02-sv-analyzer-business-logic.md](02-sv-analyzer-business-logic.md).
