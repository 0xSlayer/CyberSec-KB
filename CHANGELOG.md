# История изменений

## 0.9.0 — 2026-12-23

### Added

- Interactive terminal UI and animated benchmark progress.
- LM Studio model inspection and benchmark diagnostics.
- Managed AD-01 investigation with evidence collection.
- Analyst system prompt versions 1.5, 1.6 and 1.7.
- Local PDF library with page-level indexing.
- Lexical, vector and hybrid retrieval.
- Evidence-grounded RAG prompt 1.1.
- Compact grouped self-test interface.
- BDU benchmark support.

### Improved

- Benchmark timeouts and cancellation handling.
- API recovery and partial report preservation.
- Windows terminal UTF-8 compatibility.
- Evidence validation and source citation instructions.
- Extended regression test coverage.
- CLI and benchmark documentation.

### Validation

- 133 automated tests passed on Windows.
- GitHub Actions CI passed for the merged feature branch.

## 0.8.0

Первая публичная версия CyberSec-KB. Проект работает локально из командной строки и через MCP в LM Studio.

### Возможности

- 27 инструментов MCP для анализа событий, проверки выводов и поиска по локальным справочникам.
- Разбор журналов Windows Security, Sysmon, Kerberos и Linux Audit. Проверка хронологии, объёма трафика и наличия полей в исходных записях.
- Поиск техник Enterprise ATT&CK, замен отозванных идентификаторов, защитных мер D3FEND и метаданных правил Sigma.
- Сопоставление сведений об уязвимостях из CVE, NVD, CWE, БДУ, CISA KEV, EPSS и CISA ADP.
- Поиск по локальным документам с указанием строк и сравнение ответов моделей с отчётами в CSV и HTML.

### Исправления для Windows

- При замене существующего файла `mcp.json` команда `setup` проверяет DACL. При расхождении она пытается восстановить исходные правила и повторно проверяет результат.
- Если восстановить права не удалось, программа проверяет, можно ли вернуть исходный файл без потери параллельных правок.
- Тест DACL читает права через .NET Framework без загрузки модуля PowerShell с командой `Get-Acl`.

### Проверка и установка

- GitHub Actions запускает тесты на Windows и Ubuntu с Python 3.11 и 3.14. Проверка DACL выполняется только в Windows.
- Для [учебного примера](README.md#попробовать-без-сети) достаточно Python 3.11+ и SQLite с FTS5.
- Снимки каталогов загружаются вручную. Порядок обновления и восстановления описан в [руководстве по каталогам](docs/catalogs.md).
