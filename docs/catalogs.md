# Каталоги и обслуживание

[К началу](../README.md) · [Инструменты и примеры](usage.md)

Все команды запускаются из корня проекта. У каждого источника свой индекс SQLite. Состояние ready на верхнем уровне относится к Enterprise ATT&CK. Остальные источники можно загружать по мере необходимости.

## Ручное обновление

~~~powershell
python -I -B kb.py status --compact
python -I -B kb.py update --only attack
python -I -B kb.py update --only sigma
python -I -B kb.py update --only nvd --years 2021
python -I -B kb.py update --only cve --cve-source release --threads 8
python -I -B kb.py update --only risk
~~~

Команда update без параметров проверяет восемь основных источников. Параметр --with-blue добавляет четыре защитных каталога. Для полного обновления с суточным снимком CVE выполните следующую команду. Потребуются сеть, время и дополнительное место для архива, временных файлов и предыдущих индексов.

~~~powershell
python -I -B kb.py update --with-blue --cve-source release --threads 8
~~~

| Значение --only | Источник и особенности |
|---|---|
| attack | [MITRE ATT&CK Enterprise STIX](https://github.com/mitre-attack/attack-stix-data). Техники, статус, замены, связи обнаружения |
| cve | [CVE List V5](https://github.com/CVEProject/cvelistV5). Ветка main или [суточный снимок](https://github.com/CVEProject/cvelistV5/releases) без последующих дельт |
| cwe | [MITRE CWE](https://cwe.mitre.org/data/downloads.html). Определения слабостей |
| nvd | [NVD JSON 2.0](https://nvd.nist.gov/vuln/data-feeds). Отдельный индекс на год, до четырёх лет одновременно |
| bdu | [БДУ ФСТЭК](https://bdu.fstec.ru/). Явные внешние ID и отдельные строки компонентов |
| kev | [CISA KEV](https://github.com/cisagov/kev-data). Сведения об известной эксплуатации |
| epss | [EPSS](https://www.first.org/epss/). Оценка и перцентиль на дату снимка |
| vulnrichment | [CISA ADP](https://github.com/cisagov/vulnrichment). Данные из локального архива CVE List V5 |
| sigma | [SigmaHQ](https://github.com/SigmaHQ/sigma). Выборочные метаданные из rules/ |
| d3fend | [MITRE D3FEND](https://d3fend.mitre.org/). Идентификаторы и названия защитных мер |
| lolbas | [LOLBAS](https://github.com/LOLBAS-Project/LOLBAS). Имена программ из дерева проекта |
| gtfobins | [GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io). Имена утилит из дерева проекта |

Группа vulns объединяет cve, cwe и nvd. Группа risk объединяет kev, epss и vulnrichment. Группа blue объединяет четыре последних каталога таблицы.

При поддержке диапазонов HTTP загрузчик суточного снимка CVE сохраняет завершённые части в data/downloads/. После прерывания повторите ту же команду. Для обновления Vulnrichment нужен соответствующий архив CVE. При состоянии stale пересоберите индекс командой update --only vulnrichment.

## Локальные выгрузки

Если сервер БДУ недоступен из Python, скачайте официальную таблицу отдельно и передайте путь к файлу. Не отключайте проверку TLS.

~~~powershell
python -I -B kb.py update --only bdu --bdu-file "../feeds/vullist.xlsx"
python -I -B kb.py update --only attack --file "../feeds/enterprise-attack.json"
python -I -B kb.py update --only nvd --years 2021 --from-dir "../feeds"
~~~

С --from-dir все файлы выбранного источника берутся из указанной папки. Для NVD нужны оба файла одного выпуска, например nvdcve-2.0-2021.meta и nvdcve-2.0-2021.json.gz. Для других каталогов используются следующие имена.

| Источник | Файлы |
|---|---|
| Enterprise, CWE, БДУ | enterprise-attack.json, cwec_latest.xml.zip, vullist.xlsx |
| CVE | cvelistV5-main.zip или один полный суточный архив *_all_CVEs_at_midnight.zip.zip |
| KEV, EPSS | known_exploited_vulnerabilities.json, epss_scores-current.csv.gz |
| Blue Team | sigma-master.zip, d3fend.json, lolbas-tree.json, gtfobins-tree.json |

## Диагностика

~~~powershell
python -I -B kb.py status
python -I -B kb.py blue-status
python -I -B kb.py check
python -I -B kb.py audit --deep
~~~

check проверяет регистрацию LM Studio и локальный обмен MCP. Незаполненные каталоги видны отдельно. Проверку audit --deep выполняйте после загрузки основных каталогов. Она не охватывает необязательные индексы документов и Windows. Перед повторным импортом этих двух индексов сохраните нужную копию отдельно.

Если обновление завершилось частично, изучите errors и повторите update --only для указанного источника. Для NVD можно добавить --years. При смене снимков проверьте файлы с суффиксом .previous.sqlite. Перед ручным восстановлением закройте клиенты и сохраните текущие данные. На Windows проверьте, что пользователь LM Studio может читать индексы.

This product uses data from the NVD API but is not endorsed or certified by the NVD. The client downloads the NVD 2.0 JSON feeds. MITRE ATT&CK®, CVE® and CWE™ are the respective marks of their owners.
