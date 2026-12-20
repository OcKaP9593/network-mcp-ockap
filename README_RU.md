# network-mcp-ockap — подробное руководство (русский)

> Полное описание возможностей MCP-сервера `network-mcp-ockap` — форка `labeveryday/network-mcp`
> с фиксами под русскую Windows и полностью русифицированными сообщениями.
>
> Примеры в этой документации используют **вымышленную** сеть `192.168.50.0/24`
> с тестовым SIP-телефоном `192.168.50.163` (Yealink) и внешние цели `ya.ru`, `8.8.8.8`.
> Все строки `summary` сервер возвращает на русском.
>
> Пакет: `pip install network-mcp-ockap`
> Репозиторий: <https://github.com/OcKaP9593/network-mcp-ockap>

---

## Оглавление

1. [Что это такое](#1-что-это-такое)
2. [Что отдаёт сервер — формат ответов](#2-что-отдаёт-сервер--формат-ответов)
3. [Безопасность и конфигурация (allowlist)](#3-безопасность-и-конфигурация-allowlist)
4. [Инструменты по группам — как пользоваться](#4-инструменты-по-группам--как-пользоваться)
   - 4.1 Базовые проверки связи: `ping`, `traceroute`, `dns_lookup`, `port_check`
   - 4.2 Групповые проверки: `batch_ping`, `batch_port_check`, `batch_dns_lookup`
   - 4.3 Локальная сеть: `get_interfaces`, `get_routes`, `get_dns_config`, `get_arp_table`, `get_connections`, `get_public_ip`
   - 4.4 Планирование сети: CIDR-математика и VLAN
   - 4.5 Внешние данные: `rdap_lookup`, `asn_lookup`
   - 4.6 Анализ захватов трафика (pcap)
   - 4.7 Служебные: `capabilities`, `mtr`
5. [Сценарий диагностики: SIP-телефон «не звонит»](#5-сценарий-диагностики)
6. [Сводка: что сервер умеет и чего не умеет](#6-сводка-возможностей-и-ограничений)
7. [Полный справочник инструментов](#7-полный-справочник-инструментов)
8. [Чем наш форк отличается от upstream](#8-чем-наш-форк-отличается-от-upstream)

---

## 1. Что это такое

`network-mcp-ockap` — это **MCP-сервер** (Model Context Protocol) для сетевой диагностики.
Он даёт локальной ИИ (Cherry Studio, Claude Desktop, Cursor, Ollama-агентам) **набор из 34 инструментов**,
выполняющих реальные сетевые проверки с этой машины: ping, traceroute, DNS, сканирование портов,
опрос ARP/маршрутов, анализ pcap-файлов, CIDR/VLAN-расчёты и WHOIS/ASN-запросы.

Ключевая особенность — сервер **не возвращает сырой вывод консоли**, а отдаёт:

1. **Структурированный JSON** (поля `target`, `packets_sent`, `avg_latency_ms`, ...), который
   программа/ИИ может разбирать программно;
2. **Короткое человекочитаемое резюме** `summary` — готовую фразу «для LLM», чтобы агент
   экономил контекстное окно и не разбирал тонну текста.

Пример — вместо нескольких строк вывода `ping` ИИ получает:

```json
{
  "success": true,
  "target": "ya.ru",
  "packets_sent": 4,
  "packets_received": 4,
  "packet_loss_percent": 0.0,
  "avg_latency_ms": 33.0,
  "summary": "ya.ru доступен. Получено 4/4 пакетов, средняя задержка 33.0 мс"
}
```

Логика «что проверять» остаётся за ИИ, а «как выполнить и распарсить» — за сервером.

---

## 2. Что отдаёт сервер — формат ответов

Все инструменты (кроме двух, отмеченных ниже) возвращают JSON-объект с обязательным полем:

| Поле | Смысл |
|---|---|
| `success` | `true`/`false` — удалось ли выполнить операцию (не «хост жив»!) |
| `summary` | Одна строка-резюме **на русском**, готовая для чтения ИИ |
| остальные поля | Специфичны для инструмента (см. справочник в разделе 7) |

**Исключения:**
- `get_conversations` возвращает **список** JSON-объектов (без поля `summary`).

Значение `success` — это «операция выполнена», а не «всё хорошо»:
- `ping` → `success: true` значит «пришли ответы ICMP»;
- `port_check` → `success: true` значит «проверка прошла» (порт может быть закрыт — смотрите `is_open`).

---

## 3. Безопасность и конфигурация (allowlist)

Сервер проверяет каждую цель (host/IP) против политики **до того, как выполнить** проверку.
Политика задаётся в `config.yaml` (в рабочей папке сервера) или переменными `NETWORK_MCP_*`:

```yaml
security:
  # Если задан — разрешены ТОЛЬКО эти цели
  allowed_targets:
    - "192.168.50.0/24"
  # Запрещённые цели (проверяются после allowlist)
  blocked_targets:
    - "*.gov"
    - "localhost"
    - "127.0.0.0/8"
  # Приватные IP НЕ блокируем (нужно для локальных устройств)
  block_private: false
  # Защита от обращений к cloud-metadata (AWS 169.254.169.254 и т.п.)
  block_cloud_metadata: true

pcap:
  max_packets: 100000
  allow_custom_filters: true
  allowed_paths:
    - "."
    - "~/Desktop"
    - "~/Documents"
```

**Как это выглядит вживую.** С конфигом выше внешний хост `ya.ru` заблокирован —
сервер вообще не выполняет проверку и объясняет причину:

```json
{
  "success": false,
  "target": "ya.ru",
  "summary": "Цель заблокирована политикой безопасности: 'ya.ru' не входит в список разрешённых (allowlist)"
}
```

Это **фича, а не баг**: агент не сможет «сбежать» из вашей сети или устроить сканирование
чужих IP. Для тестов с внешними целями добавьте их в `allowed_targets` (например `ya.ru`, `8.8.8.8`)
или временно очистите список (все цели разрешены, кроме блок-листа).

В pcap-инструментах есть отдельная защита: **можно анализировать только файлы** из
разрешённых каталогов (`pcap.allowed_paths`), а «свободный» scapy-фильтр проходит
многоуровневую проверку безопасности (blocked-ключевые слова + AST-валидация).

---

## 4. Инструменты по группам — как пользоваться

> Примеры ниже — **реальные** вызовы через MCP-клиент, но адреса заменены на
> документационные. Полные ответы можно воспроизвести скриптом из раздела 4.8.

### 4.1 Базовые проверки связи

#### `ping(target, count=4, timeout=5)`

Проверка доступности хоста по ICMP и замер задержек (мин/сред/макс, потери).

**Локальный телефон (192.168.50.163):**
```json
{
  "success": true, "target": "192.168.50.163",
  "packets_sent": 4, "packets_received": 4, "packet_loss_percent": 0.0,
  "min_latency_ms": 0.0, "avg_latency_ms": 1.0, "max_latency_ms": 2.0,
  "summary": "192.168.50.163 доступен. Получено 4/4 пакетов, средняя задержка 1.0 мс"
}
```

**Внешний (ya.ru, с allowlist на ya.ru):**
```json
{
  "success": true, "target": "ya.ru", "resolved_ip": "77.88.55.242",
  "packets_sent": 4, "packets_received": 4, "packet_loss_percent": 0.0,
  "min_latency_ms": 32.0, "avg_latency_ms": 33.0, "max_latency_ms": 34.0,
  "summary": "ya.ru доступен. Получено 4/4 пакетов, средняя задержка 33.0 мс"
}
```

**Недоступный хост (192.168.50.254):**
```json
{
  "success": false, "packets_sent": 2, "packets_received": 0, "packet_loss_percent": 100.0,
  "summary": "192.168.50.254 недоступен — не получено ICMP-ответов. Хост может быть выключен или блокировать ICMP"
}
```

*Что понимает ИИ:* хост отвечает/не отвечает, есть ли потери, какая задержка.
Разница avg 1 мс (локальная сеть) против 33 мс (до ya.ru) сразу показывает «где сосредоточена задержка».

---

#### `traceroute(target, max_hops=30, timeout=5)`

Путь до цели: список хопов с IP, задержками и пометкой, дошёл ли пакет.

**Внутри сети (192.168.50.163)** — один хоп:
```json
{
  "success": true, "target": "192.168.50.163",
  "reached_destination": true, "total_hops": 1,
  "hops": [{ "hop_number": 1, "ip_address": "192.168.50.163",
             "avg_latency_ms": 1.0, "is_destination": true }],
  "summary": "Маршрут до 192.168.50.163 проходит через 1 хоп(ов) и достигает цели"
}
```

**В интернет (ya.ru)** — видна вся цепочка: шлюз → core → провайдер → сервер Яндекса:
```json
{
  "success": true, "target": "ya.ru", "resolved_ip": "77.88.55.242",
  "reached_destination": true, "total_hops": 9,
  "hops": [
    { "hop_number": 1, "ip_address": "192.168.50.1",   "avg_latency_ms": 1.0 },
    { "hop_number": 2, "ip_address": "192.168.50.105",  "avg_latency_ms": 1.3 },
    { "hop_number": 3, "ip_address": "109.195.225.252", "avg_latency_ms": 2.0 },
    ...
    { "hop_number": 9, "ip_address": "77.88.55.242", "is_destination": true }
  ],
  "summary": "Маршрут до ya.ru проходит через 9 хоп(ов) и достигает цели"
}
```

*Что понимает ИИ:* где теряется связь — если пакеты «умирают» на хопе 3, проблема у
провайдера; если на хопе 1 — локальный коммутатор/шлюз. Хопы с `packet_loss: true`
или задержкой > 100 мс попадают в `issues_detected`.

---

#### `dns_lookup(query, record_type="A", nameserver=None)`

DNS-запросы: A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, ANY + обратный запрос по IP.

**Прямой (A-запись ya.ru):**
```json
{
  "success": true, "query": "ya.ru", "query_type": "forward",
  "records": [
    { "record_type": "A", "value": "77.88.55.242", "ttl": 300 },
    { "record_type": "A", "value": "77.88.44.242", "ttl": 300 }
  ],
  "response_time_ms": 12.3,
  "summary": "ya.ru разрешается в: 77.88.55.242, 77.88.44.242"
}
```

**MX (почта):**
```json
{ "success": true, "records": [{ "record_type": "MX", "value": "mx.yandex.ru", "priority": 10 }],
  "summary": "ya.ru разрешается в: 10 mx.yandex.ru." }
```

**Обратный (PTR):**
```json
{ "success": true, "query_type": "reverse",
  "records": [{ "record_type": "PTR", "value": "yandex.ru" }],
  "summary": "Обратный DNS для 70.55.88.77.in-addr.arpa.: yandex.ru" }
```

**Несуществующий домен:**
```json
{ "success": false, "summary": "DNS-запрос не выполнен: no-such-host-xyz.ru не существует (NXDOMAIN)" }
```

**Локальный узел (PTR):** ожидаемо `NXDOMAIN` — во внутренней зоне обратных записей нет.
*Вывод для ИИ:* «обратного DNS нет — это норма для локальной сети, доверяем статике/ARP».

---

#### `port_check(target, port, timeout=5, grab_banner=True)`

Проверка **TCP-порта**: открыт ли, скорость ответа, попытка снять баннер службы.

**SIP-телефон 192.168.50.163 — порт 443 (веб-интерфейс):**
```json
{
  "success": true, "target": "192.168.50.163", "port": 443,
  "is_open": true, "response_time_ms": 0.8, "service_hint": "HTTPS",
  "summary": "Порт 443 на 192.168.50.163 ОТКРЫТ (HTTPS). Время ответа: 0.8 мс"
}
```

**Порт 80 — закрыт:**
```json
{ "success": true, "port": 80, "is_open": false,
  "summary": "Порт 80 на 192.168.50.163 ЗАКРЫТ или фильтруется (ожидалось: HTTP)" }
```

**Порт 5060 (SIP) — закрыт по TCP** (телефон обычно слушает SIP по UDP, а инструмент — TCP):
```json
{ "success": true, "port": 5060, "is_open": false,
  "summary": "Порт 5060 на 192.168.50.163 ЗАКРЫТ или фильтруется" }
```

**ya.ru — 443 открыт:**
```json
{ "success": true, "port": 443, "is_open": true, "response_time_ms": 52.2, "service_hint": "HTTPS",
  "summary": "Порт 443 на ya.ru ОТКРЫТ (HTTPS). Время ответа: 52.2 мс" }
```

*Важно:* порт проверяется **только по TCP**. UDP-сервисы (SIP 5060/UDP, SNMP 161/UDP)
этим инструментом не проверяются — это ограничение (см. раздел 6).

---

### 4.2 Групповые проверки

#### `batch_ping(targets, count=4, timeout=5, max_concurrent=10)`

Пинг нескольких целей параллельно — одна проверка вместо N вызовов:

```json
{
  "success": true, "total_targets": 4, "successful": 4, "failed": 0,
  "results": [
    { "target": "192.168.50.163", "success": true, "avg_latency_ms": 1.0 },
    { "target": "192.168.50.1",   "success": true, "avg_latency_ms": 1.0 },
    { "target": "ya.ru",          "success": true, "avg_latency_ms": 34.0 },
    { "target": "8.8.8.8",        "success": true, "avg_latency_ms": 53.0 }
  ],
  "summary": "Пакетный пинг: доступно 4/4 целей. Доступны: 192.168.50.163, 192.168.50.1, ya.ru, 8.8.8.8"
}
```

*Применение:* быстрое «состояние сети одним запросом». Если цель заблокирована политикой,
она попадёт в результаты с `error` и не сломает весь батч.

#### `batch_port_check(target, ports, timeout=2, max_concurrent=20)`

Скан нескольких портов одного хоста:

```json
{
  "success": true, "target": "192.168.50.163",
  "total_ports": 6, "open_ports": 1, "closed_ports": 5,
  "results": [
    { "port": 22,   "is_open": false, "service_hint": "SSH" },
    { "port": 443,  "is_open": true,  "service_hint": "HTTPS" },
    { "port": 5060, "is_open": false }
  ],
  "summary": "Скан портов 192.168.50.163: открыто 1, закрыто 5. Открыты: 443"
}
```

*Применение:* быстрый «что слушает устройство» — телефон, коммутатор, сервер.

#### `batch_dns_lookup(queries, record_type="A")`

Резолв нескольких имён параллельно (в тесте: 3/3 успешных — ya.ru, mail.ru, google.com).

---

### 4.3 Локальная сеть (этот компьютер)

#### `get_interfaces()`
Список сетевых адаптеров: имя, статус, MAC, IPv4/IPv6, маска. Поле `primary_ip`
указывает **рабочий адрес** — тот, что лежит в подсети default gateway (при нескольких
адресах на одном адаптере сервер корректно выбирает основной, а не «первый из ipconfig»).

#### `get_routes()`
Таблица маршрутов + шлюз по умолчанию (`default_gateway`). *Применение:* ИИ понимает,
«в какую сеть этот компьютер ходит напрямую, а куда — через шлюз».

#### `get_dns_config()`
Какие DNS-серверы настроены и домены поиска.

#### `get_arp_table()`
ARP-таблица (IP ↔ MAC). **Ключевая фича для MAC/VLAN-анализа**: по OUI (первые 3 байта MAC)
можно определить вендора — например `24:9a:d8:...` — это **Yealink** (SIP-телефоны).

```json
{
  "success": true,
  "entries": [
    { "ip_address": "192.168.50.163", "mac_address": "24:9a:d8:00:11:22" }
  ],
  "summary": "ARP-таблица содержит 140 записей"
}
```

#### `get_connections(protocol=None, state=None)`
Активные TCP/UDP-соединения этого компьютера: локальные/удалённые адреса, порты,
состояния (LISTENING / ESTABLISHED / TIME_WAIT...). *Применение:* что слушает машина, куда ходит.

#### `get_public_ip(timeout=10)`
Внешний IP через ipify.org. *Применение:* проверка выхода в интернет и NAT.

---

### 4.4 Планирование сети — CIDR-математика и VLAN

Эти инструменты **чистые** (не делают сетевых вызовов, детерминированные) — безопасны,
мгновенны и идеальны для «бумажной» работы NOC.

#### `cidr_info(cidr)`
Вся арифметика подсети одним вызовом:

```json
{
  "success": true, "cidr_input": "192.168.50.0/24",
  "network_address": "192.168.50.0", "broadcast_address": "192.168.50.255",
  "netmask": "255.255.255.0", "prefix_length": 24,
  "total_addresses": 256, "usable_host_addresses": 254,
  "first_usable": "192.168.50.1", "last_usable": "192.168.50.254",
  "summary": "192.168.50.0/24 (IPv4): 254 адресов для хостов, диапазон 192.168.50.1 - 192.168.50.254"
}
```

#### `ip_in_subnet(ip, cidr)`
Проверка принадлежности IP подсети + «это рабочий хост или broadcast/network»:
для `192.168.50.255` вернёт `is_usable_host: false`, `special_ip: "broadcast"`.

#### `subnet_split(cidr, new_prefix=None, count=None)`
Деление: `192.168.50.0/24` → 4 подсети /26.

#### `cidr_summarize(cidrs)`
Агрегация (суммаризация) маршрутов: `[.../25, .../25]` → `.../24`.

#### `check_overlaps(cidrs)`
Поиск пересечений — защита от ошибок планирования.

#### `validate_vlan_map(vlan_map)`
Проверка карты VLAN→подсеть на формат и пересечения. Принимает краткий
(`{"10": "192.168.10.0/24"}`) и полный формат с именем VLAN.

#### `find_vlan_for_ip(ip, vlan_map)` — «где живёт этот IP?»

```json
{ "success": true, "ip_input": "192.168.50.163", "match_type": "ONE_MATCH",
  "matches": [{ "vlan_id": "11", "cidr": "192.168.50.0/24" }],
  "summary": "IP 192.168.50.163 соответствует VLAN 11 (192.168.50.0/24)" }
```

#### `ip_in_vlan(ip, vlan_id, vlan_map)`
Проверка конкретного VLAN + «предположение» (best guess), если IP не в этом VLAN.

#### `plan_subnets(parent_cidr, requirements)` — проектировщик VLAN

```json
{ "success": true, "parent_cidr": "10.0.0.0/23",
  "allocations": [
    { "vlan_id": "10", "name": "Пользователи", "requested_hosts": 120, "allocated_cidr": "10.0.0.0/25" },
    { "vlan_id": "20", "name": "Голос", "requested_hosts": 60, "allocated_cidr": "10.0.0.128/26" },
    { "vlan_id": "30", "name": "Принтеры", "requested_prefix": 26, "allocated_cidr": "10.0.0.192/26" }
  ],
  "remaining": { "free_cidrs": ["10.0.1.0/24"] },
  "summary": "Выделено 3/3 VLAN из 10.0.0.0/23." }
```

---

### 4.5 Внешние данные: RDAP и ASN

#### `rdap_lookup(query, timeout=10)` — WHOIS-стиль (кто владеет диапазоном/доменом)

```json
{
  "success": true, "query": "77.88.55.70", "query_type": "ip",
  "start_address": "77.88.55.0", "end_address": "77.88.55.255",
  "country": "RU",
  "summary": "RDAP 77.88.55.70: 77.88.55.0–77.88.55.255 (RU)"
}
```

*Нюанс:* для доменов зоны `.ru` RDAP часто возвращает 404 (`error_type: "http_error"`) —
часть реестров не поддерживает RDAP. Это ограничение протокола, не баг.

#### `asn_lookup(ip, timeout=5)` — чей ASN (кто владеет IP на уровне BGP)

```json
{
  "success": true, "ip": "77.88.55.70",
  "asn": "13238", "as_name": "YANDEX", "prefix": "77.88.0.0/18",
  "country": "RU", "registry": "ripencc",
  "summary": "77.88.55.70 принадлежит AS13238, префикс 77.88.0.0/18"
}
```

---

### 4.6 Анализ захватов трафика (pcap)

Сервер анализирует файлы `.pcap`/`.pcapng` **на чистом Python (scapy), без tshark**.
Примеры — на синтетическом захвате (16 пакетов: DNS, TCP, ICMP).

#### `pcap_summary(file_path)` — общая картина захвата

```json
{ "success": true,
  "packet_count": 16, "capture_duration_seconds": 0.75,
  "protocols": { "HTTPS/TLS": 8, "DNS": 6, "ICMP": 2 },
  "summary": "Pcap содержит 16 пакетов. длительностью 0.75 с. Основные протоколы: ..." }
```

#### `get_conversations(file_path, top_n=20)` — список потоков (возвращает МАССИВ)

```json
{
  "src_ip": "192.168.50.163", "src_port": 443, "dst_ip": "192.168.50.62", "dst_port": 50000,
  "protocol": "TCP", "packets": 8, "bytes": 463, "duration_seconds": 0.35
}
```

#### `find_tcp_issues(file_path)` — поиск проблем TCP (главный «диагност»)

```json
{ "success": true, "total_tcp_packets": 8, "has_issues": true,
  "issues": [
    { "issue_type": "retransmission", "count": 1, "severity": "low",
      "affected_flows": ["192.168.50.62:50000 -> 192.168.50.163:443"],
      "recommendation": "Ретрансмиссии указывают на потерю пакетов..." },
    { "issue_type": "reset", "count": 2, "severity": "low",
      "affected_flows": ["192.168.50.73:40001 -> 192.168.50.163:443"],
      "recommendation": "Сбросы TCP могут указывать на отказ в подключении..." }
  ],
  "summary": "Обнаружены проблемы TCP в 8 пакетах: 1 retransmissions, 2 resets, 1 duplicate_acks" }
```

*Применение:* на реальном захвате ИИ может сказать: «Есть ретрансмиссии между
192.168.50.62 и телефоном — потеря пакетов на коммутаторе», а RST от другого узла —
«этот узел пытался достучаться и получил отказ».

#### `analyze_dns_traffic(file_path)` — DNS из захвата
Топ доменов, упавшие запросы (NXDOMAIN) и медленные ответы (>100 мс).

#### `get_protocol_hierarchy(file_path)` — разбивка по протоколам
`HTTPS/TLS (50%), DNS (37.5%), ICMP (12.5%)`.

#### `analyze_throughput(file_path, top_n=20, sort_by="mbps_total")` — кто ест трафик
Считает Mbps по каждому потоку, показывает доминирующее направление.

#### `filter_packets(file_path, src_ip, dst_ip, protocol, port, max_results=100)`
Простой фильтр без написания кода.

#### `custom_scapy_filter(file_path, filter_expression)` — свободный scapy-фильтр
Примеры: `TCP in pkt and pkt[TCP].dport == 80`, `UDP in pkt and DNS in pkt`,
`pkt[IP].ttl < 64`, `len(pkt) > 1000`. **Безопасность:** запрещены `send`, `sniff`,
`import`, `exec`, `__...__` и т.д.; длина ≤ 500 символов.

---

### 4.7 Служебные инструменты

#### `capabilities()` — вызывайте ПЕРВЫМ

Сообщает агенту, что реально доступно на этой машине (какие бинарники есть: `ping`,
`tracert`/`traceroute`, `mtr`), какая политика безопасности и где разрешено читать pcap.

#### `mtr(target, count=10, timeout=5)` — комбинированный путь (если установлен mtr)

На Windows `mtr` обычно **не установлен** — сервер честно это возвращает
(`error_type: "missing_dependency"`), но **вместе с fallback-данными**: внутри поля
`fallback` он кладёт результаты traceroute + ping, так что диагноз всё равно возможен.

### 4.8 Как воспроизвести примеры

```bash
pip install -e .            # или pip install network-mcp-ockap
python -m network_mcp.server
# затем подключите любой MCP-клиент (Cherry Studio, Claude Desktop) к этому серверу
```

Для генерации тестового pcap можно собрать файл через scapy — см. примеры в
`examples/` репозитория.

---

## 5. Сценарий диагностики

**Задача:** «SIP-телефон 192.168.50.163 не регистрируется на станции».
Как локальная ИИ может вести диагностику (шаг за шагом):

| Шаг | Инструмент | Что выясняем | Ожидаемый результат |
|---|---|---|---|
| 1 | `capabilities()` | Доступны ли инструменты | `ping`/`tracert` да, `mtr` нет → fallback |
| 2 | `ping 192.168.50.163` | Жив ли телефон | 4/4, ~1 мс — телефон в сети |
| 3 | `get_arp_table()` | MAC телефона и вендор | `24:9a:d8:...` → OUI Yealink ✓ |
| 4 | `port_check 192.168.50.163:443` | Работает ли веб-интерфейс | OPEN (HTTPS) — телефон не «завис» |
| 5 | `batch_port_check [5060, 5061...]` | Слушает ли SIP (TCP) | закрыт → SIP по TCP нет; проверяем UDP отдельно |
| 6 | `traceroute ya.ru` | Есть ли интернет с этой машины | 9 хопов, цель достигнута — интернет есть |
| 7 | `dns_lookup sip-сервер A` | Резолвится ли SIP-домен | OK — DNS работает |
| 8 | `ping sip-сервер` | Доступен ли SIP-сервер | OK/FAIL — если FAIL, проблема не в телефоне |
| 9 | `find_vlan_for_ip 192.168.50.163 map` | В правильном ли VLAN телефон | VLAN 11 — правильный (сверить по карте) |
| 10 | pcap с телефона → `find_tcp_issues` | Есть ли ретрансмиссии/RST | RST от телефона→сервер = телефон получает отказ |

**Вывод ИИ (пример):** «Телефон жив (2), веб-интерфейс работает (4), MAC подтверждает
модель (3), SIP TCP закрыт (5) — регистрация идёт по UDP 5060/5061, что MCP не проверяет.
Сеть и DNS в порядке (6–8), VLAN верный (9). В захвате видны retransmissions от машины
к телефону (10) — подозрение на качество линка до коммутатора.»

---

## 6. Сводка возможностей и ограничений

### Что сервер умеет (итог)

| Область | Возможности |
|---|---|
| Проверка связи | ping с потерями/задержками, traceroute по хопам, TCP-порты с баннерами, MTR (с fallback) |
| DNS | A/AAAA/CNAME/MX/TXT/NS/SOA/PTR/ANY, обратные запросы, свой nameserver, батчи |
| Батчи | параллельные ping/DNS/порт-сканы (экономия времени и контекста) |
| Локальный узел | интерфейсы (с primary_ip), маршруты+шлюз, DNS-конфиг, ARP (IP↔MAC), соединения, внешний IP |
| Планирование | CIDR-арифметика, VLAN-карты, поиск VLAN по IP, выделение подсетей, агрегация, пересечения |
| Внешние данные | RDAP (диапазоны/домены), ASN (владелец IP) |
| pcap-анализ | сводка, потоки, TCP-проблемы, DNS-анализ, иерархия протоколов, throughput, фильтры, scapy-выражения |
| Безопасность | allowlist/blocklist целей, защита от cloud-metadata, каталоги pcap, безопасные scapy-фильтры |

### Чего сервер НЕ умеет (ограничения)

| Ограничение | Пояснение / что делать |
|---|---|
| **UDP-порты не проверяются** | `port_check`/`batch_port_check` — только TCP. SIP (5060/UDP), SNMP (161/UDP), TFTP — не видны. Нужен свой инструмент |
| **Нет SNMP** | Сервер не опрашивает коммутаторы по SNMP. Для мониторинга коммутаторов нужен отдельный инструмент |
| **Нет SSH/Telnet CLI** | Не подключается к оборудованию по консоли (show mac address-table и т.п.) |
| **Нет слежения в реальном времени** | Всё — «мгновенные снимки»; нет периодического мониторинга |
| **mtr на Windows** | Обычно не установлен; сервер возвращает fallback traceroute+ping |
| **RDAP для .ru** | Часто 404 (реестр не поддерживает RDAP) — используйте `asn_lookup` |
| **PCAP только из разрешённых папок** | Иначе сервер откажет (настройте `pcap.allowed_paths`) |
| **Нет встроенной базы OUI** | ARP отдаёт MAC; определение вендора по OUI — задача агента/пользователя |

### Что напрашивается добавить (дорога развития)

1. **`snmp_poll(host, community, oid)`** — опрос коммутаторов;
2. **`check_udp_port(host, port)`** — UDP-проба (важно для SIP 5060);
3. **`sip_diagnostics(ip)`** — комплексная проверка телефона;
4. **`identify_device(ip)`** — IP → MAC + вендор (OUI-база) + тип устройства;
5. **`show_mac_table`** — через SSH на коммутаторе: где живёт MAC (порт/VLAN).

---

## 7. Полный справочник инструментов

Всего **34 инструмента**. Мнемоника имён == содержание.

### Диагностика
| Инструмент | Назначение |
|---|---|
| `capabilities` | Что доступно на хосте, политика безопасности, пути pcap |

### Проверка связи
| Инструмент | Параметры | Возвращает |
|---|---|---|
| `ping` | `target, count=4, timeout=5` | success, потери %, min/avg/max задержки |
| `traceroute` | `target, max_hops=30, timeout=5` | список хопов, reached_destination, issues |
| `dns_lookup` | `query, record_type="A", nameserver=None` | записи, время ответа |
| `port_check` | `target, port, timeout=5, grab_banner=True` | is_open, время, баннер, service_hint |
| `mtr` | `target, count=10, timeout=5` | по-хопам потери/задержки (или fallback) |

### Батчи
| Инструмент | Параметры |
|---|---|
| `batch_ping` | `targets[], count=4, timeout=5, max_concurrent=10` |
| `batch_port_check` | `target, ports[], timeout=2, max_concurrent=20` |
| `batch_dns_lookup` | `queries[], record_type="A"` |

### Локальная сеть
| Инструмент | Параметры |
|---|---|
| `get_interfaces` | — |
| `get_routes` | — |
| `get_dns_config` | — |
| `get_arp_table` | — |
| `get_connections` | `protocol=None, state=None` |
| `get_public_ip` | `timeout=10` |

### Планирование (чистые, безопасные)
| Инструмент | Параметры |
|---|---|
| `cidr_info` | `cidr` |
| `ip_in_subnet` | `ip, cidr` |
| `subnet_split` | `cidr, new_prefix=None, count=None` |
| `cidr_summarize` | `cidrs[]` |
| `check_overlaps` | `cidrs[]` |
| `validate_vlan_map` | `vlan_map{}` |
| `find_vlan_for_ip` | `ip, vlan_map{}` |
| `ip_in_vlan` | `ip, vlan_id, vlan_map{}` |
| `plan_subnets` | `parent_cidr, requirements[]` |

### Внешние данные
| Инструмент | Параметры |
|---|---|
| `rdap_lookup` | `query, timeout=10` |
| `asn_lookup` | `ip, timeout=5` |

### pcap
| Инструмент | Параметры |
|---|---|
| `pcap_summary` | `file_path, max_packets=100000` |
| `get_conversations` | `file_path, max_packets=100000, top_n=20` |
| `find_tcp_issues` | `file_path, max_packets=100000` |
| `analyze_dns_traffic` | `file_path, max_packets=100000` |
| `filter_packets` | `file_path, src_ip, dst_ip, protocol, port, max_results=100` |
| `get_protocol_hierarchy` | `file_path, max_packets=100000` |
| `analyze_throughput` | `file_path, max_packets=100000, top_n=20, sort_by="mbps_total"` |
| `custom_scapy_filter` | `file_path, filter_expression, max_results=100` |

---

## 8. Чем наш форк отличается от upstream

Всё из upstream сохранено; добавлены фиксы под русскую Windows и полная русификация
пользовательских сообщений:

| Фикс | Что было | Что стало |
|---|---|---|
| `mcp<2` в зависимостях | свежий mcp 2.x ломал импорт `FastMCP` | ставится рабочий 1.x |
| `WINDIR` для scapy | `KeyError: WINDIR` при запуске | документирован запуск с `WINDIR=C:\Windows` |
| декодирование вывода (cp866/OEM) | `text=True` → кракозябры и крэши | байты → utf-8/cp866/cp1251 |
| русские паттерны ping/tracert | «unreachable» на русской Windows | парсятся `отправлено = 4`, `мсек`, «Превышен интервал ожидания» |
| русские заголовки ipconfig/route/DNS/ARP | пустые интерфейсы/маршруты/DNS | распознаются «Адаптер», «Серверы DNS», «Сетевой адрес» |
| `get_connections` (netstat) | 0 соединений (парсер ждал 5–6 колонок) | парсится Windows-формат (4–5 колонок) → сотни соединений |
| `primary_ip` (основной адрес) | сервер брал первый IP из ipconfig | по подсети шлюза выбирается рабочий адрес |
| `ping` при частичной потере | TypeError при `avg_latency=None` | корректное резюме без падения |
| **полная русификация** | все сообщения на английском | `summary`, описания инструментов, сообщения блокировок — на русском |
| entrypoint `network-mcp-ockap` | только `network-mcp` | оба запускают сервер |

Также: пакет переименован (`network-mcp-ockap`), в метаданных указаны форк и оригинальный
автор (MIT © 2025 Du'An Lightfoot), добавлены ссылки на репозиторий и upstream.

---

> **Безопасность:** не коммитьте в git файлы с токенами (`*.token`, `pypi-upload-token.txt`),
> захваты трафика (`*.pcap`, `*.pcapng`) и локальные конфиги с реальной топологией
> (`config.local.*`) — в `.gitignore` они уже исключены.
