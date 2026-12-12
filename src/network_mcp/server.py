"""Network MCP Server - Main entry point using FastMCP.

This server exposes network diagnostic tools via the Model Context Protocol.
It can be run locally via stdio transport or deployed to AgentCore Runtime.
"""

from typing import Literal

from mcp.server import FastMCP

from network_mcp.tools.capabilities import capabilities as _capabilities
from network_mcp.tools.connectivity import (
    batch_dns_lookup as _batch_dns_lookup,
)
from network_mcp.tools.connectivity import (
    batch_ping as _batch_ping,
)
from network_mcp.tools.connectivity import (
    batch_port_check as _batch_port_check,
)
from network_mcp.tools.connectivity import (
    dns_lookup as _dns_lookup,
)
from network_mcp.tools.connectivity import (
    mtr as _mtr,
)
from network_mcp.tools.connectivity import (
    ping as _ping,
)
from network_mcp.tools.connectivity import (
    port_check as _port_check,
)
from network_mcp.tools.connectivity import (
    traceroute as _traceroute,
)
from network_mcp.tools.external_intel import asn_lookup as _asn_lookup
from network_mcp.tools.external_intel import rdap_lookup as _rdap_lookup
from network_mcp.tools.local import (
    get_arp_table as _get_arp_table,
)
from network_mcp.tools.local import (
    get_connections as _get_connections,
)
from network_mcp.tools.local import (
    get_dns_config as _get_dns_config,
)
from network_mcp.tools.local import (
    get_interfaces as _get_interfaces,
)
from network_mcp.tools.local import (
    get_public_ip as _get_public_ip,
)
from network_mcp.tools.local import (
    get_routes as _get_routes,
)
from network_mcp.tools.pcap import (
    analyze_dns_traffic as _analyze_dns_traffic,
)
from network_mcp.tools.pcap import (
    analyze_throughput as _analyze_throughput,
)
from network_mcp.tools.pcap import (
    custom_scapy_filter as _custom_scapy_filter,
)
from network_mcp.tools.pcap import (
    filter_packets as _filter_packets,
)
from network_mcp.tools.pcap import (
    find_tcp_issues as _find_tcp_issues,
)
from network_mcp.tools.pcap import (
    get_conversations as _get_conversations,
)
from network_mcp.tools.pcap import (
    get_protocol_hierarchy as _get_protocol_hierarchy,
)
from network_mcp.tools.pcap import (
    pcap_summary as _pcap_summary,
)
from network_mcp.tools.planning import (
    check_overlaps as _check_overlaps,
)
from network_mcp.tools.planning import (
    cidr_info as _cidr_info,
)
from network_mcp.tools.planning import (
    cidr_summarize as _cidr_summarize,
)
from network_mcp.tools.planning import (
    find_vlan_for_ip as _find_vlan_for_ip,
)
from network_mcp.tools.planning import (
    ip_in_subnet as _ip_in_subnet,
)
from network_mcp.tools.planning import (
    ip_in_vlan as _ip_in_vlan,
)
from network_mcp.tools.planning import (
    plan_subnets as _plan_subnets,
)
from network_mcp.tools.planning import (
    subnet_split as _subnet_split,
)
from network_mcp.tools.planning import (
    validate_vlan_map as _validate_vlan_map,
)

# Create FastMCP server
mcp = FastMCP(
    name="Network Tools",
    instructions="Network diagnostic tools for connectivity testing and pcap analysis. Use these tools to diagnose network issues, analyze packet captures, and verify connectivity.",
)


# =============================================================================
# Planning Tools (Pure CIDR/VLAN math)
# =============================================================================


@mcp.tool()
def cidr_info(cidr: str) -> dict:
    """Базовые операции с CIDR (IPv4/IPv6): маска, wildcard, диапазон, количество.

    Примеры использования:
    - проверить расчёт маски в заявке на изменения
    - быстро ответить «какой диапазон доступен в этой подсети VLAN?»
    """
    result = _cidr_info(cidr)
    return result.model_dump()


@mcp.tool()
def ip_in_subnet(ip: str, cidr: str) -> dict:
    """Проверяет, входит ли IP в подсеть и является ли адресом хоста.

    Примеры использования:
    - «входит ли этот IP в подсеть VLAN?»
    - быстро поймать ошибки сетевого/широковещательного адреса (/24 .0 / .255)
    """
    result = _ip_in_subnet(ip, cidr)
    return result.model_dump()


@mcp.tool()
def subnet_split(cidr: str, new_prefix: int | None = None, count: int | None = None) -> dict:
    """Делит CIDR на равные подсети меньшего размера (по new_prefix или степени двойки)."""
    result = _subnet_split(cidr, new_prefix=new_prefix, count=count)
    return result.model_dump()


@mcp.tool()
def cidr_summarize(cidrs: list[str]) -> dict:
    """Суммаризация/агрегация маршрутов из списка CIDR (IPv4 и IPv6 раздельно)."""
    result = _cidr_summarize(cidrs)
    return result.model_dump()


@mcp.tool()
def check_overlaps(cidrs: list[str]) -> dict:
    """Поиск пересечений/вложенности между CIDR (важная проверка при планировании)."""
    result = _check_overlaps(cidrs)
    return result.model_dump()


@mcp.tool()
def validate_vlan_map(vlan_map: dict) -> dict:
    """Проверяет простую карту VLAN (1 подсеть на VLAN) и выявляет пересечения.

    Поддерживаемые форматы:
    - Краткий: {"10": "192.168.10.0/24"}
    - Структурированный: {"10": {"cidr": "192.168.10.0/24", "name": "Управление"}}
    """
    result = _validate_vlan_map(vlan_map)
    return result.model_dump()


@mcp.tool()
def find_vlan_for_ip(ip: str, vlan_map: dict) -> dict:
    """Определяет, какой подсети VLAN соответствует IP из предоставленной карты.

    Основной инструмент для уровня 1-й линии:
    - «к какому VLAN относится этот IP?»

    Пример vlan_map:
    {"10": "192.168.10.0/24", "20": {"cidr": "192.168.20.0/24", "name": "Голос"}}
    """
    result = _find_vlan_for_ip(ip, vlan_map)
    return result.model_dump()


@mcp.tool()
def ip_in_vlan(ip: str, vlan_id: str | int, vlan_map: dict) -> dict:
    """Проверяет, принадлежит ли IP конкретному VLAN (1 подсеть на VLAN) по карте VLAN.

    Если IP не совпадает, инструмент попытается подобрать наиболее вероятный VLAN
    для ускорения разбора инцидента 1-2 уровней поддержки.

    Пример vlan_map:
    {"20": {"cidr": "10.10.20.0/24", "name": "Голос"}, "50": "10.10.50.0/24"}
    """
    result = _ip_in_vlan(ip, vlan_id, vlan_map)
    return result.model_dump()


@mcp.tool()
def plan_subnets(parent_cidr: str, requirements: list[dict]) -> dict:
    """Выделяет подсети VLAN из родительского IPv4-блока (детерминированно, без сетевых вызовов).

    Каждое требование — 1 подсеть на VLAN. Используйте hosts (алиас: needed_hosts)
    ИЛИ prefix (алиас: desired_prefix).

    Пример:
    parent_cidr="10.0.0.0/23"
    requirements=[
      {"vlan_id": 10, "name": "Пользователи", "hosts": 120},
      {"vlan_id": 20, "name": "Голос", "hosts": 60},
      {"vlan_id": 30, "name": "Принтеры", "prefix": 26},
    ]
    """
    result = _plan_subnets(parent_cidr, requirements)
    return result.model_dump()


# =============================================================================
# Connectivity Tools
# =============================================================================


@mcp.tool()
def capabilities() -> dict:
    """Сообщает о возможностях сервера и состоянии зависимостей.

    Вызывайте первым при работе с локальными/малыми моделями, чтобы агент решил,
    какие инструменты доступны (например, установлен ли `mtr`) и какие
    действуют ограничения безопасности/для pcap.
    """
    result = _capabilities()
    return result.model_dump()


@mcp.tool()
def rdap_lookup(query: str, timeout: int = 10) -> dict:
    """Запрос в стиле WHOIS через протокол RDAP.

    Используйте, чтобы определить владельца диапазона IP или домена и получить
    данные регистрации.
    """
    result = _rdap_lookup(query, timeout=timeout)
    return result.model_dump()


@mcp.tool()
def asn_lookup(ip: str, timeout: int = 5) -> dict:
    """Определяет исходный ASN для IP-адреса (данные BGP-происхождения).

    Используйте, чтобы быстро узнать ASN и префикс внешнего IP.
    """
    result = _asn_lookup(ip, timeout=timeout)
    return result.model_dump()


@mcp.tool()
def ping(
    target: str,
    count: int = 4,
    timeout: int = 5,
) -> dict:
    """Пингует хост для проверки доступности и замера задержки.

    Используйте, чтобы проверить, доступен ли хост, и измерить задержку.
    Возвращает процент потерь пакетов и статистику задержки (мин/сред/макс).

    Аргументы:
        target: имя хоста или IP (например, "google.com" или "8.8.8.8")
        count: количество ICMP-пакетов (по умолчанию 4)
        timeout: таймаут в секундах на пакет (по умолчанию 5)

    Возвращает:
        результат ping: статус успеха, потерю пакетов и статистику задержки
    """
    result = _ping(target, count=count, timeout=timeout)
    return result.model_dump()


@mcp.tool()
def traceroute(
    target: str,
    max_hops: int = 30,
    timeout: int = 5,
) -> dict:
    """Прослеживает сетевой путь до цели, показывая каждый хоп.

    Используйте, чтобы понять путь между вами и целью, выявить, где возникает
    задержка или где теряются пакеты.

    Аргументы:
        target: имя хоста или IP для трассировки (например, "google.com")
        max_hops: максимальное число хопов (по умолчанию 30)
        timeout: таймаут в секундах на каждый зонд (по умолчанию 5)

    Возвращает:
        анализ пути с деталями по каждому хопу: IP, имя хоста и задержку
    """
    result = _traceroute(target, max_hops=max_hops, timeout=timeout)
    return result.model_dump()


@mcp.tool()
def dns_lookup(
    query: str,
    record_type: Literal["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "ANY"] = "A",
    nameserver: str | None = None,
) -> dict:
    """Выполняет DNS-запрос для имени хоста или обратный запрос для IP.

    Используйте, чтобы разрешить имя хоста в IP, найти почтовые серверы (MX)
    или выполнить обратный DNS-запрос.

    Аргументы:
        query: имя хоста (например, "google.com") или IP для обратного запроса
        record_type: тип DNS-записи — A, AAAA, CNAME, MX, TXT, NS, SOA, PTR (по умолчанию A)
        nameserver: необязательный конкретный DNS-сервер (например, "8.8.8.8")

    Возвращает:
        найденные DNS-записи с TTL и временем ответа
    """
    result = _dns_lookup(query, record_type=record_type, nameserver=nameserver)
    return result.model_dump()


@mcp.tool()
def port_check(
    target: str,
    port: int,
    timeout: float = 5.0,
    grab_banner: bool = True,
) -> dict:
    """Проверяет, открыт ли TCP-порт, и при возможности снимает баннер службы.

    Используйте, чтобы проверить, слушается ли сервис на порту, проверить правила
    межсетевого экрана или определить, какой сервис работает на порту.

    Аргументы:
        target: имя хоста или IP для проверки
        port: номер TCP-порта (1-65535)
        timeout: таймаут подключения в секундах (по умолчанию 5)
        grab_banner: пытаться ли снять баннер службы (по умолчанию True)

    Возвращает:
        статус порта (открыт/закрыт), время ответа и необязательный баннер
    """
    result = _port_check(target, port=port, timeout=timeout, grab_banner=grab_banner)
    return result.model_dump()


@mcp.tool()
def mtr(
    target: str,
    count: int = 10,
    timeout: int = 5,
) -> dict:
    """Запускает MTR (My Traceroute) для детального анализа пути со статистикой.

    MTR объединяет traceroute и ping, давая потери и задержку по каждому хопу
    за несколько зондов. Лучше traceroute подходит для поиска перемежающихся
    (непостоянных) проблем.

    Примечание: требуется установка MTR в системе.

    Аргументы:
        target: имя хоста или IP для анализа
        count: число пингов на каждый хоп (по умолчанию 10)
        timeout: таймаут в секундах (по умолчанию 5)

    Возвращает:
        статистику по каждому хопу: процент потерь и задержку
    """
    result = _mtr(target, count=count, timeout=timeout)
    return result.model_dump()


# =============================================================================
# Batch Connectivity Tools
# =============================================================================


@mcp.tool()
def batch_ping(
    targets: list[str],
    count: int = 4,
    timeout: int = 5,
    max_concurrent: int = 10,
) -> dict:
    """Пингует несколько хостов параллельно для эффективной проверки доступности.

    Используйте, когда нужно проверить доступность сразу нескольких хостов.
    Результат включает статус по каждой цели и общую сводку. Цели проверяются
    по настройкам allowlist/blocklist.

    Аргументы:
        targets: список имён хостов или IP для пинга
        count: число ICMP-пакетов на цель (по умолчанию 4)
        timeout: таймаут в секундах на пакет (по умолчанию 5)
        max_concurrent: максимум параллельных пингов (по умолчанию 10)

    Возвращает:
        результаты батча: статус по каждой цели, число успешных/неудачных, сводку
    """
    result = _batch_ping(targets, count=count, timeout=timeout, max_concurrent=max_concurrent)
    return result.model_dump()


@mcp.tool()
def batch_port_check(
    target: str,
    ports: list[int],
    timeout: float = 2.0,
    max_concurrent: int = 20,
) -> dict:
    """Проверяет несколько TCP-портов одного хоста параллельно.

    Используйте для быстрого сканирования нескольких портов хоста, например,
    какие стандартные сервисы запущены. Возвращает статус открыто/закрыто
    по каждому порту.

    Аргументы:
        target: имя хоста или IP
        ports: список TCP-портов для проверки (например, [22, 80, 443, 3306])
        timeout: таймаут подключения на порт в секундах (по умолчанию 2)
        max_concurrent: максимум параллельных проверок (по умолчанию 20)

    Возвращает:
        результаты батча: статус по каждому порту, счётчики открыто/закрыто, сводку
    """
    result = _batch_port_check(target, ports=ports, timeout=timeout, max_concurrent=max_concurrent)
    return result.model_dump()


@mcp.tool()
def batch_dns_lookup(
    queries: list[str],
    record_type: Literal["A", "AAAA", "CNAME", "MX", "TXT", "NS"] = "A",
) -> dict:
    """Выполняет DNS-запросы сразу для нескольких имён хостов.

    Используйте, когда нужно разрешить несколько имён или проверить DNS-записи
    сразу для нескольких доменов.

    Аргументы:
        queries: список имён хостов для запроса
        record_type: тип DNS-записи для всех запросов (по умолчанию A)

    Возвращает:
        результаты батча: записи по каждому запросу, число успешных/неудачных, сводку
    """
    result = _batch_dns_lookup(queries, record_type=record_type)
    return result.model_dump()


# =============================================================================
# Local Network Info Tools
# =============================================================================


@mcp.tool()
def get_interfaces() -> dict:
    """Получает информацию о сетевых интерфейсах.

    Используйте, чтобы вывести все сетевые интерфейсы локальной системы с их
    IP-адресами, MAC-адресами и статусом. Работает на Linux, macOS и Windows.

    Возвращает:
        список интерфейсов с IP, MAC, статусом и основной интерфейс
    """
    result = _get_interfaces()
    return result.model_dump()


@mcp.tool()
def get_routes() -> dict:
    """Получает таблицу маршрутизации.

    Используйте, чтобы посмотреть таблицу маршрутизации системы, включая шлюз
    по умолчанию, сети назначения и связанные интерфейсы. Работает на Linux, macOS и Windows.

    Возвращает:
        таблицу маршрутов: назначения, шлюзы, интерфейсы и шлюз по умолчанию
    """
    result = _get_routes()
    return result.model_dump()


@mcp.tool()
def get_dns_config() -> dict:
    """Получает конфигурацию DNS.

    Используйте, чтобы посмотреть настроенные DNS-серверы и домены поиска.
    Работает на Linux, macOS и Windows.

    Возвращает:
        конфигурацию DNS: серверы имён и домены поиска
    """
    result = _get_dns_config()
    return result.model_dump()


@mcp.tool()
def get_arp_table() -> dict:
    """Получает ARP-таблицу.

    Используйте, чтобы посмотреть ARP-кэш — соответствия IP <-> MAC для хостов
    в локальной сети. Работает на Linux, macOS и Windows.

    Возвращает:
        ARP-записи: IP-адреса, MAC-адреса и состояния
    """
    result = _get_arp_table()
    return result.model_dump()


@mcp.tool()
def get_connections(
    protocol: str | None = None,
    state: str | None = None,
) -> dict:
    """Получает активные сетевые соединения.

    Используйте, чтобы посмотреть активные TCP/UDP-соединения, включая
    слушающие порты и установленные соединения. Работает на Linux, macOS и Windows.

    Аргументы:
        protocol: фильтр по протоколу (tcp, udp или None для всех)
        state: фильтр по состоянию (например, ESTABLISHED, LISTEN или None для всех)

    Возвращает:
        список соединений: локальные/удалённые адреса, состояния и данные процесса
    """
    result = _get_connections(protocol=protocol, state=state)
    return result.model_dump()


@mcp.tool()
def get_public_ip(timeout: int = 10) -> dict:
    """Получает публичный/внешний IP-адрес.

    Используйте, чтобы узнать публичный IP-адрес, видимый из интернета.
    Полезно для понимания конфигурации NAT или проверки внешней доступности.
    Для надёжности пробует несколько сервисов.

    Аргументы:
        timeout: таймаут в секундах на каждый запрос к сервису (по умолчанию 10)

    Возвращает:
        публичный IP-адрес и использованный для его определения сервис
    """
    result = _get_public_ip(timeout=timeout)
    return result.model_dump()


# =============================================================================
# Pcap Analysis Tools
# =============================================================================


@mcp.tool()
def pcap_summary(
    file_path: str,
    max_packets: int = 100000,
) -> dict:
    """Общая сводка по файлу захвата пакетов.

    Используйте, чтобы быстро понять, что находится в pcap-файле, не читая
    каждый пакет. Возвращает разбивку по протоколам, основных собеседников
    и базовую статистику.

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        max_packets: максимум пакетов для анализа (по умолчанию 100000)

    Возвращает:
        сводку захвата: число пакетов, длительность, протоколы и топ-собеседников
    """
    result = _pcap_summary(file_path, max_packets=max_packets)
    return result.model_dump()


@mcp.tool()
def get_conversations(
    file_path: str,
    max_packets: int = 100000,
    top_n: int = 20,
) -> list[dict]:
    """Извлекает сетевые потоки/разговоры из pcap-файла.

    Используйте, чтобы увидеть, какие хосты общаются и сколько данных
    передают. Полезно для поиска основных потребителей трафика.

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        max_packets: максимум пакетов для анализа (по умолчанию 100000)
        top_n: вернуть топ-N потоков по числу пакетов (по умолчанию 20)

    Возвращает:
        список потоков: источник/приёмник, протокол, число пакетов и байты
    """
    result = _get_conversations(file_path, max_packets=max_packets, top_n=top_n)
    return [c.model_dump() for c in result]


@mcp.tool()
def find_tcp_issues(
    file_path: str,
    max_packets: int = 100000,
) -> dict:
    """Анализирует TCP-пакеты на предмет проблем: ретрансмиссий и сбросов.

    Используйте для диагностики сетевых проблем. Обнаруживает:
    - Ретрансмиссии (свидетельство потери пакетов)
    - Сбросы TCP (проблемы подключения)
    - Нулевое окно (исчерпание буфера)
    - Повторные ACK (сигналы потери пакетов)

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        max_packets: максимум пакетов для анализа (по умолчанию 100000)

    Возвращает:
        проблемы TCP по типам с уровнем важности и рекомендациями
    """
    result = _find_tcp_issues(file_path, max_packets=max_packets)
    return result.model_dump()


@mcp.tool()
def analyze_dns_traffic(
    file_path: str,
    max_packets: int = 100000,
) -> dict:
    """Анализирует DNS-запросы и ответы в захвате пакетов.

    Используйте, чтобы понять активность DNS, в том числе:
    - Чаще всего запрашиваемые домены
    - Неудачные запросы (NXDOMAIN, SERVFAIL)
    - Медленные DNS-ответы (>100 мс)

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        max_packets: максимум пакетов для анализа (по умолчанию 100000)

    Возвращает:
        анализ DNS-трафика: топ доменов, неудачи и медленные запросы
    """
    result = _analyze_dns_traffic(file_path, max_packets=max_packets)
    return result.model_dump()


@mcp.tool()
def filter_packets(
    file_path: str,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    protocol: str | None = None,
    port: int | None = None,
    max_packets: int = 100000,
    max_results: int = 100,
) -> dict:
    """Фильтрует пакеты из pcap-файла по заданным критериям.

    Используйте, чтобы извлечь нужные пакеты по условиям.
    Несколько фильтров можно комбинировать (логика И).

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        src_ip: фильтр по IP-адресу источника
        dst_ip: фильтр по IP-адресу назначения
        protocol: фильтр по протоколу (TCP, UDP, ICMP, DNS)
        port: фильтр по порту (источника или назначения)
        max_packets: максимум пакетов для просмотра (по умолчанию 100000)
        max_results: максимум возвращаемых подходящих пакетов (по умолчанию 100)

    Возвращает:
        подходящие пакеты с деталями (номер, время, IP, протокол, инфо)
    """
    result = _filter_packets(
        file_path,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        port=port,
        max_packets=max_packets,
        max_results=max_results,
    )
    return result.model_dump()


@mcp.tool()
def get_protocol_hierarchy(
    file_path: str,
    max_packets: int = 100000,
) -> dict:
    """Анализирует распределение протоколов в захвате пакетов.

    Используйте, чтобы увидеть разбивку по протоколам в числе пакетов и байтах.
    Похоже на иерархию протоколов в Wireshark.

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        max_packets: максимум пакетов для анализа (по умолчанию 100000)

    Возвращает:
        иерархию протоколов с числом пакетов, байтами и процентами
    """
    result = _get_protocol_hierarchy(file_path, max_packets=max_packets)
    return result.model_dump()


@mcp.tool()
def analyze_throughput(
    file_path: str,
    max_packets: int = 100000,
    top_n: int = 20,
    sort_by: Literal["mbps_total", "bytes_total"] = "mbps_total",
) -> dict:
    """Рассчитывает наблюдаемую пропускную способность по потокам (Мбит/с) из pcap-файла.

    Показывает фактическую пропускную способность в захвате (не теоретическую).
    """
    result = _analyze_throughput(file_path, max_packets=max_packets, top_n=top_n, sort_by=sort_by)
    return result.model_dump()


@mcp.tool()
def custom_scapy_filter(
    file_path: str,
    filter_expression: str,
    max_packets: int = 100000,
    max_results: int = 100,
) -> dict:
    """Выполняет пользовательское выражение-фильтр scapy на pcap-файле.

    Используйте для продвинутой фильтрации пакетов синтаксисом scapy.
    Перед выполнением фильтр проверяется на безопасность.

    Примеры поддерживаемого синтаксиса:
    - "TCP in pkt and pkt[TCP].dport == 80" - HTTP-трафик
    - "UDP in pkt and DNS in pkt" - DNS-трафик
    - "pkt[IP].ttl < 64" - пакеты с низким TTL
    - "len(pkt) > 1000" - большие пакеты

    Аргументы:
        file_path: путь к pcap или pcapng файлу
        filter_expression: выражение-фильтр в стиле scapy
        max_packets: максимум пакетов для просмотра (по умолчанию 100000)
        max_results: максимум возвращаемых подходящих пакетов (по умолчанию 100)

    Возвращает:
        подходящие пакеты с деталями и сводку по фильтру
    """
    result = _custom_scapy_filter(
        file_path,
        filter_expression=filter_expression,
        max_packets=max_packets,
        max_results=max_results,
    )
    return result.model_dump()


def main():
    """Run the MCP server."""
    mcp.run()


if __name__ == "__main__":
    main()
