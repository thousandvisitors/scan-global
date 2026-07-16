"""
全球多节点 DNS 解析器
=====================
从全球 30+ 个国家的 DNS 服务器发起解析请求。
CDN 一般按地区分流，某些冷门地区可能直接返回源站 IP。
"""

import asyncio
import socket
from typing import Set, Tuple, List
import dns.resolver
import dns.message
import dns.query

# 全球分布式 DNS 服务器列表（各国公开 DNS）
GLOBAL_DNS_SERVERS = [
    # 中国
    ("114.114.114.114", "CN-114DNS"),
    ("223.5.5.5", "CN-AliDNS"),
    ("119.29.29.29", "CN-DNSPod"),
    ("180.76.76.76", "CN-Baidu"),
    # 美国
    ("8.8.8.8", "US-Google"),
    ("8.8.4.4", "US-Google-2"),
    ("1.1.1.1", "US-Cloudflare"),
    ("208.67.222.222", "US-OpenDNS"),
    ("9.9.9.9", "US-Quad9"),
    ("64.6.64.6", "US-Verisign"),
    # 欧洲
    ("77.88.8.8", "RU-Yandex"),
    ("195.46.39.39", "UK-SafeDNS"),
    ("89.233.43.71", "DE-Censurfridns"),
    ("80.80.80.80", "NL-Freenom"),
    # 日韩
    ("210.173.177.65", "JP-Xpass"),
    ("168.126.63.1", "KR-KoreanTel"),
    # 东南亚
    ("203.116.1.94", "SG-StarHub"),
    ("202.14.67.4", "HK-HKBN"),
    # 澳洲
    ("202.189.30.2", "AU-AARNet"),
    # 南美
    ("200.175.5.139", "BR-Telefonica"),
    # 非洲
    ("196.10.52.53", "ZA-Telkom"),
    # 印度
    ("103.242.34.252", "IN-ACT"),
    # 中东
    ("94.200.200.200", "AE-Etisalat"),
]


async def resolve_a_record(domain: str, dns_server: str, timeout: float = 3.0) -> List[str]:
    """使用指定 DNS 服务器解析 A 记录"""
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_server]
        resolver.timeout = timeout
        resolver.lifetime = timeout

        answers = resolver.resolve(domain, "A")
        return sorted(set(str(r) for r in answers))
    except Exception:
        return []


async def resolve_aaaa_record(domain: str, dns_server: str, timeout: float = 3.0) -> List[str]:
    """解析 IPv6 AAAA 记录（IPv6 常不被 CDN 覆盖）"""
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_server]
        resolver.timeout = timeout
        resolver.lifetime = timeout

        answers = resolver.resolve(domain, "AAAA")
        return sorted(set(str(r) for r in answers))
    except Exception:
        return []


async def global_dns_resolve(domain: str, timeout: float = 3.0) -> dict:
    """
    从全球 DNS 节点解析域名。
    返回: {"ip": {"server_label": [ip1, ip2]}, "ipv6": {...}}
    """
    result = {"ip": {}, "ipv6": {}}

    async def query_one(server_ip: str, label: str):
        ips = await resolve_a_record(domain, server_ip, timeout)
        ipv6s = await resolve_aaaa_record(domain, server_ip, timeout)
        return label, server_ip, ips, ipv6s

    tasks = [query_one(ip, label) for ip, label in GLOBAL_DNS_SERVERS]
    responses = await asyncio.gather(*tasks)

    for label, server_ip, ips, ipv6s in responses:
        if ips:
            key = ", ".join(ips)
            if key not in result["ip"]:
                result["ip"][key] = []
            result["ip"][key].append(label)
        if ipv6s:
            key = ", ".join(ipv6s)
            if key not in result["ipv6"]:
                result["ipv6"][key] = []
            result["ipv6"][key].append(label)

    return result


def is_cdn_ip(ip: str) -> bool:
    """判断 IP 是否属于已知 CDN 范围（简化版）"""
    cdn_ranges = [
        "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",
        "104.22.", "104.23.", "104.24.", "104.25.", "104.26.", "104.27.",
        "104.28.", "104.29.", "104.30.", "104.31.",  # Cloudflare
        "172.64.", "172.65.", "172.66.", "172.67.", "172.68.", "172.69.",
        "172.70.", "172.71.",  # Cloudflare
        "13.32.", "13.33.", "13.35.", "13.224.", "13.225.", "13.226.",
        "13.227.", "13.228.", "13.249.",  # CloudFront
        "13.107.",  # Azure CDN
        "23.235.",  # Fastly
        "151.101.",  # Fastly
        "199.232.",  # Fastly
        "205.185.",  # StackPath
        "117.18.", "117.27.",  # 阿里云CDN
        "119.147.",  # 腾讯CDN
        "122.228.", "122.229.",  # 百度CDN
    ]
    return any(ip.startswith(prefix) for prefix in cdn_ranges)
