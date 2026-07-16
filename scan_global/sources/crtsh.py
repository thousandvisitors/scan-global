"""
SSL 证书透明度日志查询
=====================
通过 crt.sh 查询域名的 SSL/TLS 证书历史，
从 Subject Alternative Names (SAN) 中提取真实 IP。
很多源站 IP 在证书申请阶段直接暴露在证书透明度日志中。
"""

import asyncio
import re
from typing import Set, List, Dict
import httpx

CRTSH_URL = "https://crt.sh/?q={domain}&output=json"
TIMEOUT = 30.0

# IP 地址正则
IP_PATTERN = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\."
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

# 私有/内网 IP 段
PRIVATE_IP_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "127.", "0.",
)


def is_public_ip(ip: str) -> bool:
    """判断是否为公网 IP"""
    return not any(ip.startswith(prefix) for prefix in PRIVATE_IP_PREFIXES)


async def query_crtsh(domain: str) -> List[Dict]:
    """查询 crt.sh 证书透明度日志"""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
            resp = await client.get(
                CRTSH_URL.format(domain=domain),
                headers={"User-Agent": "ScanGlobal/1.0"}
            )
            if resp.status_code == 200:
                return resp.json()
            return []
    except Exception:
        return []


async def extract_ips_from_crtsh(domain: str) -> Dict[str, List[str]]:
    """
    从 crt.sh 证书日志提取真实 IP。
    返回: {ip: [cert_issuer, ...]}
    """
    entries = await query_crtsh(domain)
    if not entries:
        return {}

    ip_map: Dict[str, Set[str]] = {}

    for entry in entries:
        # 检查 common_name
        name_value = entry.get("common_name", "")
        ips_found = IP_PATTERN.findall(name_value)
        for ip in ips_found:
            if is_public_ip(ip):
                if ip not in ip_map:
                    ip_map[ip] = set()
                ip_map[ip].add(entry.get("issuer_name", "Unknown")[:60])

        # 检查 name_value (SAN)
        san_value = entry.get("name_value", "")
        ips_found = IP_PATTERN.findall(san_value)
        for ip in ips_found:
            if is_public_ip(ip):
                if ip not in ip_map:
                    ip_map[ip] = set()
                ip_map[ip].add(entry.get("issuer_name", "Unknown")[:60])

    return {ip: list(issuers) for ip, issuers in ip_map.items()}


async def extract_subdomains_from_crtsh(domain: str) -> Set[str]:
    """
    从 crt.sh 证书日志中提取子域名。
    返回: set of subdomains
    """
    entries = await query_crtsh(domain)
    subdomains = set()

    for entry in entries:
        name_value = entry.get("name_value", "")
        # 提取所有域名
        domains = name_value.replace("\n", ",").split(",")
        for d in domains:
            d = d.strip().lower()
            if domain in d and d != domain:
                # 拆分含通配符的
                if d.startswith("*."):
                    subdomains.add(d[2:])
                else:
                    subdomains.add(d)

    return subdomains
