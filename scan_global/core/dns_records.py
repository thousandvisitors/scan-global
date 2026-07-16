"""
MX/SPF 邮件记录与 DNS 历史查询
===============================
邮箱服务器(MX)和 SPF 记录常常直接暴露源站 IP，
因为邮件服务无法通过 CDN 代理。同时查询 DNS 历史记录。
"""

import asyncio
import re
from typing import Dict, List, Set, Tuple
import dns.resolver

IP_PATTERN = re.compile(r"(?:ip4:)?([\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3})")
PRIVATE_IP_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "127.", "0.",
)


def is_public_ip(ip: str) -> bool:
    return not any(ip.startswith(prefix) for prefix in PRIVATE_IP_PREFIXES)


async def query_mx_records(domain: str) -> Dict[str, List[str]]:
    """
    查询 MX 邮件交换记录。
    邮箱服务器 IP 通常不经过 CDN。
    返回: {mx_host: [ip1, ip2, ...]}
    """
    result = {}
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(domain, "MX")
        mx_hosts = []
        for answer in answers:
            mx_host = str(answer.exchange).rstrip(".")
            preference = answer.preference
            mx_hosts.append((preference, mx_host))

        # 按优先级排序
        mx_hosts.sort()

        for _, mx_host in mx_hosts:
            try:
                a_answers = resolver.resolve(mx_host, "A")
                ips = [str(r) for r in a_answers if is_public_ip(str(r))]
                if ips:
                    result[mx_host] = ips
            except Exception:
                pass
    except Exception:
        pass

    return result


async def query_spf_records(domain: str) -> List[str]:
    """
    查询 SPF 记录，从中提取 IP。
    SPF 记录常包含真实的邮件发送服务器 IP。
    """
    ips_found: Set[str] = set()
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(domain, "TXT")
        for answer in answers:
            txt = "".join(s.decode("utf-8") if isinstance(s, bytes) else str(s)
                          for s in answer.strings)
            if "v=spf1" in txt.lower():
                # 提取所有 IP
                matches = IP_PATTERN.findall(txt)
                for ip in matches:
                    if is_public_ip(ip):
                        ips_found.add(ip)
                # 对 include 的域名也做 A 记录解析
                include_domains = re.findall(r"include:([^\s]+)", txt)
                for inc_domain in include_domains:
                    try:
                        a_answers = resolver.resolve(inc_domain, "A")
                        for a in a_answers:
                            ip = str(a)
                            if is_public_ip(ip):
                                ips_found.add(ip)
                    except Exception:
                        pass
    except Exception:
        pass

    return sorted(ips_found)


async def query_txt_records(domain: str) -> List[str]:
    """查询 TXT 记录（可能泄露 IP 信息）"""
    records = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(domain, "TXT")
        for answer in answers:
            txt = "".join(s.decode("utf-8") if isinstance(s, bytes) else str(s)
                          for s in answer.strings)
            records.append(txt)
    except Exception:
        pass
    return records


async def query_ns_records(domain: str) -> List[str]:
    """查询 NS 记录"""
    records = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(domain, "NS")
        for answer in answers:
            records.append(str(answer.target).rstrip("."))
    except Exception:
        pass
    return records


async def query_soa_record(domain: str) -> Dict:
    """查询 SOA 记录"""
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(domain, "SOA")
        for answer in answers:
            return {
                "mname": str(answer.mname).rstrip("."),
                "rname": str(answer.rname).rstrip("."),
                "serial": answer.serial,
                "refresh": answer.refresh,
                "retry": answer.retry,
                "expire": answer.expire,
                "minimum": answer.minimum,
            }
    except Exception:
        return {}
    return {}
