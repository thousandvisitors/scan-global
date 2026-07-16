"""
CDN 检测模块
===========
识别目标域名是否使用了 CDN，判断 CDN 类型，
并尝试通过子域名爆破发现不经过 CDN 的真实 IP。
"""

import asyncio
import re
from typing import List, Dict, Tuple, Set
from urllib.parse import urlparse
from .dns_resolver import resolve_a_record, is_cdn_ip

# 常见 CDN CNAME 特征
CDN_CNAME_PATTERNS = {
    "Cloudflare": [
        r"\.cloudflare\.com$",
        r"\.cloudflare\.net$",
        r"\.cloudflareinsights\.com$",
    ],
    "AWS CloudFront": [
        r"\.cloudfront\.net$",
        r"\.awsdns-",
    ],
    "Akamai": [
        r"\.akamai\.net$",
        r"\.akamaiedge\.net$",
        r"\.akadns\.net$",
        r"\.edgekey\.net$",
        r"\.edgesuite\.net$",
    ],
    "阿里云 CDN": [
        r"\.kunlun[a-z]*\.com$",
        r"\.alicdn\.com$",
        r"\.cdngslb\.com$",
        r"\.wscdns\.com$",
        r"\.alikunlun\.com$",
        r"\.kunlunslb\.com$",
    ],
    "腾讯云 CDN": [
        r"\.cdn\.dnsv1\.com$",
        r"\.tc\.qq\.com$",
        r"\.cdntip\.com$",
        r"\.tencent-cloud\.com$",
    ],
    "Fastly": [
        r"\.fastly\.net$",
        r"\.fastlylb\.net$",
    ],
    "七牛 CDN": [
        r"\.qiniu\.com$",
        r"\.qiniudns\.com$",
        r"\.clouddn\.com$",
    ],
    "又拍云": [
        r"\.aicdn\.com$",
    ],
    "百度云 CDN": [
        r"\.bdydns\.com$",
        r"\.jomodns\.com$",
    ],
    "网宿 CDN": [
        r"\.wscdns\.com$",
        r"\.lxdns\.com$",
        r"\.wscloud\.com$",
    ],
    "帝联 CDN": [
        r"\.fastcdn\.com$",
        r"\.dnsv1\.com$",
        r"\.tlgslb\.com$",
    ],
    "CDN77": [
        r"\.cdn77\.",
    ],
    "StackPath": [
        r"\.stackpathcdn\.com$",
    ],
    "KeyCDN": [
        r"\.kxcdn\.com$",
    ],
    "Azure CDN": [
        r"\.azureedge\.net$",
        r"\.vo\.msecnd\.net$",
    ],
    "Incapsula": [
        r"\.incapdns\.net$",
    ],
}

# 常见子域名字典（可能绕过 CDN 的）
SUBDOMAIN_WORDLIST = [
    # 直接 IP 暴露型
    "origin", "origin-www", "origin-ssl", "direct", "direct-connect",
    "backend", "backup", "old", "staging", "stage", "test", "testing",
    "dev", "development", "pre", "preview", "beta", "alpha",
    # 管理类
    "admin", "manage", "cms", "console", "dashboard",
    # 服务类
    "mail", "email", "smtp", "pop3", "imap", "webmail",
    "ftp", "sftp", "ssh",
    # API 类
    "api", "api-1", "api-2", "api-v1", "api-v2", "api-v3",
    "ws", "websocket", "rest",
    # 静态资源（可能回源）
    "static", "static-1", "static-2", "assets", "img", "images",
    "css", "js", "upload", "uploads", "media", "files",
    # 内部/办公
    "oa", "erp", "crm", "office", "vpn", "remote",
    "intranet", "internal", "inside",
    # CDN 回源
    "origin-cdn", "origin-ali", "origin-prod",
    # 其他常见
    "m", "mobile", "wap", "app", "ios", "android",
    "blog", "news", "forum", "bbs", "shop", "store",
    "pay", "payment", "order", "user", "member",
    "www1", "www2", "www3", "web", "portal",
    "en", "cn", "hk", "jp", "us", "eu",
    "ns1", "ns2", "ns3", "dns1", "dns2",
]

import dns.resolver
import dns.name


async def detect_cname(domain: str) -> Tuple[bool, str, List[str]]:
    """
    检测域名 CNAME 记录，判断 CDN 类型。
    返回: (is_cdn, cdn_type, cname_list)
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(domain, "CNAME")
        cname_list = [str(r.target).rstrip(".") for r in answers]

        for cname in cname_list:
            for cdn_name, patterns in CDN_CNAME_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, cname, re.IGNORECASE):
                        return True, cdn_name, cname_list

        return True, "Unknown-CDN", cname_list
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return False, "", []
    except Exception:
        return False, "", []


async def detect_cdn_by_ip_a(domain: str) -> Tuple[bool, str]:
    """
    通过 A 记录 IP 范围判断 CDN。
    返回: (is_cdn, cdn_type)
    """
    ips = await resolve_a_record(domain, "8.8.8.8", timeout=3.0)
    if not ips:
        return False, ""

    for ip in ips:
        # Cloudflare
        if ip.startswith(("104.16.", "104.17.", "104.18.", "104.19.",
                          "104.20.", "104.21.", "104.22.", "104.23.",
                          "104.24.", "104.25.", "104.26.", "104.27.",
                          "104.28.", "104.29.", "104.30.", "104.31.",
                          "172.64.", "172.65.", "172.66.", "172.67.",
                          "172.68.", "172.69.", "172.70.", "172.71.")):
            return True, "Cloudflare"
        # CloudFront
        if ip.startswith(("13.32.", "13.33.", "13.35.", "13.224.",
                          "13.225.", "13.226.", "13.227.", "13.228.")):
            return True, "AWS CloudFront"
        # 阿里CDN
        if ip.startswith(("117.18.", "117.27.", "47.88.", "47.89.")):
            return True, "阿里云CDN"
        # 腾讯CDN
        if ip.startswith(("119.147.", "119.28.", "119.29.", "162.14.")):
            return True, "腾讯云CDN"
        # Fastly
        if ip.startswith(("23.235.", "151.101.", "199.232.")):
            return True, "Fastly"

    # 检查TTL - CDN的TTL通常较短
    return False, ""


async def brute_subdomains(domain: str, concurrency: int = 50) -> Dict[str, List[str]]:
    """
    子域名爆破：发现可能绕过 CDN 的子域名。
    返回: {subdomain: [ip1, ip2]}
    """
    PRIVATE_PREFIXES = (
        "10.", "172.16.", "172.17.", "172.18.", "172.19.",
        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
        "172.30.", "172.31.", "192.168.", "127.", "0.",
        "169.254.", "100.64.", "100.65.", "100.66.", "100.67.",
        "100.68.", "100.69.", "100.70.", "100.71.", "100.72.",
        "100.73.", "100.74.", "100.75.", "100.76.", "100.77.",
        "100.78.", "100.79.", "100.80.", "100.81.", "100.82.",
        "100.83.", "100.84.", "100.85.", "100.86.", "100.87.",
        "100.88.", "100.89.", "100.90.", "100.91.", "100.92.",
        "100.93.", "100.94.", "100.95.", "100.96.", "100.97.",
        "100.98.", "100.99.", "100.100.", "100.101.", "100.102.",
        "100.103.", "100.104.", "100.105.", "100.106.", "100.107.",
        "100.108.", "100.109.", "100.110.", "100.111.", "100.112.",
        "100.113.", "100.114.", "100.115.", "100.116.", "100.117.",
        "100.118.", "100.119.", "100.120.", "100.121.", "100.122.",
        "100.123.", "100.124.", "100.125.", "100.126.", "100.127.",
    )

    def _is_public(ip: str) -> bool:
        return not any(ip.startswith(p) for p in PRIVATE_PREFIXES)

    results = {}
    semaphore = asyncio.Semaphore(concurrency)

    async def check_one(sub: str):
        async with semaphore:
            full_domain = f"{sub}.{domain}"
            ips = await resolve_a_record(full_domain, "8.8.8.8", timeout=2.0)
            if ips:
                # 过滤 CDN IP 和内网 IP
                non_cdn = [ip for ip in ips if not is_cdn_ip(ip) and _is_public(ip)]
                if non_cdn:
                    return full_domain, non_cdn
            return full_domain, []

    tasks = [check_one(sub) for sub in SUBDOMAIN_WORDLIST]
    responses = await asyncio.gather(*tasks)

    for subdomain, ips in responses:
        if ips:
            results[subdomain] = ips

    return results
