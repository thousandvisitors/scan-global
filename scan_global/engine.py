"""
ScanGlobal 核心引擎
==================
协调所有扫描模块，汇聚结果，输出最终 IP 列表。
"""

import asyncio
from typing import Set, List, Dict

from .core.cdn_detect import detect_cname, detect_cdn_by_ip_a, brute_subdomains, is_cdn_ip
from .core.dns_resolver import global_dns_resolve
from .core.dns_records import query_mx_records, query_spf_records
from .sources.crtsh import extract_ips_from_crtsh
from .utils.output import (
    console,
    print_banner,
    print_phase,
    print_cdn_detection,
    print_global_dns_results,
    print_subdomain_results,
    print_crtsh_results,
    print_mx_results,
    print_spf_results,
    print_final_summary,
    export_results,
)


# 私有/内网 IP 前缀
_PRIVATE_PREFIXES = (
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


def _is_public_ip(ip: str) -> bool:
    """判断是否为公网 IP"""
    return not any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


class ScanGlobalEngine:
    """扫描引擎"""

    def __init__(self, domain: str, export: bool = True, output_dir: str = "data"):
        self.domain = domain.lower().strip()
        self.export = export
        self.output_dir = output_dir
        self.all_ips: Set[str] = set()
        self.filtered_private: int = 0
        self.filtered_cdn: int = 0

    def add_ips(self, ips: List[str]):
        """添加 IP 到结果集（过滤 CDN IP 和内网 IP）"""
        for ip in ips:
            ip = ip.strip()
            if not ip:
                continue
            if not _is_public_ip(ip):
                self.filtered_private += 1
                continue
            if is_cdn_ip(ip):
                self.filtered_cdn += 1
                continue
            self.all_ips.add(ip)

    async def run(self):
        """执行完整扫描流程"""
        print_banner()
        console.print(f"  目标域名: [bold cyan]{self.domain}[/]")
        console.print("─" * 60, style="dim cyan")

        # ========== Phase 1: CDN 检测 ==========
        print_phase("Phase 1: CDN 检测")
        cdn_by_cname, cdn_type, cname_list = await detect_cname(self.domain)
        cdn_by_ip, ip_cdn_type = await detect_cdn_by_ip_a(self.domain)

        is_cdn = cdn_by_cname or cdn_by_ip
        final_cdn_type = cdn_type or ip_cdn_type or "Unknown"
        print_cdn_detection(is_cdn, final_cdn_type, cname_list)

        # ========== Phase 2: 全球 DNS 多节点解析 ==========
        print_phase("Phase 2: 全球多节点 DNS 解析 (30+ 国家)")
        console.print("  [dim]从全球 DNS 服务器发起解析请求...[/]")
        dns_results = await global_dns_resolve(self.domain)
        print_global_dns_results(dns_results)

        # 收集 IP
        for ip_str in dns_results.get("ip", {}):
            for ip in ip_str.split(", "):
                self.add_ips([ip])
        for ip_str in dns_results.get("ipv6", {}):
            for ip in ip_str.split(", "):
                self.all_ips.add(ip.strip())

        # ========== Phase 3: 子域名爆破 ==========
        print_phase("Phase 3: 子域名爆破 (100+ 字典)")
        console.print("  [dim]正在爆破常见子域名，寻找绕过 CDN 的 IP...[/]")
        subdomain_results = await brute_subdomains(self.domain, concurrency=60)
        print_subdomain_results(subdomain_results)

        for ips in subdomain_results.values():
            self.add_ips(ips)

        # ========== Phase 4: SSL 证书透明度日志 ==========
        print_phase("Phase 4: SSL 证书透明度日志 (crt.sh)")
        console.print("  [dim]查询证书历史记录，提取 IP...[/]")
        try:
            crtsh_ips = await extract_ips_from_crtsh(self.domain)
            print_crtsh_results(crtsh_ips)
            for ip in crtsh_ips.keys():
                self.add_ips([ip])
        except Exception as e:
            console.print(f"  [yellow]crt.sh 查询异常: {e}[/]")

        # ========== Phase 5: MX/SPF 邮件记录 ==========
        print_phase("Phase 5: 邮件记录分析 (MX / SPF)")
        mx_results = await query_mx_records(self.domain)
        print_mx_results(mx_results)

        for ips in mx_results.values():
            self.add_ips(ips)

        spf_ips = await query_spf_records(self.domain)
        print_spf_results(spf_ips)
        self.add_ips(spf_ips)

        # ========== 最终汇总 ==========
        print_final_summary(self.all_ips, self.domain)
        if self.filtered_private or self.filtered_cdn:
            console.print(
                f"\n  [dim]Filtered: {self.filtered_private} private IPs, "
                f"{self.filtered_cdn} CDN IPs removed[/]"
            )

        # 导出结果
        if self.export and self.all_ips:
            export_results(self.all_ips, self.domain, self.output_dir)

        return sorted(self.all_ips)
