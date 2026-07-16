"""
输出格式化工具
=============
使用 Rich 库提供漂亮的终端输出。
"""

import json
import csv
import os
import sys
from datetime import datetime
from typing import List, Dict, Any
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

# 修复 Windows GBK 终端编码问题
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

console = Console(force_terminal=True)


def create_progress() -> Progress:
    """创建进度条"""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    )


def print_banner():
    """打印启动 Banner"""
    banner = Text("""
  +------------------------------------------------+
  |  ScanGlobal  v1.0.0                            |
  |  CDN Bypass & Real IP Discovery Tool            |
  |  Imitating GitHub's Global Scanner             |
  +------------------------------------------------+
""", style="bold cyan")
    console.print(banner)


def print_phase(phase_name: str):
    """打印阶段标题"""
    console.print(f"\n[bold yellow]>>[/] [bold]{phase_name}[/]")
    console.print("  " + "-" * 40, style="dim")


def print_cdn_detection(is_cdn: bool, cdn_type: str, cname_list: List[str]):
    """打印 CDN 检测结果"""
    table = Table(title="CDN Detection", box=box.ROUNDED, border_style="cyan")
    table.add_column("Item", style="cyan", width=20)
    table.add_column("Result", style="white")

    if is_cdn:
        table.add_row("CDN Status", f"[bold red][+] CDN Detected[/]")
        table.add_row("CDN Type", f"[yellow]{cdn_type}[/]")
        if cname_list:
            table.add_row("CNAME Records", "\n".join(cname_list))
    else:
        table.add_row("CDN Status", "[bold green][-] No CDN[/]")
        table.add_row("CDN Type", "-")

    console.print(table)


def print_global_dns_results(results: dict):
    """打印全球 DNS 解析结果"""
    if results.get("ip"):
        table = Table(
            title="\n[bold green][+] 全球 DNS 解析 - IPv4[/]",
            box=box.ROUNDED,
            border_style="green"
        )
        table.add_column("IP 地址", style="green")
        table.add_column("来源 DNS 节点", style="white")
        table.add_column("节点数", style="cyan", justify="right")

        for ip_str, nodes in results["ip"].items():
            table.add_row(ip_str, ", ".join(nodes[:5]), str(len(nodes)))

        console.print(table)

    if results.get("ipv6"):
        table = Table(
            title="\n[bold blue]IPv6 地址（常绕过 CDN）[/]",
            box=box.ROUNDED,
            border_style="blue"
        )
        table.add_column("IPv6 地址", style="blue")
        table.add_column("来源 DNS 节点", style="white")

        for ip_str, nodes in results["ipv6"].items():
            table.add_row(ip_str, ", ".join(nodes[:3]))

        console.print(table)


def print_subdomain_results(results: Dict[str, List[str]]):
    """打印子域名爆破结果"""
    if not results:
        console.print("[dim]  未发现绕过 CDN 的子域名 IP[/]")
        return

    table = Table(
        title="\n[bold magenta][+] 子域名发现（可能绕过 CDN）[/]",
        box=box.ROUNDED,
        border_style="magenta"
    )
    table.add_column("子域名", style="magenta")
    table.add_column("真实 IP", style="green")

    for subdomain, ips in sorted(results.items()):
        table.add_row(subdomain, "\n".join(ips))

    console.print(table)


def print_crtsh_results(ip_map: Dict[str, List[str]]):
    """打印 crt.sh 证书日志结果"""
    if not ip_map:
        console.print("[dim]  证书日志中未发现 IP 记录[/]")
        return

    table = Table(
        title="\n[bold cyan][+] SSL 证书透明度日志 (crt.sh)[/]",
        box=box.ROUNDED,
        border_style="cyan"
    )
    table.add_column("IP 地址", style="green")
    table.add_column("证书颁发机构", style="white")

    for ip, issuers in sorted(ip_map.items()):
        table.add_row(ip, "\n".join(issuers[:3]))

    console.print(table)


def print_mx_results(mx_map: Dict[str, List[str]]):
    """打印 MX 记录结果"""
    if not mx_map:
        console.print("[dim]  未发现 MX 记录[/]")
        return

    table = Table(
        title="\n[bold blue][+] MX 邮件交换记录[/]",
        box=box.ROUNDED,
        border_style="blue"
    )
    table.add_column("邮件服务器", style="blue")
    table.add_column("IP 地址", style="green")

    for mx_host, ips in mx_map.items():
        table.add_row(mx_host, "\n".join(ips))

    console.print(table)


def print_spf_results(ips: List[str]):
    """打印 SPF 记录结果"""
    if not ips:
        return

    table = Table(
        title="\n[bold yellow][+] SPF 记录中的 IP[/]",
        box=box.ROUNDED,
        border_style="yellow"
    )
    table.add_column("IP 地址", style="green")

    for ip in ips:
        table.add_row(ip)

    console.print(table)


def print_final_summary(all_ips: set, domain: str):
    """打印最终汇总"""
    if not all_ips:
        console.print("\n[bold red][!] 未能发现真实 IP，目标 CDN 防护较为严密[/]")
        return

    console.print("\n" + "=" * 60, style="bold cyan")
    console.print(f"  [bold green][*] Found {len(all_ips)} Candidate Real IPs[/]")
    console.print("=" * 60, style="bold cyan")

    table = Table(box=box.ROUNDED, border_style="green")
    table.add_column("#", style="dim", width=4)
    table.add_column("IP 地址", style="bold green")
    table.add_column("来源", style="cyan")

    for i, ip in enumerate(sorted(all_ips), 1):
        table.add_row(str(i), ip, "")

    console.print(table)


def export_results(all_ips: set, domain: str, output_dir: str = "data"):
    """导出结果到 JSON 和 CSV"""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_domain = domain.replace(".", "_").replace(":", "_")

    # JSON 输出
    json_path = os.path.join(output_dir, f"{safe_domain}_{timestamp}.json")
    data = {
        "domain": domain,
        "scan_time": datetime.now().isoformat(),
        "total_ips_found": len(all_ips),
        "ips": sorted(all_ips),
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    # CSV 输出
    csv_path = os.path.join(output_dir, f"{safe_domain}_{timestamp}.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Domain", "ScanTime"])
        for ip in sorted(all_ips):
            writer.writerow([ip, domain, datetime.now().isoformat()])

    console.print(f"\n[dim]  结果已导出:[/]")
    console.print(f"    [cyan]JSON:[/] {json_path}")
    console.print(f"    [cyan]CSV:[/]  {csv_path}")
