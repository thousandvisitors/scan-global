"""
ScanGlobal CLI 入口
===================
命令行界面和参数解析。
"""

import sys
import os
import asyncio
from urllib.parse import urlparse

# 项目根目录加入 sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import click
from scan_global.engine import ScanGlobalEngine


def extract_domain(raw: str) -> str:
    """从任意 URL 中提取纯域名。

    支持:
      https://www.example.com/path?q=1  → example.com
      http://example.com:8080           → example.com
      www.example.com                   → example.com
      example.com                       → example.com
    """
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    hostname = parsed.hostname or parsed.path.split("/")[0]
    hostname = hostname.lower()
    if hostname.startswith("www."):
        hostname = hostname[4:]
    return hostname


def _run_scan(domain: str, output_dir: str, no_export: bool):
    """执行扫描的公共入口"""
    engine = ScanGlobalEngine(
        domain=domain,
        export=not no_export,
        output_dir=output_dir,
    )
    asyncio.run(engine.run())


@click.group(invoke_without_command=True)
@click.argument("url", required=False)
@click.option(
    "-o", "--output-dir",
    default="data",
    show_default=True,
    help="结果输出目录"
)
@click.option(
    "--no-export",
    is_flag=True,
    help="不导出结果文件"
)
@click.option(
    "-v", "--version",
    is_flag=True,
    help="显示版本号"
)
@click.pass_context
def main(ctx, url, output_dir, no_export, version):
    """
    ScanGlobal - CDN 绕过 & 真实 IP 探测工具

    \b
    用法:
      scan_global <网址或域名>      直接扫描目标
      scan_global start             交互式启动（提示输入网址）
      scan_global --help            查看帮助

    \b
    示例:
      scan_global https://example.com/path
      scan_global example.com
      scan_global start
    """
    if version:
        from scan_global import __version__
        click.echo(f"ScanGlobal v{__version__}")
        ctx.exit()

    # 存储选项到 context 供子命令使用
    ctx.ensure_object(dict)
    ctx.obj["output_dir"] = output_dir
    ctx.obj["no_export"] = no_export

    # 没有子命令时
    if ctx.invoked_subcommand is None:
        if url is None:
            # 无参数 → 显示帮助
            click.echo(ctx.get_help())
        elif url in main.commands:
            # 参数恰好是子命令名（如 "start"）→ 转交给子命令执行
            ctx.invoke(main.commands[url])
        else:
            # 正常 URL → 直接扫描
            _run_scan(extract_domain(url), output_dir, no_export)


@main.command()
@click.pass_context
def start(ctx):
    """交互式启动 - 输入任意网址即可扫描"""
    url = click.prompt("\n请输入目标网址", type=str)
    domain = extract_domain(url)
    click.echo()
    _run_scan(
        domain,
        ctx.obj["output_dir"],
        ctx.obj["no_export"],
    )


if __name__ == "__main__":
    main()
