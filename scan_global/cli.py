"""
ScanGlobal CLI 入口
===================
命令行界面和参数解析。
"""

import sys
import os
import asyncio

# 项目根目录加入 sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import click
from scan_global.engine import ScanGlobalEngine


@click.command()
@click.argument("domain", required=True)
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
def main(domain: str, output_dir: str, no_export: bool, version: bool):
    """
    ScanGlobal - CDN 绕过 & 真实 IP 探测工具

    DOMAIN: 目标域名，如 example.com

    \\b
    示例:
      scan-global example.com
      scan-global mydomain.com -o ./results
      scan-global --help
    """
    if version:
        from scan_global import __version__
        click.echo(f"ScanGlobal v{__version__}")
        return

    # 移除协议前缀
    domain = domain.strip().lower()
    for prefix in ("https://", "http://", "www."):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]

    engine = ScanGlobalEngine(
        domain=domain,
        export=not no_export,
        output_dir=output_dir,
    )

    asyncio.run(engine.run())


if __name__ == "__main__":
    main()
