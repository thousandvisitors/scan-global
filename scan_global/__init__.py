"""
ScanGlobal - CDN BYPASS & REAL IP DISCOVERY TOOL
=================================================
模仿 GitHub 扫全球项目，专注域名真实 IP 探测。
绕过 CDN，发现藏在 Cloudflare / Akamai / 阿里云CDN 后面的源站 IP。

技法：
  1. 全球多节点 DNS 解析
  2. SSL 证书透明度日志 (crt.sh)
  3. 子域名爆破
  4. MX / SPF 邮件记录泄露
  5. DNS 历史记录
  6. HTTP 响应相似度比对
"""

__version__ = "1.0.0"
__author__ = "ScanGlobal Team"
