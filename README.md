# ScanGlobal — CDN 绕过 & 真实 IP 探测工具

> 模仿 GitHub 扫全球项目，专注于发现藏在 CDN 后面的真实源站 IP。

## 核心能力

| 技法 | 原理 | 效果 |
|------|------|------|
| 🌍 **全球 DNS 多节点解析** | 从 30+ 国家 DNS 服务器发起解析，CDN 冷门地区可能直回源 | ⭐⭐⭐⭐⭐ |
| 📜 **SSL 证书透明度日志** | crt.sh 查询证书 SAN 字段，IP 直接暴露在证书中 | ⭐⭐⭐⭐⭐ |
| 🔍 **子域名爆破** | 100+ 字典爆破子域名，origin/dev 等常绕过 CDN | ⭐⭐⭐⭐ |
| 📧 **MX/SPF 邮件记录** | 邮件服务器无法过 CDN，MX 和 SPF 直指源 IP | ⭐⭐⭐⭐ |
| 🔐 **IPv6 解析** | IPv6 地址常被运维遗忘，未接入 CDN | ⭐⭐⭐ |

## 安装

```bash
# 1. 安装依赖
pip install -r requirements.txt

# 2. 注册全局命令（推荐，之后在任意 CMD 窗口都能用）
pip install -e .
```

安装后即可在**任意目录**使用 `scan_global` 命令。

## 快速开始

支持**任意网址格式**，自动提取域名：

```bash
# 直接扫描（网址 / 域名均可）
scan_global https://www.baidu.com/s?wd=test
scan_global http://example.com:8080/admin
scan_global example.com

# 交互式启动（提示输入网址）
scan_global start

# Python 模块方式
python -m scan_global https://example.com/path

# Windows 一键脚本
run.bat https://example.com
```

### 指定输出目录

```bash
scan_global example.com -o ./my_results
```

## 输出示例

```
   ▄▄▄▄▄   ▄▄▄·  ▄▄▄· ·▄▄▄      ▄▄▄  ▄▄▄▄▄▪  ▄▄▄▄▄ ▄▄▄▄▄
  █•██  ▐█ ▀█ ▐█ ▀█ ▐▄▄·▪     █   █•██  ██ •██  •██
  █·▐█.▌▄█▀▀█ ▄█▀▀█ ██▪  ▄█▀▄ ▀▄▄▄█·▐█.▌▐█· ▐█.▪ ▐█.▪
  ▐█▄█▌ ▐█▪▐▌▐█▪▐▌██▌.▐█▌.▐▌▐▄▄▄▐█▄█▌▐█▌ ▐█▌ ▐█▌·
   ▀▀▀   ▀  ▀ ▀  ▀▀▀▀  ▀█▄▀▪ ▀▀▀· ▀▀▀ ▀▀▀ ▀▀▀ ▀▀▀

────────────────────────────────────────────────────────────
  目标域名: example.com

▶ Phase 1: CDN 检测
┌──────────────────┬─────────────────┐
│ CDN 状态          │ ✓ 检测到 CDN     │
│ CDN 类型          │ Cloudflare      │
│ CNAME 记录        │ example.cdn.xxx │
└──────────────────┴─────────────────┘

▶ Phase 2: 全球多节点 DNS 解析 (30+ 国家)
┌────────────────┬────────────────┬────────┐
│ IP 地址         │ 来源 DNS        │ 节点数  │
├────────────────┼────────────────┼────────┤
│ 192.0.2.1      │ RU-Yandex, ... │      3 │
│ 198.51.100.5   │ JP-Xpass, ...  │      2 │
└────────────────┴────────────────┴────────┘

  🔍 发现 5 个候选真实 IP
```

## 项目结构

```
scan-global/
├── scan_global/
│   ├── __init__.py          # 包初始化
│   ├── __main__.py          # python -m 入口
│   ├── cli.py               # CLI 命令行入口
│   ├── engine.py            # 核心扫描引擎
│   ├── core/
│   │   ├── dns_resolver.py  # 全球多节点 DNS 解析
│   │   ├── cdn_detect.py    # CDN 检测 & 子域名爆破
│   │   ├── dns_records.py   # MX/SPF/NS 记录查询
│   │   └── ip_verify.py     # 真实 IP 验证 & 相似度比对
│   ├── sources/
│   │   └── crtsh.py         # SSL 证书透明度日志 (crt.sh)
│   └── utils/
│       └── output.py        # Rich 终端输出 & 结果导出
├── data/                    # 扫描结果输出目录
├── requirements.txt
├── setup.py
├── run.bat                  # Windows 一键运行
└── README.md
```

## 许可

MIT License
