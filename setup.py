"""ScanGlobal 安装配置"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="scan-global",
    version="1.0.0",
    author="ScanGlobal Team",
    description="CDN Bypass & Real IP Discovery Tool - 绕过CDN发现真实IP",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/your-org/scan-global",
    packages=find_packages(),
    install_requires=[
        "dnspython>=2.6.0",
        "rich>=13.0.0",
        "httpx>=0.27.0",
        "click>=8.1.0",
    ],
    entry_points={
        "console_scripts": [
            "scan-global=scan_global.cli:main",
            "scan_global=scan_global.cli:main",
        ],
    },
    python_requires=">=3.9",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: Internet :: Name Service (DNS)",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
