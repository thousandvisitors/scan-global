"""
真实 IP 验证模块
===============
对收集到的候选 IP 做最终验证：
1. 直接 HTTP/HTTPS 请求 IP
2. 比对响应内容相似度
3. SSL 证书比对
"""

import asyncio
import ssl
import socket
from typing import Dict, List, Tuple, Optional
from urllib.parse import urlparse, urljoin
import httpx


async def http_request(
    url: str,
    host_header: str = "",
    timeout: float = 8.0,
    verify_ssl: bool = False
) -> Tuple[int, str, Dict[str, str]]:
    """
    发送 HTTP 请求。
    返回: (status_code, response_text[:2000], headers)
    """
    try:
        headers = {}
        if host_header:
            headers["Host"] = host_header

        async with httpx.AsyncClient(
            timeout=timeout,
            verify=verify_ssl,
            follow_redirects=True,
            max_redirects=5,
        ) as client:
            resp = await client.get(url, headers=headers)
            return resp.status_code, resp.text[:2000], dict(resp.headers)
    except httpx.TimeoutException:
        return -1, "<<TIMEOUT>>", {}
    except httpx.ConnectError:
        return -2, "<<CONNECTION-REFUSED>>", {}
    except Exception as e:
        return -3, f"<<ERROR: {str(e)[:100]}>>", {}


async def verify_ip(
    ip: str,
    domain: str,
    schemes: List[str] = None,
    ports: List[int] = None
) -> Dict:
    """
    验证候选 IP 是否为真实源站。
    向 IP 直接发起 HTTP 请求（带上 Host 头），
    并同时请求原域名做响应对比。
    """
    if schemes is None:
        schemes = ["https", "http"]
    if ports is None:
        ports = [443, 8443, 80, 8080, 8000, 8888]

    results = []

    for scheme in schemes:
        for port in ports:
            url = f"{scheme}://{ip}:{port}/"
            status, body, headers = await http_request(
                url, host_header=domain, timeout=6.0
            )
            if status > 0:  # 成功访问
                results.append({
                    "url": url,
                    "status": status,
                    "headers": {
                        k: v for k, v in headers.items()
                        if k.lower() in ("server", "content-type", "x-powered-by",
                                          "set-cookie", "location")
                    },
                    "body_preview": body[:300],
                })

    return {
        "ip": ip,
        "domain": domain,
        "accessible": len(results) > 0,
        "responses": results,
    }


async def get_ssl_cert(ip: str, port: int = 443, timeout: float = 5.0) -> Optional[Dict]:
    """
    获取 IP 的 SSL 证书信息。
    如果 IP 返回的证书包含目标域名，大概率是源站。
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        sock = socket.create_connection((ip, port), timeout=timeout)
        ssock = ctx.wrap_socket(sock, server_hostname="")
        cert = ssock.getpeercert()
        ssock.close()

        if cert:
            san = cert.get("subjectAltName", [])
            san_list = []
            for item in san:
                san_list.append(item[1])

            return {
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "san": san_list,
                "not_before": cert.get("notBefore", ""),
                "not_after": cert.get("notAfter", ""),
            }
    except Exception:
        pass

    return None


async def compare_responses(
    domain_response: Tuple[int, str, dict],
    ip_response: Tuple[int, str, dict]
) -> float:
    """
    比对域名响应与 IP 响应的相似度。
    返回 0-1 之间的相似度分数。
    """
    domain_status, domain_body, domain_headers = domain_response
    ip_status, ip_body, ip_headers = ip_response

    score = 0.0
    weight = 0.0

    # 1. 状态码相同 (权重: 0.2)
    weight += 0.2
    if domain_status == ip_status and domain_status > 0:
        score += 0.2

    # 2. Server 头相同 (权重: 0.15)
    weight += 0.15
    domain_server = domain_headers.get("server", domain_headers.get("Server", ""))
    ip_server = ip_headers.get("server", ip_headers.get("Server", ""))
    if domain_server and domain_server == ip_server:
        score += 0.15

    # 3. 响应体长度相近 (权重: 0.25)
    weight += 0.25
    if domain_body and ip_body:
        len_ratio = min(len(domain_body), len(ip_body)) / max(len(domain_body), len(ip_body), 1)
        if len_ratio > 0.7:
            score += 0.25 * len_ratio

    # 4. 标题相同 (权重: 0.4)
    weight += 0.4
    import re
    domain_title = re.search(r"<title>(.*?)</title>", domain_body, re.IGNORECASE)
    ip_title = re.search(r"<title>(.*?)</title>", ip_body, re.IGNORECASE)
    if domain_title and ip_title:
        if domain_title.group(1).strip() == ip_title.group(1).strip():
            score += 0.4

    return score / weight if weight > 0 else 0.0
