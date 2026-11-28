#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
haoindex.py — 节点部署脚本（Python 版，功能对齐 haoindex-improved.js）

和 essentialsx-swap.py 的分工：
  - essentialsx-swap.py 只管「换核」（换 server.jar + 插件），不部署节点；
  - 本脚本是完整的节点部署：下载 xray / cloudflared / 哪吒 → 生成配置 →
    拉起隧道与节点 → 输出订阅，变量全部集中在下面「配置区」填写。

固定隧道填法（在配置区）：
  ARGO_DOMAIN = "你的域名，如 node.fengggg.cv"   ← 固定隧道域名
  ARGO_AUTH   = "eyJh..."                        ← Cloudflare 隧道令牌 (token 模式)
  两者都填 = 固定隧道；留空 = 临时隧道 (trycloudflare)。
  也支持 TunnelSecret 的 JSON 串填进 ARGO_AUTH（脚本自动写 tunnel.yml）。
  配置区的值会被同名环境变量覆盖（面板里配了 env 就以 env 为准）。

改良点（与 JS 强化版一致）：
  1. Argo/Xray 端口自动探测（从 ARGO_PORT 起找 5 个空闲端口）；HTTP 端口被占自动后移
  2. 多下载源自动切换 + 每源重试退避 + 临时文件原子重命名
  3. 下载完整性校验：字节数/Content-Length 比对 + ELF 魔数 + 可选 SHA-256
     （环境变量 SHA256_WEB / SHA256_BOT / SHA256_NEZHA，留空跳过）
  4. WS 路径与订阅路径随机化并持久化到 paths.txt（重启不变、防扫描白嫖）；
     SUB_PATH / PATH_SECRET 可固定
  5. cloudflared 令牌走 TUNNEL_TOKEN 环境变量，不进命令行（ps 看不到）
  6. 二进制文件名用常见服务词汇 + 随机数字（不再用纯随机字母串）
  7. 未匹配流量回落本地伪装网站；首页是普通 web 默认页
  8. 清理时保留 key.txt / cert.pem / private.key / paths.txt（Reality/HY2 重启不变）
  9. /etc/hosts 注入 + DoH 兜底解析，绕过容器 DNS 污染
 10. SIGINT/SIGTERM 退出时清理全部子进程

零依赖，只用 Python 3 标准库（X25519 用纯 Python 实现 RFC 7748）。
"""

import atexit
import base64
import hashlib
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ============================================================
# ==================== 配置区（在这里填） ====================
# ============================================================
UUID = "54b41d29-0fe9-4f82-8c85-56e24e1eb86d"                 # 节点 UUID，留空用默认；建议填你自己的
NAME = "prisma"                 # 节点名前缀，如 "py-node"；留空自动用 ISP 名
FILE_PATH = ".npm"        # 运行目录（伪装名，别改成显眼的）
PORT = 3000               # HTTP 订阅服务端口（被占自动后移，最多 +50）

# —— 固定隧道 ——
ARGO_DOMAIN = "blitz.fengco.tech"          # ★ 固定隧道域名，如 "node.fengggg.cv"；留空 = 临时隧道
ARGO_AUTH = "eyJhIjoiODIwMzE2NDIyMzE1ZTViNTJhZmE4MTkzYTVjZDZlNjUiLCJ0IjoiZDcyMDg1YzgtOTgyMy00YmE1LThiMGItZGRmNzdkNTk4M2U5IiwicyI6IjhKZG1Sc2QvYjEvYXBFbnlRL3F5L1p2enJTbDc4NThhOVJxUFBzZ2RYakE9In0="            # ★ 固定隧道令牌 token，或 TunnelSecret 的 JSON 串；留空 = 临时隧道
ARGO_PORT = 8001          # 隧道在本机的入口端口（脚本会自动探测顺延）

# —— 哪吒探针 ——
NEZHA_SERVER = "nezha2026.5785787.xyz:443"   # v1: 域名:443；v0: 域名（端口填 NEZHA_PORT）
NEZHA_PORT = ""           # v1 留空；v0 才填
NEZHA_KEY = "ujo3rQzR5bygk9o8rJszqSjkbESPcO4N"            # 哪吒客户端密钥；留空 = 不装探针

# —— 可选协议端口（留空 = 不开） ——
S5_PORT = ""              # SOCKS5 端口
HY2_PORT = ""             # Hysteria2 端口
REALITY_PORT = ""         # VLESS-REALITY 端口

# —— 订阅与推送 ——
SUB_PATH = ""             # 订阅路径；留空 = 随机 sub-xxxxxx（防白嫖），填了就固定
PATH_SECRET = ""          # WS 路径后缀；留空 = 随机生成并存 paths.txt
CFIP = "spring.io"        # 节点优选域名或 IP
CFPORT = 443              # 优选端口
BOT_TOKEN = "8706127252:AAG7o_AIUXevehIrH_r8iHyOD8So8AHwu1U"            # Telegram bot token；留空 = 不推送
CHAT_ID = "6408048903"              # Telegram chat_id
UPLOAD_URL = ""           # 订阅器地址（自动上传节点/订阅）；留空跳过
PROJECT_URL = ""          # 项目分配的 URL（配合 UPLOAD_URL / AUTO_ACCESS）
AUTO_ACCESS = False       # 自动保活开关
DL_SOURCE = ""            # 自建下载源前缀（如 GitHub raw 目录），排在最前优先
SHOW_LOG = True
# ============================================================
# ==================== 配置区结束 ==========================
# ============================================================


def _env(name, current):
    """环境变量覆盖配置区的值（面板配 env 时以 env 为准）。"""
    v = os.environ.get(name)
    return v if v not in (None, "") else current


UUID = _env("UUID", UUID) or "dc7fb29a-e58f-4aed-aaf1-b58cfd2f296e"
NAME = _env("NAME", NAME)
FILE_PATH = _env("FILE_PATH", FILE_PATH)
PORT = int(_env("PORT", os.environ.get("SERVER_PORT", PORT)))
ARGO_DOMAIN = _env("ARGO_DOMAIN", ARGO_DOMAIN)
ARGO_AUTH = _env("ARGO_AUTH", ARGO_AUTH)
ARGO_PORT = int(_env("ARGO_PORT", ARGO_PORT))
NEZHA_SERVER = _env("NEZHA_SERVER", NEZHA_SERVER)
NEZHA_PORT = _env("NEZHA_PORT", NEZHA_PORT)
NEZHA_KEY = _env("NEZHA_KEY", NEZHA_KEY)
S5_PORT = _env("S5_PORT", S5_PORT)
HY2_PORT = _env("HY2_PORT", HY2_PORT)
REALITY_PORT = _env("REALITY_PORT", REALITY_PORT)
SUB_PATH_ENV = _env("SUB_PATH", SUB_PATH)
PATH_SECRET_ENV = _env("PATH_SECRET", PATH_SECRET)
CFIP = _env("CFIP", CFIP)
CFPORT = int(_env("CFPORT", CFPORT))
BOT_TOKEN = _env("BOT_TOKEN", BOT_TOKEN)
CHAT_ID = _env("CHAT_ID", CHAT_ID)
UPLOAD_URL = _env("UPLOAD_URL", UPLOAD_URL)
PROJECT_URL = _env("PROJECT_URL", PROJECT_URL)
AUTO_ACCESS = _env("AUTO_ACCESS", "true" if AUTO_ACCESS else "false").lower() == "true"
DL_SOURCE = _env("DL_SOURCE", DL_SOURCE).rstrip("/")
SHOW_LOG = _env("SHOW_LOG", "true" if SHOW_LOG else "false").lower() not in ("false", "disable", "no")

USER_AGENT = "Mozilla/5.0"


def log(msg):
    if SHOW_LOG:
        print(msg, flush=True)


def always_log(msg):
    print(msg, flush=True)


# ==================== DNS 兜底（DoH 直连 1.1.1.1）与 /etc/hosts 注入 ====================
def doh_resolve(hostname):
    """用 DoH (1.1.1.1) 解析 A 记录，不依赖容器 DNS。失败返回 None。"""
    try:
        ctx = ssl._create_unverified_context()
        import http.client
        conn = http.client.HTTPSConnection("1.1.1.1", 443, timeout=5, context=ctx)
        conn.set_tunnel  # noqa - 占位避免 linter 误报，无实际作用
        conn.request("GET", f"/dns-query?name={hostname}&type=A",
                     headers={"accept": "application/dns-json", "host": "cloudflare-dns.com"})
        resp = conn.getresponse()
        data = json.loads(resp.read().decode())
        for a in data.get("Answer", []):
            if a.get("type") == 1 and a.get("data") != "0.0.0.0":
                return a["data"]
    except Exception:
        pass
    return None


def resolve_host(hostname):
    try:
        ip = socket.gethostbyname(hostname)
        if ip != "0.0.0.0":
            return ip
    except Exception:
        pass
    return doh_resolve(hostname)


HOSTS_DOMAINS = [
    "region1.v2.argotunnel.com",
    "region2.v2.argotunnel.com",
    "api.cloudflare.com",
    "api.trycloudflare.com",
    "trycloudflare.com",
]


def fix_system_hosts(extra_domains=()):
    """外部二进制（cloudflared/哪吒）走系统 DNS，把真实 IP 写进 /etc/hosts 绕过污染。"""
    if os.name == "nt":
        return
    hosts_path = "/etc/hosts"
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception:
        content = ""
    appended = 0
    for domain in list(HOSTS_DOMAINS) + [d for d in extra_domains if d]:
        if f" {domain}" in content:
            continue
        ip = resolve_host(domain)
        if not ip:
            continue
        try:
            with open(hosts_path, "a", encoding="utf-8") as f:
                f.write(f"{ip} {domain}\n")
            appended += 1
        except Exception as e:
            log(f"/etc/hosts not writable, skip hosts injection: {e}")
            return
    log(f"hosts injection: {appended} entries appended" if appended else "hosts injection: no new entries needed")


# ==================== 端口探测 ====================
def _try_bind(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", port))
        return s
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        return None


ARGO_BIND_PORT = ARGO_PORT
XRAY_P_VLESS_TCP = ARGO_PORT + 1
XRAY_P_VLESS_WS = ARGO_PORT + 2
XRAY_P_VMESS_WS = ARGO_PORT + 3
XRAY_P_TROJAN_WS = ARGO_PORT + 4


def resolve_argo_ports():
    global ARGO_BIND_PORT, XRAY_P_VLESS_TCP, XRAY_P_VLESS_WS, XRAY_P_VMESS_WS, XRAY_P_TROJAN_WS
    base = ARGO_PORT
    while base + 4 <= 65535:
        socks = []
        ok = True
        for p in range(base, base + 5):
            s = _try_bind(p)
            if s is None:
                ok = False
                break
            socks.append(s)
        for s in socks:
            try:
                s.close()
            except Exception:
                pass
        if ok:
            if base != ARGO_PORT:
                always_log(f"ports {ARGO_PORT}-{ARGO_PORT + 4} busy, using {base}-{base + 4}")
            ARGO_BIND_PORT = base
            XRAY_P_VLESS_TCP, XRAY_P_VLESS_WS, XRAY_P_VMESS_WS, XRAY_P_TROJAN_WS = range(base + 1, base + 5)
            return
        base += 1
    raise RuntimeError(f"no 5 free ports near {ARGO_PORT}")


def is_valid_port(port):
    try:
        if port in (None, ""):
            return False
        n = int(port)
        return 1 <= n <= 65535
    except Exception:
        return False


# ==================== 目录与伪装文件名 ====================
WORK_DIR = os.path.abspath(FILE_PATH)
os.makedirs(WORK_DIR, exist_ok=True)

BLAND_NAME_WORDS = ["worker", "runtime", "cache", "service", "daemon", "helper", "updater", "monitor", "scheduler", "agent"]
_used_names = set()


def generate_bland_name():
    import random
    for _ in range(20):
        name = f"{BLAND_NAME_WORDS[__import__('random').randrange(len(BLAND_NAME_WORDS))]}-{__import__('random').randint(1000, 9999)}"
        if name not in _used_names:
            _used_names.add(name)
            return name
    import string
    return "".join(__import__("random").choice(string.ascii_lowercase) for _ in range(6))


NPM_NAME = generate_bland_name()   # 哪吒 v0
WEB_NAME = generate_bland_name()   # xray
BOT_NAME = generate_bland_name()   # cloudflared
PHP_NAME = generate_bland_name()   # 哪吒 v1

NPM_PATH = os.path.join(WORK_DIR, NPM_NAME)
PHP_PATH = os.path.join(WORK_DIR, PHP_NAME)
WEB_PATH = os.path.join(WORK_DIR, WEB_NAME)
BOT_PATH = os.path.join(WORK_DIR, BOT_NAME)
SUB_FILE = os.path.join(WORK_DIR, "sub.txt")
LIST_FILE = os.path.join(WORK_DIR, "list.txt")
BOOT_LOG = os.path.join(WORK_DIR, "boot.log")
CONFIG_FILE = os.path.join(WORK_DIR, "config.json")
CERT_FILE = os.path.join(WORK_DIR, "cert.pem")
KEY_FILE = os.path.join(WORK_DIR, "private.key")
XKEY_FILE = os.path.join(WORK_DIR, "key.txt")
PATHS_FILE = os.path.join(WORK_DIR, "paths.txt")

# ==================== 伪装路径随机化并持久化 ====================
SUB_PATH_EFF = "sub"
WS_PATH_SECRET = ""


def load_path_secrets():
    global SUB_PATH_EFF, WS_PATH_SECRET
    if os.path.exists(PATHS_FILE):
        try:
            content = open(PATHS_FILE, encoding="utf-8").read()
            m = re.search(r"sub:\s*(\S+)", content)
            if m:
                SUB_PATH_EFF = m.group(1)
            m = re.search(r"secret:\s*(\S+)", content)
            if m:
                WS_PATH_SECRET = m.group(1)
        except Exception:
            pass
    if SUB_PATH_ENV:
        SUB_PATH_EFF = SUB_PATH_ENV.lstrip("/")
    if PATH_SECRET_ENV:
        WS_PATH_SECRET = PATH_SECRET_ENV
    if not WS_PATH_SECRET:
        WS_PATH_SECRET = os.urandom(4).hex()
    if not SUB_PATH_ENV and (not SUB_PATH_EFF or SUB_PATH_EFF == "sub"):
        SUB_PATH_EFF = "sub-" + os.urandom(3).hex()
    try:
        with open(PATHS_FILE, "w", encoding="utf-8") as f:
            f.write(f"secret: {WS_PATH_SECRET}\nsub: {SUB_PATH_EFF}\n")
    except Exception:
        pass
    always_log(f"subscription path: /{SUB_PATH_EFF}  (set env SUB_PATH to fix it)")


def ws_path(proto):
    return f"/{proto}-argo-{WS_PATH_SECRET}"


# ==================== X25519（纯 Python, RFC 7748） ====================
def _x25519(scalar, u_coord):
    p = 2 ** 255 - 19
    k_bytes = bytearray(scalar)
    k_bytes[0] &= 248
    k_bytes[31] &= 127
    k_bytes[31] |= 64
    k = int.from_bytes(k_bytes, "little")
    x1 = int.from_bytes(u_coord, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    a24 = 121665
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % p
        AA = A * A % p
        B = (x2 - z2) % p
        BB = B * B % p
        E = (AA - BB) % p
        C = (x3 + z3) % p
        D = (x3 - z3) % p
        DA = D * A % p
        CB = C * B % p
        x3 = (DA + CB) ** 2 % p
        z3 = x1 * ((DA - CB) ** 2 % p) % p
        x2 = AA * BB % p
        z2 = E * (AA + a24 * E % p) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, p - 2, p) % p
    return result.to_bytes(32, "little")


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


PRIVATE_KEY = ""
PUBLIC_KEY = ""


def generate_or_load_keypair():
    global PRIVATE_KEY, PUBLIC_KEY
    if os.path.exists(XKEY_FILE):
        content = open(XKEY_FILE, encoding="utf-8").read()
        mp = re.search(r"PrivateKey:\s*(\S+)", content)
        mu = re.search(r"PublicKey:\s*(\S+)", content)
        if mp and mu:
            PRIVATE_KEY, PUBLIC_KEY = mp.group(1), mu.group(1)
            log(f"Private Key: {PRIVATE_KEY}")
            log(f"Public Key: {PUBLIC_KEY}")
            return
    priv = os.urandom(32)
    pub = _x25519(priv, (9).to_bytes(32, "little"))
    # 与 xray 的表示一致：私钥存 clamped 前的原始随机数经 base64url（xray 内部同样做 clamp）
    PRIVATE_KEY = _b64url(priv)
    PUBLIC_KEY = _b64url(pub)
    with open(XKEY_FILE, "w", encoding="utf-8") as f:
        f.write(f"PrivateKey: {PRIVATE_KEY}\nPublicKey: {PUBLIC_KEY}\n")
    log(f"Private Key: {PRIVATE_KEY}")
    log(f"Public Key: {PUBLIC_KEY}")


# ==================== TLS 证书（openssl 优先 + 内置兜底） ====================
FALLBACK_EC_KEY = (
    "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIM4792SEtPqIt1ywqTd/0bYidBqpYV/++siNnfBYsdUYoAoGCCqGSM49\n"
    "AwEHoUQDQgAE1kHafPj07rJG+HboH2ekAI4r+e6TL38GWASANnngZreoQDF16ARa\n"
    "/TsyLyFoPkhLxSbehH/NBEjHtSZGaDhMqQ==\n-----END EC PRIVATE KEY-----\n"
)
FALLBACK_CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBejCCASGgAwIBAgIUfWeQL3556PNJLp/veCFxGNj9crkwCgYIKoZIzj0EAwIw\n"
    "EzERMA8GA1UEAwwIYmluZy5jb20wHhcNMjUwOTE4MTgyMDIyWhcNMzUwOTE2MTgy\n"
    "MDIyWjATMREwDwYDVQQDDAhiaW5nLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEH\n"
    "A0IABNZB2nz49O6yRvh26B9npACOK/nuky9/BlgEgDZ54Ga3qEAxdegEWv07Mi8h\n"
    "aD5IS8Um3oR/zQRIx7UmRmg4TKmjUzBRMB0GA1UdDgQWBBTV1cFID7UISE7PLTBR\n"
    "BfGbgkrMNzAfBgNVHSMEGDAWgBTV1cFID7UISE7PLTBRBfGbgkrMNzAPBgNVHRMB\n"
    "Af8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIAIDAJvg0vd/ytrQVvEcSm6XTlB+\n"
    "eQ6OFb9LbLYL9f+sAiAffoMbi4y/0YUSlTtz7as9S8/lciBF5VCUoVIKS+vX2g==\n"
    "-----END CERTIFICATE-----\n"
)


def ensure_tls_certificates():
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return
    try:
        subprocess.run(["openssl", "version"], check=True, capture_output=True)
        subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1", "-out", KEY_FILE],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-days", "3650", "-key", KEY_FILE,
                        "-out", CERT_FILE, "-subj", "/CN=bing.com"], check=True, capture_output=True)
        return
    except Exception:
        pass
    with open(KEY_FILE, "w", encoding="utf-8") as f:
        f.write(FALLBACK_EC_KEY)
    with open(CERT_FILE, "w", encoding="utf-8") as f:
        f.write(FALLBACK_CERT)


def cert_fingerprint():
    try:
        out = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", CERT_FILE],
                             capture_output=True, text=True, timeout=3)
        m = re.search(r"=([0-9A-Fa-f:]+)", out.stdout or "")
        if m:
            return m.group(1).upper()
    except Exception:
        pass
    try:
        pem = open(CERT_FILE, encoding="utf-8").read()
        der = base64.b64decode(re.search(r"-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----", pem).group(1))
        h = hashlib.sha256(der).hexdigest().upper()
        return ":".join(h[i:i + 2] for i in range(0, len(h), 2))
    except Exception:
        return ""


# ==================== HTTP 请求工具 ====================
def http_request(url, method="GET", data=None, timeout=10, headers=None):
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", USER_AGENT)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def post_json(url, payload, timeout=10):
    body = json.dumps(payload).encode()
    return http_request(url, method="POST", data=body, timeout=timeout,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(body))})


# ==================== Xray 配置生成 ====================
HTTP_PORT = PORT  # 最终绑定端口（HTTP 服务确定后回填）


def generate_config():
    inbounds = [
        {
            "tag": "vless-fallback-in", "port": ARGO_BIND_PORT, "listen": "::", "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": "xtls-rprx-vision"}],
                "decryption": "none",
                "fallbacks": [
                    {"path": ws_path("vless"), "dest": XRAY_P_VLESS_WS},
                    {"path": ws_path("vmess"), "dest": XRAY_P_VMESS_WS},
                    {"path": ws_path("trojan"), "dest": XRAY_P_TROJAN_WS},
                    {"dest": f"127.0.0.1:{HTTP_PORT}"},  # 未匹配流量回落伪装网站
                ],
            },
            "streamSettings": {"network": "tcp"},
        },
        {"tag": "vless-tcp-in", "port": XRAY_P_VLESS_TCP, "listen": "127.0.0.1", "protocol": "vless",
         "settings": {"clients": [{"id": UUID}], "decryption": "none"},
         "streamSettings": {"network": "tcp", "security": "none"}},
        {"tag": "vless-ws-in", "port": XRAY_P_VLESS_WS, "listen": "127.0.0.1", "protocol": "vless",
         "settings": {"clients": [{"id": UUID, "level": 0}], "decryption": "none"},
         "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": ws_path("vless")}},
         "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False}},
        {"tag": "vmess-ws-in", "port": XRAY_P_VMESS_WS, "listen": "127.0.0.1", "protocol": "vmess",
         "settings": {"clients": [{"id": UUID, "alterId": 0}]},
         "streamSettings": {"network": "ws", "wsSettings": {"path": ws_path("vmess")}},
         "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False}},
        {"tag": "trojan-ws-in", "port": XRAY_P_TROJAN_WS, "listen": "127.0.0.1", "protocol": "trojan",
         "settings": {"clients": [{"password": UUID}]},
         "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": ws_path("trojan")}},
         "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False}},
    ]

    if is_valid_port(REALITY_PORT):
        inbounds.append({
            "tag": "vless-reality-in", "listen": "::", "port": int(REALITY_PORT), "protocol": "vless",
            "settings": {"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}], "decryption": "none"},
            "streamSettings": {
                "network": "raw", "security": "reality",
                "realitySettings": {
                    "show": False, "dest": "www.iij.ad.jp:443", "xver": 0,
                    "serverNames": ["www.iij.ad.jp"], "privateKey": PRIVATE_KEY, "shortIds": [""],
                },
            },
        })

    if is_valid_port(HY2_PORT):
        inbounds.append({
            "tag": "hysteria-in", "listen": "::", "port": int(HY2_PORT), "protocol": "hysteria",
            "settings": {"version": 2, "clients": [{"auth": UUID}]},
            "streamSettings": {
                "network": "hysteria",
                "hysteriaSettings": {"version": 2, "masquerade": {"type": "proxy", "url": "https://bing.com"}},
                "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT_FILE, "keyFile": KEY_FILE}]},
            },
        })

    if is_valid_port(S5_PORT):
        inbounds.append({
            "tag": "s5-in", "listen": "::", "port": int(S5_PORT), "protocol": "socks",
            "settings": {"auth": "password",
                         "accounts": [{"user": UUID[:8], "pass": UUID[-12:]}], "udp": True},
        })

    config = {
        "log": {"access": "/dev/null", "error": "/dev/null", "loglevel": "none"},
        "inbounds": inbounds,
        "dns": {"servers": ["https+local://8.8.8.8/dns-query"]},
        "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
    }
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)


# ==================== 下载（多源 + 重试 + 校验） ====================
def _arch():
    import platform
    m = platform.machine().lower()
    return "arm" if m in ("arm64", "aarch64", "arm") else "amd"


def files_for_arch():
    sources = (["https://arm64.00666.xyz", "https://arm64.oooen.com", "https://arm64.ssss.nyc.mn"]
               if _arch() == "arm" else
               ["https://amd64.00666.xyz", "https://amd64.oooen.com", "https://amd64.ssss.nyc.mn"])
    if DL_SOURCE:
        sources.insert(0, DL_SOURCE)
    files = [
        {"kind": "web", "path": WEB_PATH, "urls": [f"{s}/web" for s in sources]},
        {"kind": "bot", "path": BOT_PATH, "urls": [f"{s}/bot" for s in sources]},
    ]
    if NEZHA_SERVER and NEZHA_KEY:
        if NEZHA_PORT:
            files.insert(0, {"kind": "nezha", "path": NPM_PATH, "urls": [f"{s}/agent" for s in sources]})
        else:
            files.insert(0, {"kind": "nezha", "path": PHP_PATH, "urls": [f"{s}/v1" for s in sources]})
    return files


def download_once(url, target, timeout=180):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise IOError(f"HTTP {resp.status}")
        expected = int(resp.headers.get("Content-Length") or 0)
        total = 0
        with open(target, "wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
    if expected > 0 and total != expected:
        raise IOError(f"incomplete download: got {total} of {expected} bytes")


def verify_binary(file_path, kind):
    size = os.path.getsize(file_path)
    if size < 100 * 1024:
        raise IOError(f"file too small ({size} bytes), likely an error page")
    with open(file_path, "rb") as f:
        head = f.read(4)
    if head != b"\x7fELF":
        raise IOError("not an ELF binary (magic mismatch), likely an error page")
    expected = (os.environ.get(f"SHA256_{kind.upper()}") or "").strip().lower()
    if expected:
        h = hashlib.sha256(open(file_path, "rb").read()).hexdigest()
        if h != expected:
            raise IOError(f"SHA-256 mismatch for {kind}: got {h}")
        log(f"SHA-256 verified for {kind}")


def download_with_retry(info):
    attempts_per_source = 2
    for url in info["urls"]:
        for attempt in range(1, attempts_per_source + 1):
            tmp = info["path"] + ".download"
            try:
                download_once(url, tmp)
                os.replace(tmp, info["path"])  # 原子重命名
                verify_binary(info["path"], info["kind"])
                log(f"Download {os.path.basename(info['path'])} successfully")
                return
            except Exception as e:
                host = re.sub(r"^https?://", "", url).split("/")[0]
                print(f"Download {os.path.basename(info['path'])} failed from {host} "
                      f"(attempt {attempt}/{attempts_per_source}): {e}", flush=True)
                for p in (tmp, info["path"]):
                    try:
                        os.remove(p)
                    except Exception:
                        pass
                if attempt < attempts_per_source:
                    time.sleep(2 * attempt)
    raise RuntimeError(f"all sources failed for {os.path.basename(info['path'])}")


# ==================== 子进程管理 ====================
CHILDREN = []  # (name, Popen)


def spawn_detached(argv, env_extra=None, label=""):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=env, start_new_session=True)
    CHILDREN.append((label, proc))
    return proc


def kill_by_name(name):
    # 用 [x] 括号技巧避免 pkill 匹配到自己（与 JS 版一致）
    pattern = f"[{name[0]}]{name[1:]}"
    try:
        subprocess.run(["pkill", "-f", pattern], capture_output=True)
    except Exception:
        pass


def stop_all(*_):
    always_log("\nShutting down...")
    names = [WEB_NAME, BOT_NAME]
    names.append(NPM_NAME if NEZHA_PORT else PHP_NAME)
    for n in names:
        kill_by_name(n)
    for _, proc in CHILDREN:
        try:
            proc.terminate()
        except Exception:
            pass
    time.sleep(1)
    os._exit(0)


# ==================== 下载并运行所有组件 ====================
def download_files_and_run():
    nezha_host = ""
    if NEZHA_SERVER:
        nezha_host = NEZHA_SERVER.split(":")[0].strip("[]")
    fix_system_hosts([nezha_host] if nezha_host else [])

    files = files_for_arch()
    if not files:
        log("Can't find a file for the current architecture")
        return
    for info in files:
        download_with_retry(info)

    for p in ([NPM_PATH, WEB_PATH, BOT_PATH] if NEZHA_PORT else [PHP_PATH, WEB_PATH, BOT_PATH]):
        if os.path.exists(p):
            try:
                os.chmod(p, 0o775)
                log(f"Empowerment success for {os.path.basename(p)}: 775")
            except Exception as e:
                print(f"Empowerment failed for {os.path.basename(p)}: {e}", flush=True)

    # 哪吒
    if NEZHA_SERVER and NEZHA_KEY:
        tls_ports = {"443", "8443", "2096", "2087", "2083", "2053"}
        if not NEZHA_PORT:
            port = NEZHA_SERVER.rsplit(":", 1)[-1] if ":" in NEZHA_SERVER else ""
            config_yaml = f"""
client_secret: {NEZHA_KEY}
debug: false
disable_auto_update: true
disable_command_execute: false
disable_force_update: true
disable_nat: false
disable_send_query: false
gpu: false
insecure_tls: true
ip_report_period: 1800
report_delay: 4
server: {NEZHA_SERVER}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: {'true' if port in tls_ports else 'false'}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: {UUID}"""
            with open(os.path.join(WORK_DIR, "config.yaml"), "w", encoding="utf-8") as f:
                f.write(config_yaml)
            spawn_detached([PHP_PATH, "-c", os.path.join(WORK_DIR, "config.yaml")], label=PHP_NAME)
            log(f"{PHP_NAME} is running")
            time.sleep(1)
        else:
            argv = [NPM_PATH, "-s", f"{NEZHA_SERVER}:{NEZHA_PORT}", "-p", NEZHA_KEY]
            if NEZHA_PORT in tls_ports:
                argv.append("--tls")
            argv += ["--disable-auto-update", "--report-delay", "4", "--skip-conn", "--skip-procs"]
            spawn_detached(argv, label=NPM_NAME)
            log(f"{NPM_NAME} is running")
            time.sleep(1)
    else:
        log("NEZHA variable is empty, skip running")

    # xray
    spawn_detached([WEB_PATH, "-c", CONFIG_FILE], label=WEB_NAME)
    log(f"{WEB_NAME} is running")
    time.sleep(1)

    # cloudflared
    if os.path.exists(BOT_PATH):
        edge_ips = (os.environ.get("EDGE_IPS") or "").strip().lstrip("-")
        default_edge = ("198.41.192.7:7844,198.41.192.67:7844,198.41.192.107:7844,198.41.192.167:7844,"
                        "198.41.200.13:7844,198.41.200.113:7844,198.41.200.167:7844")
        edge_args = []
        for e in (edge_ips or default_edge).split(","):
            if e.strip():
                edge_args += ["--edge", e.strip()]
        base = [BOT_PATH, "tunnel", "--edge-ip-version", "4", "--no-autoupdate", "--protocol", "http2"]
        env_extra = None
        if re.fullmatch(r"[A-Za-z0-9=]{120,250}", ARGO_AUTH or ""):
            # token 模式：令牌走 TUNNEL_TOKEN 环境变量，不进命令行
            argv = base + ["--logfile", BOOT_LOG, "--loglevel", "info"] + edge_args + ["run"]
            env_extra = {"TUNNEL_TOKEN": ARGO_AUTH}
        elif ARGO_AUTH and "TunnelSecret" in ARGO_AUTH:
            argv = base + ["--config", os.path.join(WORK_DIR, "tunnel.yml")] + edge_args + ["run"]
        else:
            argv = base + edge_args + ["--logfile", BOOT_LOG, "--loglevel", "info",
                                       "--url", f"http://localhost:{ARGO_BIND_PORT}"]
        spawn_detached(argv, env_extra=env_extra, label=BOT_NAME)
        log(f"{BOT_NAME} is running")
        time.sleep(2)

    time.sleep(5)


def argo_type():
    if not ARGO_AUTH or not ARGO_DOMAIN:
        log("ARGO_DOMAIN or ARGO_AUTH is empty, use quick tunnels")
        return
    if "TunnelSecret" in ARGO_AUTH:
        with open(os.path.join(WORK_DIR, "tunnel.json"), "w", encoding="utf-8") as f:
            f.write(ARGO_AUTH)
        try:
            tunnel_id = ARGO_AUTH.split('"')[11]
        except Exception:
            tunnel_id = ""
        tunnel_yaml = f"""tunnel: {tunnel_id}
credentials-file: {os.path.join(WORK_DIR, 'tunnel.json')}
protocol: http2

ingress:
  - hostname: {ARGO_DOMAIN}
    service: http://localhost:{ARGO_BIND_PORT}
    originRequest:
      noTLSVerify: true
  - service: http_status:404
"""
        with open(os.path.join(WORK_DIR, "tunnel.yml"), "w", encoding="utf-8") as f:
            f.write(tunnel_yaml)
    else:
        log(f"Using token connect to tunnel, please set {ARGO_BIND_PORT} in cloudflare")


# ==================== 临时隧道域名提取 ====================
def wait_for_quick_tunnel_log(timeout_s=30):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if os.path.exists(BOOT_LOG):
                content = open(BOOT_LOG, encoding="utf-8", errors="ignore").read()
                if "trycloudflare.com" in content:
                    return content
        except Exception:
            pass
        time.sleep(1)
    return ""


def extract_domains(retry=0):
    if ARGO_AUTH and ARGO_DOMAIN:
        log(f"ARGO_DOMAIN: {ARGO_DOMAIN}")
        generate_links(ARGO_DOMAIN)
        return
    content = wait_for_quick_tunnel_log()
    domains = re.findall(r"https?://([^ ]*trycloudflare\.com)/?", content)
    if domains:
        log(f"ArgoDomain: {domains[0]}")
        generate_links(domains[0])
    elif retry < 3:
        log("ArgoDomain not found, re-running bot to obtain ArgoDomain")
        try:
            os.remove(BOOT_LOG)
        except Exception:
            pass
        kill_by_name(BOT_NAME)
        time.sleep(3)
        argv = [BOT_PATH, "tunnel", "--edge-ip-version", "4", "--no-autoupdate", "--protocol", "http2",
                "--logfile", BOOT_LOG, "--loglevel", "info", "--url", f"http://localhost:{ARGO_BIND_PORT}"]
        spawn_detached(argv, label=BOT_NAME)
        log(f"{BOT_NAME} is running")
        time.sleep(6)
        extract_domains(retry + 1)
    else:
        print("Failed to obtain ArgoDomain after 3 retries", flush=True)
        try:
            tail = open(BOOT_LOG, encoding="utf-8", errors="ignore").read().splitlines()[-15:]
            print("--- cloudflared boot.log tail ---\n" + "\n".join(tail), flush=True)
        except Exception:
            pass


# ==================== ISP / 公网 IP ====================
def get_meta_info():
    for url in ("https://api.ip.sb/geoip", "http://ip-api.com/json"):
        try:
            _, body = http_request(url, timeout=3)
            data = json.loads(body)
            if data.get("country_code") and data.get("isp"):
                return re.sub(r"\s+", "_", f"{data['country_code']}-{data['isp']}")
            if data.get("status") == "success" and data.get("countryCode") and data.get("org"):
                return re.sub(r"\s+", "_", f"{data['countryCode']}-{data['org']}")
        except Exception:
            continue
    return "Unknown"


def get_server_ip():
    for url in ("http://ipv4.ip.sb",):
        try:
            _, body = http_request(url, timeout=3)
            return body.decode().strip()
        except Exception:
            pass
    try:
        out = subprocess.run(["curl", "-sm", "3", "ipv4.ip.sb"], capture_output=True, text=True)
        if out.stdout.strip():
            return out.stdout.strip()
    except Exception:
        pass
    for url in ("http://ipv6.ip.sb",):
        try:
            _, body = http_request(url, timeout=3)
            return f"[{body.decode().strip()}]"
        except Exception:
            pass
    return ""


# ==================== 生成订阅 ====================
SUB_CONTENT = None


def generate_links(argo_domain):
    global SUB_CONTENT
    isp = get_meta_info()
    node_name = f"{NAME}-{isp}" if NAME else isp
    server_ip = get_server_ip()
    time.sleep(2)

    vmess = {
        "v": "2", "ps": node_name, "add": CFIP, "port": CFPORT, "id": UUID, "aid": "0",
        "scy": "auto", "net": "ws", "type": "none", "host": argo_domain,
        "path": ws_path("vmess") + "?ed=2560", "tls": "tls", "sni": argo_domain, "alpn": "", "fp": "firefox",
    }
    from urllib.parse import quote
    sub_txt = (
        f"\nvless://{UUID}@{CFIP}:{CFPORT}?encryption=none&security=tls&sni={argo_domain}&fp=firefox"
        f"&type=ws&host={argo_domain}&path={quote(ws_path('vless') + '?ed=2560', safe='')}#{node_name}\n\n"
        f"vmess://{base64.b64encode(json.dumps(vmess).encode()).decode()}\n\n"
        f"trojan://{UUID}@{CFIP}:{CFPORT}?security=tls&sni={argo_domain}&fp=firefox"
        f"&type=ws&host={argo_domain}&path={quote(ws_path('trojan') + '?ed=2560', safe='')}#{node_name}\n"
    )

    if is_valid_port(HY2_PORT):
        fp = cert_fingerprint()
        fp_param = f"&pinSHA256={quote(fp, safe='')}" if fp else ""
        sub_txt += (f"\nhysteria2://{UUID}@{server_ip}:{HY2_PORT}/?sni=www.bing.com"
                    f"&insecure=0&alpn=h3&obfs=none{fp_param}#{node_name}")

    if is_valid_port(REALITY_PORT):
        sub_txt += (f"\nvless://{UUID}@{server_ip}:{REALITY_PORT}?encryption=none&flow=xtls-rprx-vision"
                    f"&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk={PUBLIC_KEY}"
                    f"&type=tcp&headerType=none#{node_name}")

    if is_valid_port(S5_PORT):
        s5_auth = base64.b64encode(f"{UUID[:8]}:{UUID[-12:]}".encode()).decode()
        sub_txt += f"\nsocks://{s5_auth}@{server_ip}:{S5_PORT}#{node_name}"

    sub_b64 = base64.b64encode(sub_txt.encode()).decode()
    print(f"\x1b[32m{sub_b64}\x1b[0m", flush=True)
    print("\x1b[35mLogs will be deleted in 90 seconds, you can copy the above nodes\x1b[0m", flush=True)
    with open(SUB_FILE, "w", encoding="utf-8") as f:
        f.write(sub_b64)
    with open(LIST_FILE, "w", encoding="utf-8") as f:
        f.write(sub_txt)
    log(f"{WORK_DIR}/sub.txt saved successfully")
    SUB_CONTENT = sub_b64
    always_log(f"subscription: http://{server_ip}:{HTTP_PORT}/{SUB_PATH_EFF}")


# ==================== TG 推送 / 上传 / 保活 ====================
def send_telegram():
    if not BOT_TOKEN or not CHAT_ID:
        log("TG variables is empty, Skipping push nodes to TG")
        return
    if not os.path.exists(SUB_FILE):
        log("sub.txt not found (nodes not generated), skip TG push")
        return
    try:
        message = open(SUB_FILE, encoding="utf-8").read()
        escaped = re.sub(r"([_*\[\]()~`>#+=|{}.!-])", r"\\\1", NAME)
        body = json.dumps({"chat_id": CHAT_ID,
                           "text": f"**{escaped} Node Update**\n```{message}```",
                           "parse_mode": "MarkdownV2"}).encode()
        http_request(f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage", method="POST",
                     data=body, timeout=10, headers={"Content-Type": "application/json"})
        log("Telegram message sent successfully")
    except Exception as e:
        print(f"Failed to send Telegram message: {e}", flush=True)


def delete_nodes():
    if not UPLOAD_URL or not os.path.exists(SUB_FILE):
        return
    try:
        decoded = base64.b64decode(open(SUB_FILE, encoding="utf-8").read()).decode()
        nodes = [l for l in decoded.splitlines() if re.search(r"(vless|vmess|trojan|hysteria2|socks)://", l)]
        if nodes:
            post_json(f"{UPLOAD_URL}/api/delete-nodes", {"nodes": nodes})
    except Exception:
        pass


def upload_nodes():
    if UPLOAD_URL and PROJECT_URL:
        try:
            status, _ = post_json(f"{UPLOAD_URL}/api/add-subscriptions",
                                  {"subscription": [f"{PROJECT_URL}/{SUB_PATH_EFF}"]})
            if status == 200:
                log("Subscription uploaded successfully")
        except Exception:
            pass
    elif UPLOAD_URL:
        if not os.path.exists(LIST_FILE):
            return
        nodes = [l for l in open(LIST_FILE, encoding="utf-8").read().splitlines()
                 if re.search(r"(vless|vmess|trojan|hysteria2|socks)://", l)]
        if not nodes:
            return
        try:
            status, _ = post_json(f"{UPLOAD_URL}/api/add-nodes", {"nodes": nodes})
            if status == 200:
                log("Nodes uploaded successfully")
        except Exception:
            pass


def add_visit_task():
    if not AUTO_ACCESS or not PROJECT_URL:
        log("Skipping adding automatic access task")
        return
    try:
        post_json("https://oooo.serv00.net/add-url", {"url": PROJECT_URL})
        log("automatic access task added successfully")
    except Exception as e:
        print(f"Add automatic access task failed: {e}", flush=True)


# ==================== 清理 ====================
def cleanup_old_files():
    preserve = {XKEY_FILE, CERT_FILE, KEY_FILE, PATHS_FILE}
    try:
        for name in os.listdir(WORK_DIR):
            p = os.path.join(WORK_DIR, name)
            if p in preserve:
                continue
            try:
                if os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass
    except Exception:
        pass


def clean_files_delayed():
    def _clean():
        time.sleep(90)
        targets = [CONFIG_FILE, LIST_FILE, WEB_PATH, BOT_PATH,
                   os.path.join(WORK_DIR, "tunnel.json"), os.path.join(WORK_DIR, "tunnel.yml")]
        targets.append(NPM_PATH if NEZHA_PORT else PHP_PATH)
        for p in targets:
            try:
                os.remove(p)
            except Exception:
                pass
        always_log("App is running")
        log("Thank you for using this script, enjoy!")
    threading.Thread(target=_clean, daemon=True).start()


# ==================== HTTP 服务（订阅 + 伪装首页） ====================
FAKE_INDEX_HTML = """<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Welcome!</title></head>
<body>
<h1>Welcome!</h1>
<hr>
<p>If you see this page, the web server is successfully installed and working.</p>
<p><em>Powered by WebServer</em></p>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url_path = self.path.split("?")[0]
        if url_path == f"/{SUB_PATH_EFF}":
            if SUB_CONTENT:
                body = SUB_CONTENT.encode()
            else:
                try:
                    body = open(SUB_FILE, "rb").read()
                except Exception:
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                    return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return
        if url_path == "/":
            index_html = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
            try:
                body = open(index_html, "rb").read()
            except Exception:
                body = FAKE_INDEX_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Not Found")


def start_http_server():
    global HTTP_PORT
    port = PORT
    while port <= PORT + 50:
        try:
            server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
            HTTP_PORT = port
            always_log(f"http server is running on {port}!")
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server
        except OSError:
            port += 1
    always_log(f"ERROR: all ports {PORT}-{PORT + 50} are busy")
    sys.exit(1)


# ==================== 主流程 ====================
def main():
    resolve_argo_ports()
    start_http_server()
    load_path_secrets()
    delete_nodes()
    cleanup_old_files()
    argo_type()
    if is_valid_port(REALITY_PORT):
        generate_or_load_keypair()
    if is_valid_port(HY2_PORT):
        ensure_tls_certificates()
    generate_config()
    download_files_and_run()
    extract_domains()
    send_telegram()
    upload_nodes()
    add_visit_task()


if __name__ == "__main__":
    signal.signal(signal.SIGINT, stop_all)
    signal.signal(signal.SIGTERM, stop_all)
    atexit.register(lambda: None)
    clean_files_delayed()
    try:
        main()
    except Exception as e:
        print(f"Error in main: {e}", flush=True)
    # HTTP 服务在后台线程，主线程挂起保活
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop_all()
