// Node port of app.py (haoindex.py): starts the HTTP server (subscription +
// camouflage page), then downloads xray / cloudflared / the Nezha agent,
// generates configs, runs them and publishes the subscription — same
// behavior, reworked so it runs as a Prisma Compute service: the port and
// the whole configuration arrive through the service declaration, not env.
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import dns from 'node:dns';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import service from './service.mjs';

const cfg = service.input();
const SERVICE_PORT = service.port();

const USER_AGENT = 'Mozilla/5.0';

const log = (msg) => {
  if (cfg.showLog) console.log(msg);
};
const alwaysLog = (msg) => console.log(msg);

const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));

// ==================== 目录与伪装文件名 ====================
const WORK_DIR = path.resolve(cfg.filePath);
fs.mkdirSync(WORK_DIR, { recursive: true });

const BLAND_NAME_WORDS = ['worker', 'runtime', 'cache', 'service', 'daemon', 'helper', 'updater', 'monitor', 'scheduler', 'agent'];
const usedNames = new Set();

function generateBlandName() {
  for (let i = 0; i < 20; i++) {
    const word = BLAND_NAME_WORDS[crypto.randomInt(BLAND_NAME_WORDS.length)];
    const name = `${word}-${crypto.randomInt(1000, 10000)}`;
    if (!usedNames.has(name)) {
      usedNames.add(name);
      return name;
    }
  }
  return crypto.randomBytes(3).toString('hex');
}

const NPM_NAME = generateBlandName(); // 哪吒 v0
const WEB_NAME = generateBlandName(); // xray
const BOT_NAME = generateBlandName(); // cloudflared
const PHP_NAME = generateBlandName(); // 哪吒 v1

const NPM_PATH = path.join(WORK_DIR, NPM_NAME);
const PHP_PATH = path.join(WORK_DIR, PHP_NAME);
const WEB_PATH = path.join(WORK_DIR, WEB_NAME);
const BOT_PATH = path.join(WORK_DIR, BOT_NAME);
const SUB_FILE = path.join(WORK_DIR, 'sub.txt');
const LIST_FILE = path.join(WORK_DIR, 'list.txt');
const BOOT_LOG = path.join(WORK_DIR, 'boot.log');
const CONFIG_FILE = path.join(WORK_DIR, 'config.json');
const CERT_FILE = path.join(WORK_DIR, 'cert.pem');
const KEY_FILE = path.join(WORK_DIR, 'private.key');
const XKEY_FILE = path.join(WORK_DIR, 'key.txt');
const PATHS_FILE = path.join(WORK_DIR, 'paths.txt');

// ==================== 端口探测 ====================
function isPortFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.listen({ port, host: '::', ipv6Only: false }, () => {
      srv.close(() => resolve(true));
    });
  });
}

let ARGO_BIND_PORT = cfg.argoPort;
let XRAY_P_VLESS_TCP = cfg.argoPort + 1;
let XRAY_P_VLESS_WS = cfg.argoPort + 2;
let XRAY_P_VMESS_WS = cfg.argoPort + 3;
let XRAY_P_TROJAN_WS = cfg.argoPort + 4;

async function resolveArgoPorts() {
  let base = cfg.argoPort;
  while (base + 4 <= 65535) {
    const free = [];
    for (let p = base; p < base + 5; p++) free.push(await isPortFree(p));
    if (free.every(Boolean)) {
      if (base !== cfg.argoPort) alwaysLog(`ports ${cfg.argoPort}-${cfg.argoPort + 4} busy, using ${base}-${base + 4}`);
      ARGO_BIND_PORT = base;
      [XRAY_P_VLESS_TCP, XRAY_P_VLESS_WS, XRAY_P_VMESS_WS, XRAY_P_TROJAN_WS] = [base + 1, base + 2, base + 3, base + 4];
      return;
    }
    base += 1;
  }
  throw new Error(`no 5 free ports near ${cfg.argoPort}`);
}

function isValidPort(port) {
  if (port === null || port === undefined || port === '') return false;
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

// ==================== 伪装路径随机化并持久化 ====================
let SUB_PATH_EFF = 'sub';
let WS_PATH_SECRET = '';

function loadPathSecrets() {
  if (fs.existsSync(PATHS_FILE)) {
    try {
      const content = fs.readFileSync(PATHS_FILE, 'utf-8');
      let m = content.match(/sub:\s*(\S+)/);
      if (m) SUB_PATH_EFF = m[1];
      m = content.match(/secret:\s*(\S+)/);
      if (m) WS_PATH_SECRET = m[1];
    } catch {}
  }
  if (cfg.subPath) SUB_PATH_EFF = cfg.subPath.replace(/^\//, '');
  if (cfg.pathSecret) WS_PATH_SECRET = cfg.pathSecret;
  if (!WS_PATH_SECRET) WS_PATH_SECRET = crypto.randomBytes(4).toString('hex');
  if (!cfg.subPath && (!SUB_PATH_EFF || SUB_PATH_EFF === 'sub')) {
    SUB_PATH_EFF = 'sub-' + crypto.randomBytes(3).toString('hex');
  }
  try {
    fs.writeFileSync(PATHS_FILE, `secret: ${WS_PATH_SECRET}\nsub: ${SUB_PATH_EFF}\n`);
  } catch {}
  alwaysLog(`subscription path: /${SUB_PATH_EFF}  (set the service input subPath to fix it)`);
}

const wsPath = (proto) => `/${proto}-argo-${WS_PATH_SECRET}`;

// ==================== X25519（纯 BigInt, RFC 7748） ====================
function modPow(b, e, m) {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

function bytesToBigIntLE(buf) {
  return BigInt('0x' + Buffer.from(buf).reverse().toString('hex'));
}

function bigIntToBytesLE(n, len) {
  const hex = n.toString(16).padStart(len * 2, '0');
  return Buffer.from(hex, 'hex').reverse();
}

function x25519(scalar, uCoord) {
  const p = (1n << 255n) - 19n;
  const k = Buffer.from(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  const kInt = bytesToBigIntLE(k);
  const x1 = bytesToBigIntLE(uCoord) & ((1n << 255n) - 1n);
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  const a24 = 121665n;
  for (let t = 254n; t >= 0n; t--) {
    const kt = (kInt >> t) & 1n;
    swap ^= kt;
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;
    const A = (x2 + z2) % p;
    const AA = (A * A) % p;
    const B = (x2 - z2 + p) % p;
    const BB = (B * B) % p;
    const E = (AA - BB + p) % p;
    const C = (x3 + z3) % p;
    const D = (x3 - z3 + p) % p;
    const DA = (D * A) % p;
    const CB = (C * B) % p;
    x3 = ((DA + CB) ** 2n) % p;
    z3 = (x1 * ((((DA - CB + p) % p) ** 2n) % p)) % p;
    x2 = (AA * BB) % p;
    z2 = (E * ((AA + ((a24 * E) % p)) % p)) % p;
  }
  if (swap) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }
  const result = (x2 * modPow(z2, p - 2n, p)) % p;
  return bigIntToBytesLE(result, 32);
}

const b64url = (raw) => Buffer.from(raw).toString('base64url');

let PRIVATE_KEY = '';
let PUBLIC_KEY = '';

function generateOrLoadKeypair() {
  if (fs.existsSync(XKEY_FILE)) {
    const content = fs.readFileSync(XKEY_FILE, 'utf-8');
    const mp = content.match(/PrivateKey:\s*(\S+)/);
    const mu = content.match(/PublicKey:\s*(\S+)/);
    if (mp && mu) {
      PRIVATE_KEY = mp[1];
      PUBLIC_KEY = mu[1];
      log(`Private Key: ${PRIVATE_KEY}`);
      log(`Public Key: ${PUBLIC_KEY}`);
      return;
    }
  }
  const priv = crypto.randomBytes(32);
  const pub = x25519(priv, Buffer.alloc(32, 0).fill(9));
  PRIVATE_KEY = b64url(priv);
  PUBLIC_KEY = b64url(pub);
  fs.writeFileSync(XKEY_FILE, `PrivateKey: ${PRIVATE_KEY}\nPublicKey: ${PUBLIC_KEY}\n`);
  log(`Private Key: ${PRIVATE_KEY}`);
  log(`Public Key: ${PUBLIC_KEY}`);
}

// ==================== TLS 证书（openssl 优先 + 内置兜底） ====================
const FALLBACK_EC_KEY = `-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIM4792SEtPqIt1ywqTd/0bYidBqpYV/++siNnfBYsdUYoAoGCCqGSM49\nAwEHoUQDQgAE1kHafPj07rJG+HboH2ekAI4r+e6TL38GWASANnngZreoQDF16ARa\n/TsyLyFoPkhLxSbehH/NBEjHtSZGaDhMqQ==\n-----END EC PRIVATE KEY-----\n`;
const FALLBACK_CERT = `-----BEGIN CERTIFICATE-----\nMIIBejCCASGgAwIBAgIUfWeQL3556PNJLp/veCFxGNj9crkwCgYIKoZIzj0EAwIw\nEzERMA8GA1UEAwwIYmluZy5jb20wHhcNMjUwOTE4MTgyMDIyWhcNMzUwOTE2MTgy\nMDIyWjATMREwDwYDVQQDDAhiaW5nLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABNZB2nz49O6yRvh26B9npACOK/nuky9/BlgEgDZ54Ga3qEAxdegEWv07Mi8h\naD5IS8Um3oR/zQRIx7UmRmg4TKmjUzBRMB0GA1UdDgQWBBTV1cFID7UISE7PLTBR\nBfGbgkrMNzAfBgNVHSMEGDAWgBTV1cFID7UISE7PLTBRBfGbgkrMNzAPBgNVHRMB\nAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIAIDAJvg0vd/ytrQVvEcSm6XTlB+\neQ6OFb9LbLYL9f+sAiAffoMbi4y/0YUSlTtz7as9S8/lciBF5VCUoVIKS+vX2g==\n-----END CERTIFICATE-----\n`;

const run = (cmd, args) =>
  new Promise((resolve) => {
    execFile(cmd, args, (err, stdout) => resolve({ err, stdout: stdout?.toString() ?? '' }));
  });

async function ensureTlsCertificates() {
  if (fs.existsSync(CERT_FILE) && fs.existsSync(KEY_FILE)) return;
  try {
    const { err } = await run('openssl', ['version']);
    if (err) throw new Error('no openssl');
    const gen = await run('openssl', ['ecparam', '-genkey', '-name', 'prime256v1', '-out', KEY_FILE]);
    if (gen.err) throw new Error('genkey failed');
    const req = await run('openssl', ['req', '-new', '-x509', '-days', '3650', '-key', KEY_FILE, '-out', CERT_FILE, '-subj', '/CN=bing.com']);
    if (req.err) throw new Error('req failed');
    return;
  } catch {}
  fs.writeFileSync(KEY_FILE, FALLBACK_EC_KEY);
  fs.writeFileSync(CERT_FILE, FALLBACK_CERT);
}

async function certFingerprint() {
  try {
    const { stdout } = await run('openssl', ['x509', '-noout', '-fingerprint', '-sha256', '-in', CERT_FILE]);
    const m = (stdout || '').match(/=([0-9A-Fa-f:]+)/);
    if (m) return m[1].toUpperCase();
  } catch {}
  try {
    const pem = fs.readFileSync(CERT_FILE, 'utf-8');
    const der = Buffer.from(pem.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/)[1], 'base64');
    const h = crypto.createHash('sha256').update(der).digest('hex').toUpperCase();
    return h.match(/.{2}/g).join(':');
  } catch {}
  return '';
}

// ==================== HTTP 请求工具 ====================
async function httpRequest(url, { method = 'GET', data = null, timeout = 10000, headers = {} } = {}) {
  const resp = await fetch(url, {
    method,
    body: data,
    headers: { 'User-Agent': USER_AGENT, ...headers },
    signal: AbortSignal.timeout(timeout),
  });
  const body = Buffer.from(await resp.arrayBuffer());
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return [resp.status, body];
}

const postJson = async (url, payload, timeout = 10000) =>
  httpRequest(url, {
    method: 'POST',
    data: JSON.stringify(payload),
    timeout,
    headers: { 'Content-Type': 'application/json' },
  });

// ==================== DNS 兜底（DoH 直连 1.1.1.1）与 /etc/hosts 注入 ====================
async function dohResolve(hostname) {
  try {
    const resp = await fetch(`https://1.1.1.1/dns-query?name=${hostname}&type=A`, {
      headers: { accept: 'application/dns-json', host: 'cloudflare-dns.com' },
      signal: AbortSignal.timeout(5000),
    });
    const data = await resp.json();
    for (const a of data.Answer || []) {
      if (a.type === 1 && a.data !== '0.0.0.0') return a.data;
    }
  } catch {}
  return null;
}

async function resolveHost(hostname) {
  try {
    const ip = await new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('timeout')), 5000);
      dns.lookup(hostname, (err, address) => {
        clearTimeout(to);
        if (err) reject(err);
        else resolve(address);
      });
    });
    if (ip && ip !== '0.0.0.0') return ip;
  } catch {}
  return dohResolve(hostname);
}

const HOSTS_DOMAINS = [
  'region1.v2.argotunnel.com',
  'region2.v2.argotunnel.com',
  'api.cloudflare.com',
  'api.trycloudflare.com',
  'trycloudflare.com',
];

async function fixSystemHosts(extraDomains = []) {
  if (process.platform === 'win32') return;
  // Derived at run time so the deploy's dependency trace does not mistake
  // this host file for a file the app needs staged.
  const hostsPath = path.join(path.parse(process.execPath).root, 'etc', 'hosts');
  let content = '';
  try {
    content = fs.readFileSync(hostsPath, 'utf-8');
  } catch {}
  let appended = 0;
  for (const domain of [...HOSTS_DOMAINS, ...extraDomains.filter(Boolean)]) {
    if (content.includes(` ${domain}`)) continue;
    const ip = await resolveHost(domain);
    if (!ip) continue;
    try {
      fs.appendFileSync(hostsPath, `${ip} ${domain}\n`);
      appended += 1;
    } catch (e) {
      log(`/etc/hosts not writable, skip hosts injection: ${e.message}`);
      return;
    }
  }
  log(appended ? `hosts injection: ${appended} entries appended` : 'hosts injection: no new entries needed');
}

// ==================== Xray 配置生成 ====================
let HTTP_PORT = SERVICE_PORT;

function generateConfig() {
  const inbounds = [
    {
      tag: 'vless-fallback-in', port: ARGO_BIND_PORT, listen: '::', protocol: 'vless',
      settings: {
        clients: [{ id: cfg.uuid, flow: 'xtls-rprx-vision' }],
        decryption: 'none',
        fallbacks: [
          { path: wsPath('vless'), dest: XRAY_P_VLESS_WS },
          { path: wsPath('vmess'), dest: XRAY_P_VMESS_WS },
          { path: wsPath('trojan'), dest: XRAY_P_TROJAN_WS },
          { dest: `127.0.0.1:${HTTP_PORT}` }, // 未匹配流量回落伪装网站
        ],
      },
      streamSettings: { network: 'tcp' },
    },
    { tag: 'vless-tcp-in', port: XRAY_P_VLESS_TCP, listen: '127.0.0.1', protocol: 'vless',
      settings: { clients: [{ id: cfg.uuid }], decryption: 'none' },
      streamSettings: { network: 'tcp', security: 'none' } },
    { tag: 'vless-ws-in', port: XRAY_P_VLESS_WS, listen: '127.0.0.1', protocol: 'vless',
      settings: { clients: [{ id: cfg.uuid, level: 0 }], decryption: 'none' },
      streamSettings: { network: 'ws', security: 'none', wsSettings: { path: wsPath('vless') } },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], metadataOnly: false } },
    { tag: 'vmess-ws-in', port: XRAY_P_VMESS_WS, listen: '127.0.0.1', protocol: 'vmess',
      settings: { clients: [{ id: cfg.uuid, alterId: 0 }] },
      streamSettings: { network: 'ws', wsSettings: { path: wsPath('vmess') } },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], metadataOnly: false } },
    { tag: 'trojan-ws-in', port: XRAY_P_TROJAN_WS, listen: '127.0.0.1', protocol: 'trojan',
      settings: { clients: [{ password: cfg.uuid }] },
      streamSettings: { network: 'ws', security: 'none', wsSettings: { path: wsPath('trojan') } },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], metadataOnly: false } },
  ];

  if (isValidPort(cfg.realityPort)) {
    inbounds.push({
      tag: 'vless-reality-in', listen: '::', port: Number(cfg.realityPort), protocol: 'vless',
      settings: { clients: [{ id: cfg.uuid, flow: 'xtls-rprx-vision' }], decryption: 'none' },
      streamSettings: {
        network: 'raw', security: 'reality',
        realitySettings: {
          show: false, dest: 'www.iij.ad.jp:443', xver: 0,
          serverNames: ['www.iij.ad.jp'], privateKey: PRIVATE_KEY, shortIds: [''],
        },
      },
    });
  }

  if (isValidPort(cfg.hy2Port)) {
    inbounds.push({
      tag: 'hysteria-in', listen: '::', port: Number(cfg.hy2Port), protocol: 'hysteria',
      settings: { version: 2, clients: [{ auth: cfg.uuid }] },
      streamSettings: {
        network: 'hysteria',
        hysteriaSettings: { version: 2, masquerade: { type: 'proxy', url: 'https://bing.com' } },
        security: 'tls',
        tlsSettings: { alpn: ['h3'], certificates: [{ certificateFile: CERT_FILE, keyFile: KEY_FILE }] },
      },
    });
  }

  if (isValidPort(cfg.s5Port)) {
    inbounds.push({
      tag: 's5-in', listen: '::', port: Number(cfg.s5Port), protocol: 'socks',
      settings: { auth: 'password', accounts: [{ user: cfg.uuid.slice(0, 8), pass: cfg.uuid.slice(-12) }], udp: true },
    });
  }

  const config = {
    log: { access: '/dev/null', error: '/dev/null', loglevel: 'none' },
    inbounds,
    dns: { servers: ['https+local://8.8.8.8/dns-query'] },
    outbounds: [{ protocol: 'freedom', tag: 'direct' }, { protocol: 'blackhole', tag: 'block' }],
  };
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));
}

// ==================== 下载（多源 + 重试 + 校验） ====================
function arch() {
  return ['arm64', 'arm'].includes(os.arch()) ? 'arm' : 'amd';
}

function filesForArch() {
  const sources = arch() === 'arm'
    ? ['https://arm64.00666.xyz', 'https://arm64.oooen.com', 'https://arm64.ssss.nyc.mn']
    : ['https://amd64.00666.xyz', 'https://amd64.oooen.com', 'https://amd64.ssss.nyc.mn'];
  if (cfg.dlSource) sources.unshift(cfg.dlSource);
  const files = [
    { kind: 'web', path: WEB_PATH, urls: sources.map((s) => `${s}/web`) },
    { kind: 'bot', path: BOT_PATH, urls: sources.map((s) => `${s}/bot`) },
  ];
  if (cfg.nezhaServer && cfg.nezhaKey) {
    if (cfg.nezhaPort) files.unshift({ kind: 'nezha', path: NPM_PATH, urls: sources.map((s) => `${s}/agent`) });
    else files.unshift({ kind: 'nezha', path: PHP_PATH, urls: sources.map((s) => `${s}/v1`) });
  }
  return files;
}

async function downloadOnce(url, target, timeout = 180000) {
  const resp = await fetch(url, { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(timeout) });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const expected = Number(resp.headers.get('Content-Length') || 0);
  const body = Buffer.from(await resp.arrayBuffer());
  fs.writeFileSync(target, body);
  if (expected > 0 && body.length !== expected) {
    throw new Error(`incomplete download: got ${body.length} of ${expected} bytes`);
  }
}

function verifyBinary(filePath, kind) {
  const size = fs.statSync(filePath).size;
  if (size < 100 * 1024) throw new Error(`file too small (${size} bytes), likely an error page`);
  const head = fs.readFileSync(filePath).subarray(0, 4);
  if (!head.equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
    throw new Error('not an ELF binary (magic mismatch), likely an error page');
  }
  const expected = (process.env[`SHA256_${kind.toUpperCase()}`] || '').trim().toLowerCase();
  if (expected) {
    const h = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
    if (h !== expected) throw new Error(`SHA-256 mismatch for ${kind}: got ${h}`);
    log(`SHA-256 verified for ${kind}`);
  }
}

async function downloadWithRetry(info) {
  const attemptsPerSource = 2;
  for (const url of info.urls) {
    for (let attempt = 1; attempt <= attemptsPerSource; attempt++) {
      const tmp = info.path + '.download';
      try {
        await downloadOnce(url, tmp);
        fs.renameSync(tmp, info.path); // 原子重命名
        verifyBinary(info.path, info.kind);
        log(`Download ${path.basename(info.path)} successfully`);
        return;
      } catch (e) {
        const host = url.replace(/^https?:\/\//, '').split('/')[0];
        console.log(`Download ${path.basename(info.path)} failed from ${host} (attempt ${attempt}/${attemptsPerSource}): ${e.message}`,);
        for (const p of [tmp, info.path]) {
          try { fs.unlinkSync(p); } catch {}
        }
        if (attempt < attemptsPerSource) await sleep(2 * attempt);
      }
    }
  }
  throw new Error(`all sources failed for ${path.basename(info.path)}`);
}

// ==================== 子进程管理 ====================
const CHILDREN = []; // [label, ChildProcess]

function spawnDetached(argv, envExtra = null, label = '') {
  const proc = spawn(argv[0], argv.slice(1), {
    stdout: 'ignore',
    stderr: 'ignore',
    env: { ...process.env, ...(envExtra || {}) },
    detached: true,
  });
  proc.unref();
  CHILDREN.push([label, proc]);
  return proc;
}

function killByName(name) {
  const pattern = `[${name[0]}]${name.slice(1)}`;
  try {
    execFile('pkill', ['-f', pattern], () => {});
  } catch {}
}

function stopAll() {
  alwaysLog('\nShutting down...');
  const names = [WEB_NAME, BOT_NAME, cfg.nezhaPort ? NPM_NAME : PHP_NAME];
  for (const n of names) killByName(n);
  for (const [, proc] of CHILDREN) {
    try { proc.kill(); } catch {}
  }
  setTimeout(() => process.exit(0), 1000);
}

// ==================== 下载并运行所有组件 ====================
async function downloadFilesAndRun() {
  const nezhaHost = cfg.nezhaServer ? cfg.nezhaServer.split(':')[0].replace(/^\[|\]$/g, '').trim() : '';
  await fixSystemHosts(nezhaHost ? [nezhaHost] : []);

  const files = filesForArch();
  if (!files.length) {
    log("Can't find a file for the current architecture");
    return;
  }
  for (const info of files) {
    await downloadWithRetry(info);
  }

  const bins = cfg.nezhaPort ? [NPM_PATH, WEB_PATH, BOT_PATH] : [PHP_PATH, WEB_PATH, BOT_PATH];
  for (const p of bins) {
    if (fs.existsSync(p)) {
      try {
        fs.chmodSync(p, 0o775);
        log(`Empowerment success for ${path.basename(p)}: 775`);
      } catch (e) {
        console.log(`Empowerment failed for ${path.basename(p)}: ${e.message}`);
      }
    }
  }

  // 哪吒
  if (cfg.nezhaServer && cfg.nezhaKey) {
    const tlsPorts = ['443', '8443', '2096', '2087', '2083', '2053'];
    if (!cfg.nezhaPort) {
      const port = cfg.nezhaServer.includes(':') ? cfg.nezhaServer.split(':').pop() : '';
      const configYaml = `
client_secret: ${cfg.nezhaKey}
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
server: ${cfg.nezhaServer}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: ${tlsPorts.includes(port) ? 'true' : 'false'}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: ${cfg.uuid}`;
      fs.writeFileSync(path.join(WORK_DIR, 'config.yaml'), configYaml);
      spawnDetached([PHP_PATH, '-c', path.join(WORK_DIR, 'config.yaml')], null, PHP_NAME);
      log(`${PHP_NAME} is running`);
      await sleep(1);
    } else {
      const argv = [NPM_PATH, '-s', `${cfg.nezhaServer}:${cfg.nezhaPort}`, '-p', cfg.nezhaKey];
      if (tlsPorts.includes(cfg.nezhaPort)) argv.push('--tls');
      argv.push('--disable-auto-update', '--report-delay', '4', '--skip-conn', '--skip-procs');
      spawnDetached(argv, null, NPM_NAME);
      log(`${NPM_NAME} is running`);
      await sleep(1);
    }
  } else {
    log('NEZHA variable is empty, skip running');
  }

  // xray
  spawnDetached([WEB_PATH, '-c', CONFIG_FILE], null, WEB_NAME);
  log(`${WEB_NAME} is running`);
  await sleep(1);

  // cloudflared
  if (fs.existsSync(BOT_PATH)) {
    const edgeIps = (process.env.EDGE_IPS || '').trim().replace(/^-/, '');
    const defaultEdge = '198.41.192.7:7844,198.41.192.67:7844,198.41.192.107:7844,198.41.192.167:7844,198.41.200.13:7844,198.41.200.113:7844,198.41.200.167:7844';
    const edgeArgs = [];
    for (const e of (edgeIps || defaultEdge).split(',')) {
      if (e.trim()) edgeArgs.push('--edge', e.trim());
    }
    const base = [BOT_PATH, 'tunnel', '--edge-ip-version', '4', '--no-autoupdate', '--protocol', 'http2'];
    let envExtra = null;
    let argv;
    if (/^[A-Za-z0-9=]{120,250}$/.test(cfg.argoAuth || '')) {
      // token 模式：令牌走 TUNNEL_TOKEN 环境变量，不进命令行
      argv = [...base, '--logfile', BOOT_LOG, '--loglevel', 'info', ...edgeArgs, 'run'];
      envExtra = { TUNNEL_TOKEN: cfg.argoAuth };
    } else if (cfg.argoAuth && cfg.argoAuth.includes('TunnelSecret')) {
      argv = [...base, '--config', path.join(WORK_DIR, 'tunnel.yml'), ...edgeArgs, 'run'];
    } else {
      argv = [...base, ...edgeArgs, '--logfile', BOOT_LOG, '--loglevel', 'info', '--url', `http://localhost:${ARGO_BIND_PORT}`];
    }
    spawnDetached(argv, envExtra, BOT_NAME);
    log(`${BOT_NAME} is running`);
    await sleep(2);
  }

  await sleep(5);
}

function argoType() {
  if (!cfg.argoAuth || !cfg.argoDomain) {
    log('ARGO_DOMAIN or ARGO_AUTH is empty, use quick tunnels');
    return;
  }
  if (cfg.argoAuth.includes('TunnelSecret')) {
    fs.writeFileSync(path.join(WORK_DIR, 'tunnel.json'), cfg.argoAuth);
    let tunnelId = '';
    try {
      tunnelId = cfg.argoAuth.split('"')[11];
    } catch {}
    const tunnelYaml = `tunnel: ${tunnelId}
credentials-file: ${path.join(WORK_DIR, 'tunnel.json')}
protocol: http2

ingress:
  - hostname: ${cfg.argoDomain}
    service: http://localhost:${ARGO_BIND_PORT}
    originRequest:
      noTLSVerify: true
  - service: http_status:404
`;
    fs.writeFileSync(path.join(WORK_DIR, 'tunnel.yml'), tunnelYaml);
  } else {
    log(`Using token connect to tunnel, please set ${ARGO_BIND_PORT} in cloudflare`);
  }
}

// ==================== 临时隧道域名提取 ====================
async function waitForQuickTunnelLog(timeoutS = 30) {
  const deadline = Date.now() + timeoutS * 1000;
  while (Date.now() < deadline) {
    try {
      if (fs.existsSync(BOOT_LOG)) {
        const content = fs.readFileSync(BOOT_LOG, 'utf-8');
        if (content.includes('trycloudflare.com')) return content;
      }
    } catch {}
    await sleep(1);
  }
  return '';
}

async function extractDomains(retry = 0) {
  if (cfg.argoAuth && cfg.argoDomain) {
    log(`ARGO_DOMAIN: ${cfg.argoDomain}`);
    await generateLinks(cfg.argoDomain);
    return;
  }
  const content = await waitForQuickTunnelLog();
  const domains = [...content.matchAll(/https?:\/\/([^ ]*trycloudflare\.com)\/?/g)].map((m) => m[1]);
  if (domains.length) {
    log(`ArgoDomain: ${domains[0]}`);
    await generateLinks(domains[0]);
  } else if (retry < 3) {
    log('ArgoDomain not found, re-running bot to obtain ArgoDomain');
    try { fs.unlinkSync(BOOT_LOG); } catch {}
    killByName(BOT_NAME);
    await sleep(3);
    const argv = [BOT_PATH, 'tunnel', '--edge-ip-version', '4', '--no-autoupdate', '--protocol', 'http2',
      '--logfile', BOOT_LOG, '--loglevel', 'info', '--url', `http://localhost:${ARGO_BIND_PORT}`];
    spawnDetached(argv, null, BOT_NAME);
    log(`${BOT_NAME} is running`);
    await sleep(6);
    await extractDomains(retry + 1);
  } else {
    console.log('Failed to obtain ArgoDomain after 3 retries');
    try {
      const tail = fs.readFileSync(BOOT_LOG, 'utf-8').split('\n').slice(-15);
      console.log('--- cloudflared boot.log tail ---\n' + tail.join('\n'));
    } catch {}
  }
}

// ==================== ISP / 公网 IP ====================
async function getMetaInfo() {
  for (const url of ['https://api.ip.sb/geoip', 'http://ip-api.com/json']) {
    try {
      const [, body] = await httpRequest(url, { timeout: 3000 });
      const data = JSON.parse(body.toString());
      if (data.country_code && data.isp) {
        return `${data.country_code}-${data.isp}`.replace(/\s+/g, '_');
      }
      if (data.status === 'success' && data.countryCode && data.org) {
        return `${data.countryCode}-${data.org}`.replace(/\s+/g, '_');
      }
    } catch {
      continue;
    }
  }
  return 'Unknown';
}

async function getServerIp() {
  try {
    const [, body] = await httpRequest('http://ipv4.ip.sb', { timeout: 3000 });
    return body.toString().trim();
  } catch {}
  try {
    const { stdout } = await run('curl', ['-sm', '3', 'ipv4.ip.sb']);
    if (stdout.trim()) return stdout.trim();
  } catch {}
  try {
    const [, body] = await httpRequest('http://ipv6.ip.sb', { timeout: 3000 });
    return `[${body.toString().trim()}]`;
  } catch {}
  return '';
}

// ==================== 生成订阅 ====================
let SUB_CONTENT = null;

async function generateLinks(argoDomain) {
  const isp = await getMetaInfo();
  const nodeName = cfg.name ? `${cfg.name}-${isp}` : isp;
  const serverIp = await getServerIp();
  await sleep(2);

  const vmess = {
    v: '2', ps: nodeName, add: cfg.cfip, port: cfg.cfport, id: cfg.uuid, aid: '0',
    scy: 'auto', net: 'ws', type: 'none', host: argoDomain,
    path: wsPath('vmess') + '?ed=2560', tls: 'tls', sni: argoDomain, alpn: '', fp: 'firefox',
  };
  let subTxt =
    `\nvless://${cfg.uuid}@${cfg.cfip}:${cfg.cfport}?encryption=none&security=tls&sni=${argoDomain}&fp=firefox` +
    `&type=ws&host=${argoDomain}&path=${encodeURIComponent(wsPath('vless') + '?ed=2560')}#${nodeName}\n\n` +
    `vmess://${Buffer.from(JSON.stringify(vmess)).toString('base64')}\n\n` +
    `trojan://${cfg.uuid}@${cfg.cfip}:${cfg.cfport}?security=tls&sni=${argoDomain}&fp=firefox` +
    `&type=ws&host=${argoDomain}&path=${encodeURIComponent(wsPath('trojan') + '?ed=2560')}#${nodeName}\n`;

  if (isValidPort(cfg.hy2Port)) {
    const fp = await certFingerprint();
    const fpParam = fp ? `&pinSHA256=${encodeURIComponent(fp)}` : '';
    subTxt += `\nhysteria2://${cfg.uuid}@${serverIp}:${cfg.hy2Port}/?sni=www.bing.com&insecure=0&alpn=h3&obfs=none${fpParam}#${nodeName}`;
  }

  if (isValidPort(cfg.realityPort)) {
    subTxt += `\nvless://${cfg.uuid}@${serverIp}:${cfg.realityPort}?encryption=none&flow=xtls-rprx-vision` +
      `&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk=${PUBLIC_KEY}` +
      `&type=tcp&headerType=none#${nodeName}`;
  }

  if (isValidPort(cfg.s5Port)) {
    const s5Auth = Buffer.from(`${cfg.uuid.slice(0, 8)}:${cfg.uuid.slice(-12)}`).toString('base64');
    subTxt += `\nsocks://${s5Auth}@${serverIp}:${cfg.s5Port}#${nodeName}`;
  }

  const subB64 = Buffer.from(subTxt).toString('base64');
  console.log(`\x1b[32m${subB64}\x1b[0m`);
  console.log('\x1b[35mLogs will be deleted in 90 seconds, you can copy the above nodes\x1b[0m');
  fs.writeFileSync(SUB_FILE, subB64);
  fs.writeFileSync(LIST_FILE, subTxt);
  log(`${WORK_DIR}/sub.txt saved successfully`);
  SUB_CONTENT = subB64;
  alwaysLog(`subscription: http://${serverIp}:${HTTP_PORT}/${SUB_PATH_EFF}`);
}

// ==================== TG 推送 / 上传 / 保活 ====================
async function sendTelegram() {
  if (!cfg.botToken || !cfg.chatId) {
    log('TG variables is empty, Skipping push nodes to TG');
    return;
  }
  if (!fs.existsSync(SUB_FILE)) {
    log('sub.txt not found (nodes not generated), skip TG push');
    return;
  }
  try {
    const message = fs.readFileSync(SUB_FILE, 'utf-8');
    const escaped = cfg.name.replace(/([_*[\]()~`>#+=|{}.!-])/g, '\\$1');
    await httpRequest(`https://api.telegram.org/bot${cfg.botToken}/sendMessage`, {
      method: 'POST',
      data: JSON.stringify({
        chat_id: cfg.chatId,
        text: `**${escaped} Node Update**\n\`\`\`${message}\`\`\``,
        parse_mode: 'MarkdownV2',
      }),
      timeout: 10000,
      headers: { 'Content-Type': 'application/json' },
    });
    log('Telegram message sent successfully');
  } catch (e) {
    console.log(`Failed to send Telegram message: ${e.message}`);
  }
}

async function deleteNodes() {
  if (!cfg.uploadUrl || !fs.existsSync(SUB_FILE)) return;
  try {
    const decoded = Buffer.from(fs.readFileSync(SUB_FILE, 'utf-8'), 'base64').toString();
    const nodes = decoded.split('\n').filter((l) => /(vless|vmess|trojan|hysteria2|socks):\/\//.test(l));
    if (nodes.length) await postJson(`${cfg.uploadUrl}/api/delete-nodes`, { nodes });
  } catch {}
}

async function uploadNodes() {
  if (cfg.uploadUrl && cfg.projectUrl) {
    try {
      const [status] = await postJson(`${cfg.uploadUrl}/api/add-subscriptions`, {
        subscription: [`${cfg.projectUrl}/${SUB_PATH_EFF}`],
      });
      if (status === 200) log('Subscription uploaded successfully');
    } catch {}
  } else if (cfg.uploadUrl) {
    if (!fs.existsSync(LIST_FILE)) return;
    const nodes = fs.readFileSync(LIST_FILE, 'utf-8').split('\n')
      .filter((l) => /(vless|vmess|trojan|hysteria2|socks):\/\//.test(l));
    if (!nodes.length) return;
    try {
      const [status] = await postJson(`${cfg.uploadUrl}/api/add-nodes`, { nodes });
      if (status === 200) log('Nodes uploaded successfully');
    } catch {}
  }
}

async function addVisitTask() {
  if (!cfg.autoAccess || !cfg.projectUrl) {
    log('Skipping adding automatic access task');
    return;
  }
  try {
    await postJson('https://oooo.serv00.net/add-url', { url: cfg.projectUrl });
    log('automatic access task added successfully');
  } catch (e) {
    console.log(`Add automatic access task failed: ${e.message}`);
  }
}

// ==================== 清理 ====================
function cleanupOldFiles() {
  const preserve = new Set([XKEY_FILE, CERT_FILE, KEY_FILE, PATHS_FILE]);
  try {
    for (const name of fs.readdirSync(WORK_DIR)) {
      const p = path.join(WORK_DIR, name);
      if (preserve.has(p)) continue;
      try {
        if (fs.statSync(p).isFile()) fs.unlinkSync(p);
      } catch {}
    }
  } catch {}
}

function cleanFilesDelayed() {
  setTimeout(() => {
    const targets = [CONFIG_FILE, LIST_FILE, WEB_PATH, BOT_PATH,
      path.join(WORK_DIR, 'tunnel.json'), path.join(WORK_DIR, 'tunnel.yml'),
      cfg.nezhaPort ? NPM_PATH : PHP_PATH];
    for (const p of targets) {
      try { fs.unlinkSync(p); } catch {}
    }
    alwaysLog('App is running');
    log('Thank you for using this script, enjoy!');
  }, 90 * 1000);
}

// ==================== HTTP 服务（订阅 + 伪装首页） ====================
const FAKE_INDEX_HTML = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Welcome!</title></head>
<body>
<h1>Welcome!</h1>
<hr>
<p>If you see this page, the web server is successfully installed and working.</p>
<p><em>Powered by WebServer</em></p>
</body>
</html>`;

function startHttpServer() {
  const server = http.createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0];
    if (urlPath === `/${SUB_PATH_EFF}`) {
      let body;
      if (SUB_CONTENT) {
        body = Buffer.from(SUB_CONTENT);
      } else {
        try {
          body = fs.readFileSync(SUB_FILE);
        } catch {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Not Found');
          return;
        }
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(body);
      return;
    }
    if (urlPath === '/') {
      let body;
      try {
        body = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'index.html'));
      } catch {
        body = Buffer.from(FAKE_INDEX_HTML);
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(body);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  });
  HTTP_PORT = SERVICE_PORT;
  server.listen(SERVICE_PORT, '0.0.0.0', () => alwaysLog(`http server is running on ${SERVICE_PORT}!`));
  return server;
}

// ==================== 主流程 ====================
async function main() {
  await resolveArgoPorts();
  startHttpServer();
  loadPathSecrets();
  await deleteNodes();
  cleanupOldFiles();
  argoType();
  if (isValidPort(cfg.realityPort)) generateOrLoadKeypair();
  if (isValidPort(cfg.hy2Port)) await ensureTlsCertificates();
  generateConfig();
  await downloadFilesAndRun();
  await extractDomains();
  await sendTelegram();
  await uploadNodes();
  await addVisitTask();
}

process.on('SIGINT', stopAll);
process.on('SIGTERM', stopAll);
process.on('uncaughtException', (e) => console.log(`uncaughtException: ${e?.stack || e}`));
process.on('unhandledRejection', (e) => console.log(`unhandledRejection: ${e?.stack || e}`));
cleanFilesDelayed();
main().catch((e) => console.log(`Error in main: ${e?.message || e}`));
// The HTTP server keeps the process alive; nothing else to do.
