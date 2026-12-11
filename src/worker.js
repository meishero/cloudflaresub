// Cloudflare Worker: KV 固定订阅链接 + /admin 面板登录
// Requires:
// - KV namespace binding: SUB_STORE
// - Secret/Variable: PASSWORD（/admin 登录密码，同时作为 Cookie 签名密钥）
// Optional:
// - Secret/Variable: SUB_ACCESS_TOKEN（订阅链接 token，未设置则由 PASSWORD 派生）

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'content-type',
    },
  });
}

function text(body, status = 200, contentType = 'text/plain; charset=utf-8') {
  return new Response(body, {
    status,
    headers: {
      'content-type': contentType,
      'access-control-allow-origin': '*',
    },
  });
}

function b64EncodeUtf8(str) {
  return btoa(unescape(encodeURIComponent(str)));
}

function b64DecodeUtf8(str) {
  return decodeURIComponent(escape(atob(str)));
}

function escapeYaml(str = '') {
  return String(str)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, ' ');
}

const MAX_LIST_BYTES = 2 * 1024 * 1024;
const LIST_FETCH_TIMEOUT_MS = 10000;
const LIST_CACHE_TTL_MS = 5 * 60 * 1000;
const addressListCache = new Map();

// 优选输入框里以 $$ 开头的行 = 外部订阅地址，拉回来的节点会并入最终输出
// 例：$$https://58807.cc.cd/sub?uuid=...&type=ws
const EXTERNAL_SUB_PREFIX = '$$';
const externalSubCache = new Map();

// 固定配置：KV 中保存“原始输入”，订阅链接固定为 /sub/<PROFILE_ID>
const CONFIG_KEY = 'config:default';
const PROFILE_ID = 'default';

// ---------------------------------------------------------------------------
// 访问控制：/admin 输入 PASSWORD 登录（Cookie 签名），其余路径伪装成 nginx
// ---------------------------------------------------------------------------
const PANEL_PATH = '/admin';
const LOGIN_PATH = '/admin/login';
const LOGOUT_PATH = '/admin/logout';
const AUTH_COOKIE = 'cf_panel_auth';
const AUTH_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function getAccessPassword(env) {
  return String(env.PASSWORD || '').trim();
}

function safeEqual(a, b) {
  const x = String(a);
  const y = String(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i += 1) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

async function hmacHex(secret, message) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return Array.from(new Uint8Array(signature))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

function readCookie(request, name) {
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return '';
}

// 登录凭证 = 过期时间戳 + 用 PASSWORD 签名的 HMAC，无需 KV 存会话
async function createAuthCookieValue(env) {
  const password = getAccessPassword(env);
  const expiresAt = Date.now() + AUTH_TTL_MS;
  const signature = await hmacHex(password, `panel:${expiresAt}`);
  return `${expiresAt}.${signature}`;
}

async function isAuthed(request, env) {
  const password = getAccessPassword(env);
  // 没配 PASSWORD 时不保护（仅用于本地调试，部署务必设置）
  if (!password) return true;

  const raw = readCookie(request, AUTH_COOKIE);
  if (!raw) return false;
  const [expiresRaw, signature] = raw.split('.');
  const expiresAt = Number(expiresRaw);
  if (!expiresAt || !signature || expiresAt < Date.now()) return false;

  const expected = await hmacHex(password, `panel:${expiresAt}`);
  return safeEqual(signature, expected);
}

function authCookieHeader(value, maxAgeSeconds) {
  return [
    `${AUTH_COOKIE}=${value}`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ].join('; ');
}

// 订阅链接用的 token：优先 SUB_ACCESS_TOKEN，没配就用 PASSWORD 派生一个
async function getSubToken(env) {
  const token = String(env.SUB_ACCESS_TOKEN || '').trim();
  if (token) return token;
  const password = getAccessPassword(env);
  if (!password) return '';
  return (await hmacHex(password, 'sub-token-v1')).slice(0, 32);
}

function escapeHtml(value = '') {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// 未命中密码路径时返回的伪装页，模仿 nginx 默认欢迎页
const NGINX_FAKE_PAGE = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`;

function nginxFakeResponse() {
  return new Response(NGINX_FAKE_PAGE, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

// 面板用到的静态资源白名单（路径已去掉 /admin 前缀），其余路径不转发给 ASSETS
const STATIC_ASSETS = new Set(['/app.js', '/styles.css', '/favicon.ico']);

function isStaticAsset(rest) {
  return STATIC_ASSETS.has(rest) || rest.startsWith('/icons/');
}

// 登录页：输入 PASSWORD 才能进入面板
function renderLoginPage(errorMessage = '') {
  const errorBlock = errorMessage
    ? `<p class="error">${escapeHtml(errorMessage)}</p>`
    : '';
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<title>Authentication Required</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background: #f5f6f8;
    color: #1f2328;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  @media (prefers-color-scheme: dark) {
    body { background: #17191c; color: #e6e8eb; }
    .card { background: #1f2225; border-color: #2c3034; }
    input { background: #17191c; border-color: #34393e; color: #e6e8eb; }
    .hint { color: #8b939c; }
  }
  .card {
    width: 100%;
    max-width: 340px;
    margin: 24px;
    padding: 28px 26px;
    background: #fff;
    border: 1px solid #e3e6ea;
    border-radius: 12px;
    box-shadow: 0 8px 24px rgba(15, 23, 42, 0.08);
  }
  h1 { margin: 0 0 6px; font-size: 18px; font-weight: 600; }
  .hint { margin: 0 0 20px; font-size: 13px; color: #6b7280; }
  label { display: block; font-size: 12px; margin-bottom: 6px; opacity: 0.75; }
  input {
    width: 100%;
    padding: 10px 12px;
    font-size: 15px;
    border: 1px solid #d5d9de;
    border-radius: 8px;
    outline: none;
    background: #fff;
  }
  input:focus { border-color: #3b82f6; box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.15); }
  button {
    width: 100%;
    margin-top: 16px;
    padding: 10px 12px;
    font-size: 15px;
    font-weight: 500;
    color: #fff;
    background: #2563eb;
    border: 0;
    border-radius: 8px;
    cursor: pointer;
  }
  button:hover { background: #1d4ed8; }
  .error {
    margin: 0 0 14px;
    padding: 9px 12px;
    font-size: 13px;
    color: #b42318;
    background: #fef3f2;
    border: 1px solid #fecdca;
    border-radius: 8px;
  }
</style>
</head>
<body>
  <form class="card" method="post" action="${LOGIN_PATH}">
    <h1>Restricted Area</h1>
    <p class="hint">请输入访问密码以继续</p>
    ${errorBlock}
    <label for="password">密码</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus required />
    <button type="submit">进入</button>
  </form>
</body>
</html>
`;
  return new Response(html, {
    status: errorMessage ? 401 : 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-robots-tag': 'noindex, nofollow',
    },
  });
}

// 面板页面：在 <head> 注入 <base>，让页面里的相对路径都落在 /admin/ 下
async function renderPanel(request, env) {
  const assetUrl = new URL('/index.html', request.url);
  let response;
  try {
    response = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: 'GET' }));
  } catch {
    return nginxFakeResponse();
  }
  if (!response.ok) return nginxFakeResponse();

  const logout = `<style>
#cfLogout{position:fixed;right:16px;bottom:16px;z-index:9999;padding:8px 14px;font-size:13px;
border-radius:8px;border:1px solid rgba(127,127,127,.35);background:rgba(127,127,127,.12);
color:inherit;text-decoration:none;backdrop-filter:blur(6px);}
#cfLogout:hover{background:rgba(127,127,127,.22);}
</style>
<a id="cfLogout" href="${LOGOUT_PATH}">退出登录</a>`;

  const html = (await response.text())
    .replace(/<head>/i, `<head>\n    <base href="${PANEL_PATH}/" />`)
    .replace(/<\/body>/i, `${logout}\n</body>`);

  return new Response(html, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

// 登录处理：校验表单里的密码，成功写 Cookie 并跳回 /admin
async function handleLogin(request, env) {
  const password = getAccessPassword(env);
  if (!password) return new Response(null, { status: 302, headers: { location: `${PANEL_PATH}/` } });

  let submitted = '';
  try {
    const form = await request.formData();
    submitted = String(form.get('password') || '');
  } catch {
    submitted = '';
  }

  if (!safeEqual(submitted, password)) {
    // 轻微延迟，降低暴力破解效率
    await new Promise((resolve) => setTimeout(resolve, 400));
    return renderLoginPage('密码错误，请重试。');
  }

  const cookie = await createAuthCookieValue(env);
  return new Response(null, {
    status: 303,
    headers: {
      location: `${PANEL_PATH}/`,
      'set-cookie': authCookieHeader(cookie, Math.floor(AUTH_TTL_MS / 1000)),
      'cache-control': 'no-store',
    },
  });
}

function handleLogout() {
  return new Response(null, {
    status: 303,
    headers: {
      location: `${PANEL_PATH}/`,
      'set-cookie': authCookieHeader('', 0),
      'cache-control': 'no-store',
    },
  });
}

function isHttpUrl(value) {
  try {
    const parsed = new URL(String(value).trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

// GitHub blob 链接转成 raw 直链，其他链接原样返回
function normalizeListUrl(value) {
  const raw = String(value || '').trim();
  try {
    const parsed = new URL(raw);
    if (parsed.hostname === 'github.com' && parsed.pathname.includes('/blob/')) {
      parsed.hostname = 'raw.githubusercontent.com';
      parsed.pathname = parsed.pathname.replace('/blob/', '/');
      return parsed.toString();
    }
  } catch {}
  return raw;
}

function cleanAddressLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !/^[#;]/.test(line) && !/^\/\//.test(line));
}

async function fetchAddressList(rawUrl, forceRefresh = false) {
  const url = normalizeListUrl(rawUrl);
  if (!forceRefresh) {
    const cached = addressListCache.get(url);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.lines;
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), LIST_FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      redirect: 'follow',
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = await response.text();
    if (body.length > MAX_LIST_BYTES) throw new Error('列表内容超过 2MB，已拒绝展开');
    const lines = cleanAddressLines(body);
    if (!lines.length) throw new Error('列表中没有可用地址');
    addressListCache.set(url, { lines, expiresAt: Date.now() + LIST_CACHE_TTL_MS });
    return lines;
  } finally {
    clearTimeout(timer);
  }
}

function parseEndpointLine(line) {
  const [raw, remark = ''] = String(line).split('#');
  const value = raw.trim();
  if (!value) return null;
  const match = value.match(/^(.*?)(?::(\d+))?$/);
  const server = match?.[1] || value;
  if (!server) return null;
  return {
    server,
    port: match?.[2] ? Number(match[2]) : undefined,
    remark: remark.trim(),
  };
}

// 把节点对象拼成 58807 这类“参数式订阅”需要的 query（不含 server/port）
function buildSubQueryFromNode(node) {
  if (!node) return '';
  const params = new URLSearchParams();
  if (node.uuid) params.set('uuid', node.uuid);
  if (node.alpn) params.set('alpn', node.alpn);
  if (node.encryption) params.set('encryption', node.encryption);
  if (node.fp) params.set('fp', node.fp);
  if (node.host) params.set('host', node.host);
  if (node.path) params.set('path', node.path);
  if (node.tls) params.set('security', 'tls');
  if (node.sni) params.set('sni', node.sni);
  if (node.network) params.set('type', node.network);
  if (node.flow) params.set('flow', node.flow);
  return params.toString();
}

// $$ 行末尾是 ? 或 & 时，用节点链接框里的第一个节点自动补齐参数
function resolveExternalSubUrl(rawUrl, baseNodes) {
  const url = String(rawUrl || '').trim();
  if (!/[?&]$/.test(url)) return url;
  const node = (baseNodes || []).find((n) => n.type === 'vless') || (baseNodes || [])[0];
  if (!node) return url;
  return url + buildSubQueryFromNode(node);
}

async function fetchExternalNodes(urls, options = {}) {
  const nodes = [];
  const warnings = [];

  for (const rawUrl of urls) {
    const url = normalizeListUrl(rawUrl);
    let body = null;

    if (!options.forceRefresh) {
      const cached = externalSubCache.get(url);
      if (cached && cached.expiresAt > Date.now()) body = cached.body;
    }

    if (body == null) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), LIST_FETCH_TIMEOUT_MS);
      try {
        const response = await fetch(url, { signal: controller.signal, redirect: 'follow' });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        body = await response.text();
        if (body.length > MAX_LIST_BYTES) throw new Error('订阅内容超过 2MB，已拒绝展开');
        externalSubCache.set(url, { body, expiresAt: Date.now() + LIST_CACHE_TTL_MS });
      } catch (error) {
        warnings.push(`外部订阅拉取失败 ${url}：${error.message}`);
        continue;
      } finally {
        clearTimeout(timer);
      }
    }

    const parsed = parseRawLinks(body);
    if (!parsed.length) {
      warnings.push(`外部订阅里没有解析到节点 ${url}`);
      continue;
    }
    nodes.push(...parsed);
  }

  return { nodes, warnings };
}

// 同一节点可能同时来自模板展开和外部订阅，按 协议+凭据+地址+端口 去重
function dedupeNodes(nodes) {
  const seen = new Set();
  const output = [];
  for (const node of nodes) {
    const key = [
      node.type,
      node.uuid || node.password || '',
      node.server,
      node.port,
      node.network || '',
    ].join('|');
    if (seen.has(key)) continue;
    seen.add(key);
    output.push(node);
  }
  return output;
}

async function parsePreferredEndpoints(input, options = {}) {
  const lines = String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const expandedLines = [];
  const externalSubs = [];
  const warnings = [];

  for (const line of lines) {
    // 整行注释跳过（注意：# 后面跟备注是合法地址，只有 # 在行首才是注释）
    if (/^[#;]/.test(line) || /^\/\//.test(line)) continue;

    // $$ 开头 = 外部订阅，拉回来的节点并入输出，不参与优选展开
    if (line.startsWith(EXTERNAL_SUB_PREFIX)) {
      const rawUrl = line.slice(EXTERNAL_SUB_PREFIX.length).trim();
      if (!rawUrl) {
        warnings.push('外部订阅地址为空，已跳过');
        continue;
      }
      const resolved = resolveExternalSubUrl(rawUrl, options.baseNodes);
      if (!isHttpUrl(resolved)) {
        warnings.push(`外部订阅地址无效：${rawUrl}`);
        continue;
      }
      externalSubs.push(resolved);
      continue;
    }

    if (isHttpUrl(line)) {
      try {
        expandedLines.push(...(await fetchAddressList(line, options.forceRefresh)));
      } catch (error) {
        warnings.push(`列表拉取失败 ${line}：${error.message}`);
      }
      continue;
    }

    expandedLines.push(line);
  }

  const endpoints = [];
  const seen = new Set();
  for (const line of expandedLines) {
    const endpoint = parseEndpointLine(line);
    if (!endpoint) continue;
    // 同一 IP:端口 只保留第一条，避免列表重复导致节点数翻倍
    const key = `${endpoint.server}:${endpoint.port || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    endpoints.push(endpoint);
  }

  return { endpoints, warnings, externalSubs };
}

// 兼容改动前生成的旧短链：那时 URL 被当成了一个普通 server 写进 KV
function recoverBaseNodes(nodes) {
  const seen = new Set();
  const result = [];

  for (const node of nodes) {
    const isLegacy = isHttpUrl(node.server);
    const clone = { ...node };
    if (isLegacy) {
      // 原来的 server 被 URL 覆盖了，只能从保留下来的 Host/SNI 还原
      clone.server = String(node.host || node.sni || node.server || '').trim();
      // 去掉旧节点名末尾的 " | 1" 之类序号
      clone.name = String(node.name || '').replace(/\s*\|\s*\d+$/, '');
    }
    if (!clone.server) continue;

    const key = `${clone.type}:${clone.uuid || clone.password || ''}:${clone.server}:${clone.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(clone);
  }

  return result;
}

async function repairLegacyRecord(record, options = {}) {
  const nodes = Array.isArray(record?.nodes) ? record.nodes : [];
  const legacyNode = nodes.find((node) => isHttpUrl(node.server));
  if (!legacyNode) return record;

  try {
    const { endpoints } = await parsePreferredEndpoints(legacyNode.server, options);
    if (!endpoints.length) return record;
    const baseNodes = recoverBaseNodes(nodes);
    if (!baseNodes.length) return record;
    return {
      ...record,
      nodes: buildNodes(baseNodes, endpoints, record.options || {}),
    };
  } catch {
    // 拉取失败时保持原样，至少旧订阅还能用原来的单节点
    return record;
  }
}

function parseVmess(link) {
  const raw = link.slice('vmess://'.length).trim();
  const obj = JSON.parse(b64DecodeUtf8(raw));
  return {
    type: 'vmess',
    name: obj.ps || 'vmess',
    server: obj.add,
    port: Number(obj.port || 443),
    uuid: obj.id,
    cipher: obj.scy || 'auto',
    network: obj.net || 'ws',
    tls: obj.tls === 'tls',
    host: obj.host || '',
    path: obj.path || '/',
    sni: obj.sni || obj.host || '',
    alpn: obj.alpn || '',
    fp: obj.fp || '',
  };
}

// xhttp 的 extra 参数是 URL 编码的 JSON，里面还有 xmux（连接复用）设置
function parseExtraJson(raw) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function parseUrlLike(link, type) {
  const u = new URL(link);
  const extraRaw = u.searchParams.get('extra') || '';
  const extraJson = parseExtraJson(extraRaw);

  // mode / xPaddingBytes 可能写在独立参数里，也可能只在 extra JSON 里
  const mode =
    u.searchParams.get('mode') || (extraJson?.mode ? String(extraJson.mode) : '');
  const xPaddingBytes =
    u.searchParams.get('x_padding_bytes') ||
    u.searchParams.get('xPaddingBytes') ||
    (extraJson?.xPaddingBytes ? String(extraJson.xPaddingBytes) : '');

  return {
    type,
    name: decodeURIComponent(u.hash.replace(/^#/, '')) || type,
    server: u.hostname,
    port: Number(u.port || 443),
    password: type === 'trojan' ? decodeURIComponent(u.username) : undefined,
    uuid: type === 'vless' ? decodeURIComponent(u.username) : undefined,
    network: u.searchParams.get('type') || 'tcp',
    tls: (u.searchParams.get('security') || '').toLowerCase() === 'tls',
    host: u.searchParams.get('host') || u.searchParams.get('sni') || '',
    path: u.searchParams.get('path') || '/',
    sni: u.searchParams.get('sni') || u.searchParams.get('host') || '',
    fp: u.searchParams.get('fp') || '',
    alpn: u.searchParams.get('alpn') || '',
    flow: u.searchParams.get('flow') || '',
    encryption: u.searchParams.get('encryption') || '',
    mode,
    extraRaw,
    xhttpExtra: extraJson,
    xPaddingBytes,
  };
}

function parseRawLinks(input) {
  const lines = String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const result = [];
  for (const line of lines) {
    if (line.startsWith('vmess://')) {
      result.push(parseVmess(line));
      continue;
    }
    if (line.startsWith('vless://')) {
      result.push(parseUrlLike(line, 'vless'));
      continue;
    }
    if (line.startsWith('trojan://')) {
      result.push(parseUrlLike(line, 'trojan'));
      continue;
    }
    try {
      const decoded = b64DecodeUtf8(line);
      if (/^(vmess|vless|trojan):\/\//m.test(decoded)) {
        result.push(...parseRawLinks(decoded));
      }
    } catch {}
  }
  return result;
}

function buildNodes(baseNodes, preferredEndpoints, options = {}) {
  const output = [];
  const prefix = (options.namePrefix || '').trim();
  let counter = 0;
  for (const node of baseNodes) {
    for (const ep of preferredEndpoints) {
      counter += 1;
      const nameParts = [];
      if (node.name) nameParts.push(node.name);
      if (prefix) nameParts.push(prefix);
      if (ep.remark) nameParts.push(ep.remark);
      else nameParts.push(String(counter));
      output.push({
        ...node,
        name: nameParts.join(' | '),
        server: ep.server,
        port: ep.port || node.port,
        host: options.keepOriginalHost ? node.host : '',
        sni: options.keepOriginalHost ? node.sni : '',
      });
    }
  }
  return output;
}

function encodeVmess(node) {
  const obj = {
    v: '2',
    ps: node.name,
    add: node.server,
    port: String(node.port),
    id: node.uuid,
    aid: '0',
    scy: node.cipher || 'auto',
    net: node.network || 'ws',
    type: 'none',
    host: node.host || '',
    path: node.path || '/',
    tls: node.tls ? 'tls' : '',
    sni: node.sni || '',
    alpn: node.alpn || '',
    fp: node.fp || '',
  };
  return 'vmess://' + b64EncodeUtf8(JSON.stringify(obj));
}

function encodeVless(node) {
  const url = new URL(`vless://${encodeURIComponent(node.uuid)}@${node.server}:${node.port}`);
  url.searchParams.set('type', node.network || 'ws');
  if (node.tls) url.searchParams.set('security', 'tls');
  if (node.host) url.searchParams.set('host', node.host);
  if (node.sni) url.searchParams.set('sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  if (node.alpn) url.searchParams.set('alpn', node.alpn);
  if (node.fp) url.searchParams.set('fp', node.fp);
  if (node.flow) url.searchParams.set('flow', node.flow);
  if (node.encryption) url.searchParams.set('encryption', node.encryption);
  // xhttp 专属参数：少写 mode / extra / x_padding_bytes 客户端行为会变
  if (node.network === 'xhttp') {
    if (node.mode) url.searchParams.set('mode', node.mode);
    if (node.xPaddingBytes) url.searchParams.set('x_padding_bytes', node.xPaddingBytes);
    if (node.extraRaw) url.searchParams.set('extra', node.extraRaw);
  }
  url.hash = node.name;
  return url.toString();
}

function encodeTrojan(node) {
  const url = new URL(`trojan://${encodeURIComponent(node.password)}@${node.server}:${node.port}`);
  if (node.network) url.searchParams.set('type', node.network);
  if (node.tls) url.searchParams.set('security', 'tls');
  if (node.host) url.searchParams.set('host', node.host);
  if (node.sni) url.searchParams.set('sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  if (node.alpn) url.searchParams.set('alpn', node.alpn);
  if (node.fp) url.searchParams.set('fp', node.fp);
  url.hash = node.name;
  return url.toString();
}

function renderRaw(nodes) {
  const lines = nodes
    .map((node) => {
      if (node.type === 'vmess') return encodeVmess(node);
      if (node.type === 'vless') return encodeVless(node);
      if (node.type === 'trojan') return encodeTrojan(node);
      return '';
    })
    .filter(Boolean);
  return b64EncodeUtf8(lines.join('\n'));
}

// Clash 的 server 必须是字符串：IPv6 直接写裸地址并加引号，
// 否则 `server: [2606:...]` 会被 YAML 当成数组，mihomo 直接报错
function yamlServer(server) {
  const raw = String(server || '').trim();
  const bare = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  return bare.includes(':') ? `"${bare}"` : bare;
}

function renderClash(nodes) {
  const proxies = nodes
    .map((node) => {
      if (node.type === 'vmess') {
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: vmess`,
          `    server: ${yamlServer(node.server)}`,
          `    port: ${node.port}`,
          `    uuid: ${node.uuid}`,
          `    alterId: 0`,
          `    cipher: ${node.cipher || 'auto'}`,
          `    udp: true`,
          `    tls: ${node.tls ? 'true' : 'false'}`,
          `    network: ${node.network || 'ws'}`,
        ];

        if (node.sni) {
          lines.push(`    servername: "${escapeYaml(node.sni)}"`);
        }

        if ((node.network || 'ws') === 'ws') {
          lines.push(
            `    ws-opts:`,
            `      path: "${escapeYaml(node.path || '/')}"`,
            `      headers:`,
            `        Host: "${escapeYaml(node.host || node.sni || '')}"`
          );
        }

        return lines.join('\n');
      }

      if (node.type === 'vless') {
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: vless`,
          `    server: ${yamlServer(node.server)}`,
          `    port: ${node.port}`,
          `    uuid: ${node.uuid}`,
          `    udp: true`,
          `    tls: ${node.tls ? 'true' : 'false'}`,
          `    network: ${node.network || 'ws'}`,
        ];

        if (node.sni) {
          lines.push(`    servername: "${escapeYaml(node.sni)}"`);
        }

        // TLS 指纹 / ALPN / flow / encryption：vless 节点缺这些参数会连不上或性能异常
        if (node.fp) {
          lines.push(`    client-fingerprint: ${node.fp}`);
        }
        if (node.alpn) {
          const alpnList = node.alpn
            .split(',')
            .map((item) => item.trim())
            .filter(Boolean);
          if (alpnList.length) {
            lines.push(`    alpn: [${alpnList.map((item) => `"${item}"`).join(', ')}]`);
          }
        }
        if (node.flow) {
          lines.push(`    flow: ${node.flow}`);
        }
        if (node.encryption) {
          lines.push(
            node.encryption === 'none'
              ? `    encryption: ""`
              : `    encryption: "${escapeYaml(node.encryption)}"`,
          );
        }

        if ((node.network || 'ws') === 'ws') {
          lines.push(
            `    ws-opts:`,
            `      path: "${escapeYaml(node.path || '/')}"`,
            `      headers:`,
            `        Host: "${escapeYaml(node.host || node.sni || '')}"`
          );
        }

        if (node.network === 'xhttp') {
          lines.push('    xhttp-opts:');
          lines.push(`      path: "${escapeYaml(node.path || '/')}"`);
          if (node.host) {
            lines.push(`      host: "${escapeYaml(node.host)}"`);
          }
          if (node.mode) {
            lines.push(`      mode: ${node.mode}`);
          }
          if (node.xPaddingBytes) {
            lines.push(`      x-padding-bytes: "${node.xPaddingBytes}"`);
          }
          // extra.xmux 就是 mihomo 的 reuse-settings（连接复用）
          const xmux = node.xhttpExtra?.xmux;
          if (xmux && typeof xmux === 'object') {
            const reuseFields = [
              ['max-concurrency', xmux.maxConcurrency],
              ['max-connections', xmux.maxConnections],
              ['c-max-reuse-times', xmux.cMaxReuseTimes],
              ['h-max-request-times', xmux.hMaxRequestTimes],
              ['h-max-reusable-secs', xmux.hMaxReusableSecs],
              ['h-keep-alive-period', xmux.hKeepAlivePeriod],
            ].filter(([, value]) => value !== undefined && value !== null && String(value).trim() !== '');

            if (reuseFields.length) {
              lines.push('      reuse-settings:');
              for (const [key, value] of reuseFields) {
                lines.push(
                  `        ${key}: ${typeof value === 'number' ? value : `"${value}"`}`,
                );
              }
            }
          }
        }

        return lines.join('\n');
      }

      if (node.type === 'trojan') {
        const lines = [
          `  - name: "${escapeYaml(node.name)}"`,
          `    type: trojan`,
          `    server: ${yamlServer(node.server)}`,
          `    port: ${node.port}`,
          `    password: "${escapeYaml(node.password || '')}"`,
          `    udp: true`,
        ];

        if (node.sni) {
          lines.push(`    sni: "${escapeYaml(node.sni)}"`);
        }

        if (node.tls !== false) {
          lines.push(`    tls: true`);
        }

        if (node.network) {
          lines.push(`    network: ${node.network}`);
        }

        if (node.network === 'ws') {
          lines.push(
            `    ws-opts:`,
            `      path: "${escapeYaml(node.path || '/')}"`,
            `      headers:`,
            `        Host: "${escapeYaml(node.host || node.sni || '')}"`
          );
        }

        return lines.join('\n');
      }

      return '';
    })
    .filter(Boolean);

  const proxyNames = nodes.map(
    (node) => `      - "${escapeYaml(node.name)}"`
  );

  const allGroupMembers = [
    `      - "自动选择"`,
    ...proxyNames,
    `      - DIRECT`,
  ];

  const autoGroupMembers = proxyNames.length ? proxyNames : [`      - DIRECT`];

  return [
    `mixed-port: 7890`,
    `allow-lan: false`,
    `mode: rule`,
    `log-level: info`,
    `ipv6: true`,
    ``,
    `proxies:`,
    ...(proxies.length ? proxies : []),
    ``,
    `proxy-groups:`,
    `  - name: "自动选择"`,
    `    type: url-test`,
    `    url: "http://www.gstatic.com/generate_204"`,
    `    interval: 300`,
    `    tolerance: 50`,
    `    proxies:`,
    ...autoGroupMembers,
    ``,
    `  - name: "节点选择"`,
    `    type: select`,
    `    proxies:`,
    ...allGroupMembers,
    ``,
    `rules:`,
    `  - MATCH,节点选择`,
  ].join('\n');
}

function renderSurge(nodes, baseUrl) {
  const proxies = nodes
    .filter((node) => node.type === 'vmess' || node.type === 'trojan')
    .map((node) => {
      if (node.type === 'vmess') {
        return `${node.name} = vmess, ${node.server}, ${node.port}, username=${node.uuid}, ws=true, ws-path=${node.path || '/'}, ws-headers=Host:${node.host || ''}, tls=${node.tls ? 'true' : 'false'}, sni=${node.sni || ''}`;
      }
      return `${node.name} = trojan, ${node.server}, ${node.port}, password=${node.password || ''}, sni=${node.sni || ''}`;
    });

  return [
    '[General]',
    'skip-proxy = 127.0.0.1, localhost',
    '',
    '[Proxy]',
    ...proxies,
    '',
    '[Proxy Group]',
    'Proxy = select, ' +
      nodes
        .filter((n) => n.type === 'vmess' || n.type === 'trojan')
        .map((n) => n.name)
        .join(', '),
    '',
    '[Rule]',
    'FINAL,Proxy',
    '',
    '; token-protected subscription',
    `; ${baseUrl}`,
  ].join('\n');
}

// 订阅链接固定为 /sub/default?token=<TOKEN>，target 用于切换格式
async function buildFixedUrls(origin, env) {
  const token = await getSubToken(env);
  const base = `${origin}/sub/${PROFILE_ID}`;
  const withTarget = (target) => {
    const params = [];
    if (token) params.push(`token=${encodeURIComponent(token)}`);
    if (target) params.push(`target=${target}`);
    return params.length ? `${base}?${params.join('&')}` : base;
  };
  return {
    auto: withTarget(''),
    raw: withTarget('raw'),
    clash: withTarget('clash'),
    surge: withTarget('surge'),
  };
}

async function handleGenerate(request, env, url) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: '请求体不是合法 JSON' }, 400);
  }

  const nodeLinks = String(body.nodeLinks || '');
  const preferredIps = String(body.preferredIps || '');
  const options = {
    namePrefix: body.namePrefix || '',
    keepOriginalHost: body.keepOriginalHost !== false,
  };

  const result = await buildAllNodes({ nodeLinks, preferredIps, options });
  const nodes = result.nodes;

  if (!result.baseNodes.length && !result.externalSubs.length) {
    return json({ ok: false, error: '没有识别到可用节点' }, 400);
  }
  if (!result.endpoints.length && !result.externalSubs.length) {
    const detail = result.warnings.length ? `：${result.warnings.join('；')}` : '';
    return json({ ok: false, error: `没有识别到可用优选地址${detail}` }, 400);
  }
  if (!nodes.length) {
    return json(
      {
        ok: false,
        error: `配置无法生成节点：${result.warnings.join('；') || '节点链接或优选地址为空/展开失败'}`,
      },
      400,
    );
  }

  // 只保存原始输入，读取订阅时再实时展开，保证列表更新能立即生效
  const config = {
    version: 2,
    updatedAt: new Date().toISOString(),
    nodeLinks,
    preferredIps,
    options,
  };

  await env.SUB_STORE.put(CONFIG_KEY, JSON.stringify(config));

  return json({
    ok: true,
    storage: 'kv-config',
    fixed: true,
    urls: await buildFixedUrls(url.origin, env),
    counts: {
      inputNodes: result.baseNodes.length,
      preferredEndpoints: result.endpoints.length,
      externalSubs: result.externalSubs.length,
      externalNodes: result.externalNodeCount,
      outputNodes: nodes.length,
    },
    preview: nodes.slice(0, 20).map((node) => ({
      name: node.name,
      type: node.type,
      server: node.server,
      port: node.port,
      host: node.host || '',
      sni: node.sni || '',
    })),
    warnings: [
      ...result.warnings,
      ...(getAccessPassword(env) ? [] : ['未检测到 PASSWORD 变量，面板将没有登录保护。']),
      ...(String(env.SUB_ACCESS_TOKEN || '').trim()
        ? []
        : ['未检测到 SUB_ACCESS_TOKEN 变量，订阅链接将使用由 PASSWORD 派生的 token。']),
    ],
  });
}

async function handleConfig(url, env) {
  const raw = await env.SUB_STORE.get(CONFIG_KEY);
  const config = raw ? JSON.parse(raw) : null;

  return json({
    ok: true,
    saved: Boolean(config),
    urls: await buildFixedUrls(url.origin, env),
    config: config
      ? {
          updatedAt: config.updatedAt,
          nodeLinks: config.nodeLinks,
          preferredIps: config.preferredIps,
          namePrefix: config.options?.namePrefix || '',
          keepOriginalHost: config.options?.keepOriginalHost !== false,
        }
      : null,
  });
}

// 订阅鉴权：?token=<SUB_ACCESS_TOKEN>，或带有效登录 Cookie（面板内预览也够用）
async function isSubAuthed(request, url, env) {
  const token = await getSubToken(env);
  if (!token) return true; // 既没配 token 也没配密码时不限制
  const provided = url.searchParams.get('token') || '';
  if (provided && safeEqual(provided, token)) return true;
  return isAuthed(request, env);
}

function renderSubscription(nodes, target, url, env, shareUrl) {
  if (target === 'clash') {
    return text(renderClash(nodes), 200, 'text/yaml; charset=utf-8');
  }
  if (target === 'surge') {
    return text(
      renderSurge(nodes, shareUrl || url.origin + url.pathname),
      200,
      'text/plain; charset=utf-8',
    );
  }
  return text(renderRaw(nodes), 200, 'text/plain; charset=utf-8');
}

// 统一生成入口：模板节点 × 优选端点，再并入 $$ 外部订阅里的节点
async function buildAllNodes(config, options = {}) {
  const forceRefresh = Boolean(options.forceRefresh);
  const baseNodes = parseRawLinks(config.nodeLinks || '');
  const {
    endpoints,
    warnings: listWarnings,
    externalSubs,
  } = await parsePreferredEndpoints(config.preferredIps || '', { forceRefresh, baseNodes });

  const generated =
    baseNodes.length && endpoints.length
      ? buildNodes(baseNodes, endpoints, config.options || {})
      : [];

  const { nodes: externalNodes, warnings: externalWarnings } = await fetchExternalNodes(
    externalSubs,
    { forceRefresh },
  );

  return {
    nodes: dedupeNodes([...generated, ...externalNodes]),
    baseNodes,
    endpoints,
    externalSubs,
    externalNodeCount: externalNodes.length,
    warnings: [...listWarnings, ...externalWarnings],
  };
}

// 用固定配置实时生成节点（每次请求都按当前保存的配置重新展开列表）
async function buildNodesFromConfig(config, forceRefresh) {
  const result = await buildAllNodes(config, { forceRefresh });
  return result.nodes;
}

async function handleSub(url, env) {
  const id = url.pathname.split('/').pop();
  if (!id) return text('missing id', 400);

  const target = (url.searchParams.get('target') || 'raw').toLowerCase();
  // 加 &refresh=1 可绕过 5 分钟列表缓存，强制拉取最新列表
  const forceRefresh = url.searchParams.get('refresh') === '1';
  const token = await getSubToken(env);
  const shareUrl = token
    ? `${url.origin}/sub/${id}?token=${encodeURIComponent(token)}`
    : `${url.origin}/sub/${id}`;

  // 固定配置链接：每次读取都按保存的配置实时生成
  if (id === PROFILE_ID) {
    const rawConfig = await env.SUB_STORE.get(CONFIG_KEY);
    if (!rawConfig) {
      return text('尚未保存配置，请先打开面板点击“保存并生成”。', 404);
    }
    const config = JSON.parse(rawConfig);
    const nodes = await buildNodesFromConfig(config, forceRefresh);
    if (!nodes.length) {
      return text('配置无法生成节点：节点链接或优选地址为空/展开失败。', 500);
    }
    return renderSubscription(nodes, target, url, env, shareUrl);
  }

  // 兼容历史随机短链（旧的快照记录）
  const raw = await env.SUB_STORE.get(`sub:${id}`);
  if (!raw) return text('not found', 404);

  const record = JSON.parse(raw);
  // 旧短链里可能存着“URL 被当成 server”的记录，读取时按需修复
  const repaired = await repairLegacyRecord(record, { forceRefresh });
  const nodes = repaired.nodes || [];
  return renderSubscription(nodes, target, url, env, shareUrl);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET,POST,OPTIONS',
          'access-control-allow-headers': 'content-type',
        },
      });
    }

    const pathname = url.pathname;
    const authed = await isAuthed(request, env);

    // 登录 / 登出
    if (pathname === LOGIN_PATH || pathname === `${LOGIN_PATH}/`) {
      if (request.method === 'POST') return handleLogin(request, env);
      if (authed) {
        return new Response(null, {
          status: 303,
          headers: { location: `${PANEL_PATH}/`, 'cache-control': 'no-store' },
        });
      }
      return renderLoginPage();
    }
    if (pathname === LOGOUT_PATH) return handleLogout();

    // 唯一的后台入口：/admin
    if (pathname === PANEL_PATH || pathname === `${PANEL_PATH}/`) {
      if (!authed) return renderLoginPage();
      return renderPanel(request, env);
    }

    // 面板下的接口与静态资源
    if (pathname.startsWith(`${PANEL_PATH}/`)) {
      const rest = pathname.slice(PANEL_PATH.length);
      if (!authed) {
        if (rest === '/api/config' || rest === '/api/generate') {
          return json({ ok: false, error: 'unauthorized' }, 401);
        }
        // 未登录访问静态资源同样伪装，不暴露面板存在
        return nginxFakeResponse();
      }

      const inner = new URL(`${rest}${url.search}`, url.origin);
      if (request.method === 'POST' && rest === '/api/generate') {
        return handleGenerate(request, env, inner);
      }
      if (request.method === 'GET' && rest === '/api/config') {
        return handleConfig(inner, env);
      }
      // 只放行已知静态资源，其余一律伪装，避免 single-page-application 兜底泄露面板
      if (request.method === 'GET' && isStaticAsset(rest)) {
        return env.ASSETS.fetch(
          new Request(new URL(rest, url.origin).toString(), { method: 'GET' }),
        );
      }
      return nginxFakeResponse();
    }

    // 订阅链接：/sub/<id>?token=...&target=clash
    if (pathname.startsWith('/sub/')) {
      if (await isSubAuthed(request, url, env)) return handleSub(url, env);
      return nginxFakeResponse();
    }

    // 兼容旧的 /<PASSWORD>/sub/<id> 订阅地址，避免已导入的客户端失效（只放行订阅，不开放面板）
    const legacyPassword = getAccessPassword(env).replace(/^\/+|\/+$/g, '');
    if (legacyPassword && pathname.startsWith(`/${legacyPassword}/sub/`)) {
      const innerPath = pathname.slice(legacyPassword.length + 1);
      const inner = new URL(`${innerPath}${url.search}`, url.origin);
      return handleSub(inner, env);
    }

    // 其余所有路径一律伪装成 nginx 默认页
    return nginxFakeResponse();
  },
};