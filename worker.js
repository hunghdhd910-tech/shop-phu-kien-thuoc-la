// Shop phụ kiện và thảo mộc — Cloudflare Worker (D1 + R2)
// Web bán lẻ: phụ kiện là chính, thảo mộc là danh mục phụ (18+, cảnh báo sức khỏe).
// Giá hiện trực tiếp trên web, đặt hàng trực tiếp trên web; Zalo chỉ để CSKH.
// Shop CHỈ bán phụ kiện và thảo mộc, không bán thuốc lá (cấm bán thuốc lá trên môi trường điện tử từ 1/7/2027).

const CATEGORIES = [
  { id: 'bat-lua', name: 'Bật lửa', desc: 'Bật lửa gas, bật lửa xăng đá và các loại bật lửa tiện dụng, giá hiện rõ trên web.' },
  { id: 'gat-tan', name: 'Gạt tàn', desc: 'Gạt tàn gốm, kim loại và gạt tàn để bàn gọn gàng, dễ vệ sinh.' },
  { id: 'hop-dung', name: 'Hộp đựng', desc: 'Hộp đựng kim loại, da và các mẫu hộp bảo quản tiện mang theo.' },
  { id: 'tau', name: 'Ống điếu / tẩu', desc: 'Ống điếu, tẩu gỗ và phụ kiện đi kèm cho người đủ 18 tuổi.' },
  { id: 'giay-cuon', name: 'Giấy cuốn', desc: 'Giấy cuốn, đầu lọc và khay cuốn các loại.' },
  { id: 've-sinh', name: 'Vệ sinh / bảo quản', desc: 'Bộ vệ sinh tẩu, hộp bảo quản độ ẩm và dụng cụ bảo quản phụ kiện.' },
  { id: 'phu-kien-khac', name: 'Phụ kiện khác', desc: 'Các phụ kiện khác: khay cuốn, dụng cụ tiện ích và đồ bảo quản.' },
  { id: 'thao-moc', name: 'Thảo mộc', desc: 'Sản phẩm thảo mộc dành cho người đủ 18 tuổi. Shop không bán thuốc lá, thuốc lá điện tử, thuốc lá nung nóng, shisha hay nicotine.' },
];
const ACCESSORY_CATS = CATEGORIES;
const CAT_IDS = new Set(CATEGORIES.map((c) => c.id));
const ORDER_STATUSES = ['moi', 'da_xac_nhan', 'dang_giao', 'hoan_thanh', 'huy'];
const PRODUCT_STATUSES = ['draft', 'selling', 'hidden'];
const HEALTH_WARNING =
  'Cảnh báo: Thuốc lá có hại cho sức khỏe. Shop chỉ bán phụ kiện và thảo mộc, không bán thuốc lá. Chỉ dành cho người đủ 18 tuổi.';
const DEFAULT_ZALO = '0794348386';

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; object-src 'none'; worker-src 'none'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Permitted-Cross-Domain-Policies': 'none',
};

function json(data, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS,
  });
  if (Array.isArray(extraHeaders)) for (const [k, v] of extraHeaders) headers.append(k, v);
  else for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  return new Response(JSON.stringify(data), { status, headers });
}
function err(message, status = 400) {
  return json({ ok: false, error: message }, status);
}

async function readJson(request, maxBytes = 65536) {
  const ct = (request.headers.get('Content-Type') || '').toLowerCase();
  if (!ct.startsWith('application/json')) throw new Error('bad_content_type');
  const declared = Number(request.headers.get('Content-Length') || 0);
  if (declared > maxBytes) throw new Error('payload_too_large');
  const text = await request.text();
  if (new TextEncoder().encode(text).length > maxBytes) throw new Error('payload_too_large');
  const parsed = text ? JSON.parse(text) : {};
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('bad_json');
  return parsed;
}
// CSRF lớp 1: API thay đổi dữ liệu chỉ nhận cùng Origin (như BookAff) + chặn Sec-Fetch-Site cross-site
function sameOrigin(request, url) {
  const site = request.headers.get('Sec-Fetch-Site');
  if (site && site !== 'same-origin' && site !== 'none') return false;
  const o = request.headers.get('Origin');
  if (!o) return true;
  try { return new URL(o).host === url.host; } catch (e) { return false; }
}
function constantTimeEqual(a, b) {
  const x = String(a || ''), y = String(b || '');
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function cleanStr(v, max) {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}
function escHtml(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function slugify(text) {
  return String(text || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd').replace(/Đ/g, 'D').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80) || 'san-pham';
}
function catOf(id) { return CATEGORIES.find((c) => c.id === id) || { id, name: id, desc: '' }; }
function productPath(r) { return '/p/' + r.id + '-' + slugify(r.name); }
function categoryPath(id) { return '/danh-muc/' + id; }
function toInt(v) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : NaN;
}

// ---------- crypto helpers ----------
const enc = new TextEncoder();
function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function sha256(text) {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}
function randomToken(bytes = 32) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return hex(a.buffer);
}
// PBKDF2-SHA256 + salt 16 byte. Workers giới hạn tối đa 100.000 vòng PBKDF2
// (Argon2/bcrypt không có sẵn trong Workers — xem README phần bảo mật).
const PBKDF2_ITERATIONS = 100000;
async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256);
  return hex(bits);
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return 'pbkdf2-sha256$' + PBKDF2_ITERATIONS + '$' + hex(salt.buffer) + '$' + hash;
}
// Trả { ok, needsRehash }: hỗ trợ hash cũ dạng salt:hash (100k vòng) để admin
// hiện tại đăng nhập bình thường, rồi tự nâng cấp định dạng khi login đúng.
async function verifyPassword(password, stored) {
  if (!stored || typeof password !== 'string' || !password) return { ok: false };
  let saltHex, iterations, expected, legacy = false;
  if (stored.startsWith('pbkdf2-sha256$')) {
    const parts = stored.split('$');
    if (parts.length !== 4) return { ok: false };
    iterations = Number(parts[1]); saltHex = parts[2]; expected = parts[3];
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > PBKDF2_ITERATIONS) return { ok: false };
  } else if (stored.includes(':')) {
    [saltHex, expected] = stored.split(':');
    iterations = 100000; legacy = true;
  } else return { ok: false };
  if (!/^[a-f0-9]+$/i.test(saltHex) || saltHex.length % 2) return { ok: false };
  const salt = Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const candidate = await pbkdf2(password, salt, iterations);
  const ok = constantTimeEqual(candidate, expected);
  return { ok, needsRehash: ok && (legacy || iterations < PBKDF2_ITERATIONS) };
}

// ---------- settings / rate limit ----------
async function getSetting(env, key) {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  return row ? row.value : null;
}
async function setSetting(env, key, value) {
  await env.DB.prepare(
    'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).bind(key, value).run();
}
async function rateLimit(env, key, max, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT count, window_start FROM rate_limits WHERE key = ?').bind(key).first();
  if (!row || now - row.window_start >= windowSec) {
    await env.DB.prepare(
      'INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = 1, window_start = excluded.window_start'
    ).bind(key, now).run();
    return true;
  }
  if (row.count >= max) return false;
  await env.DB.prepare('UPDATE rate_limits SET count = count + 1 WHERE key = ?').bind(key).run();
  return true;
}
function clientIp(request) {
  return request.headers.get('CF-Connecting-IP') || 'unknown';
}
// Đếm lần thất bại (đăng nhập sai...): kiểm tra trước, ghi khi sai, xóa khi đúng
async function failCount(env, key, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT count, window_start FROM rate_limits WHERE key = ?').bind(key).first();
  if (!row || now - row.window_start >= windowSec) return 0;
  return row.count;
}
async function recordFail(env, key, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT count, window_start FROM rate_limits WHERE key = ?').bind(key).first();
  if (!row || now - row.window_start >= windowSec) {
    await env.DB.prepare(
      'INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = 1, window_start = excluded.window_start'
    ).bind(key, now).run();
  } else {
    await env.DB.prepare('UPDATE rate_limits SET count = count + 1 WHERE key = ?').bind(key).run();
  }
}
async function clearFails(env, key) {
  await env.DB.prepare('DELETE FROM rate_limits WHERE key = ?').bind(key).run();
}
// Audit log admin (không ghi mật khẩu/token/SĐT khách)
async function audit(env, action, target, detail) {
  try {
    await env.DB.prepare('INSERT INTO audit_logs (action, target, detail) VALUES (?, ?, ?)')
      .bind(String(action).slice(0, 60), String(target || '').slice(0, 120), String(detail || '').slice(0, 300)).run();
  } catch (e) { /* audit không được làm hỏng thao tác chính */ }
}
// Turnstile: chỉ bật khi chủ shop đã cấu hình secret (env) + site key (settings).
// Chưa cấu hình thì bỏ qua, không chặn khách/admin.
async function verifyTurnstile(request, env, token) {
  if (!env.TURNSTILE_SECRET_KEY) return true;
  if (!token || typeof token !== 'string') return false;
  try {
    const form = new FormData();
    form.append('secret', env.TURNSTILE_SECRET_KEY);
    form.append('response', token);
    form.append('remoteip', clientIp(request));
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
    const d = await r.json();
    return !!(d && d.success);
  } catch (e) { return false; }
}
// TOTP (RFC 6238, SHA-1, 6 số, 30s) cho 2FA admin tùy chọn
function base32Decode(s) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0; const out = [];
  for (const ch of String(s).toUpperCase().replace(/=+$/, '')) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}
function base32Encode(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}
async function totpCode(secretB32, counter) {
  const keyBytes = base32Decode(secretB32);
  if (!keyBytes || !keyBytes.length) return null;
  const msg = new DataView(new ArrayBuffer(8));
  msg.setBigUint64(0, BigInt(counter));
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg.buffer));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary = ((sig[offset] & 0x7f) << 24) | (sig[offset + 1] << 16) | (sig[offset + 2] << 8) | sig[offset + 3];
  return String(binary % 1000000).padStart(6, '0');
}
async function verifyTotp(secretB32, code) {
  if (!/^[0-9]{6}$/.test(String(code || ''))) return false;
  const counter = Math.floor(Date.now() / 30000);
  for (const drift of [-1, 0, 1]) {
    const expected = await totpCode(secretB32, counter + drift);
    if (expected && constantTimeEqual(expected, String(code))) return true;
  }
  return false;
}

// ---------- admin auth ----------
function parseCookies(request) {
  const out = {};
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
async function isAdmin(request, env) {
  const token = parseCookies(request)['admin_session'];
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return false;
  const row = await env.DB.prepare(
    "SELECT token_hash FROM admin_sessions WHERE token_hash = ? AND expires_at > datetime('now')"
  ).bind(await sha256(token)).first();
  return !!row;
}
// CSRF lớp 2: double-submit cookie (token ngẫu nhiên, JS đọc cookie gửi lại qua header)
function csrfCookie() {
  return 'csrf_token=' + randomToken(24) + '; Secure; SameSite=Strict; Path=/; Max-Age=86400';
}
function csrfOk(request, url) {
  const cookie = parseCookies(request)['csrf_token'] || '';
  const header = request.headers.get('X-CSRF-Token') || '';
  if (cookie && header && constantTimeEqual(cookie, header)) return true;
  // Xuất CSV qua link tải: nhận token qua query (chỉ dùng cho GET export)
  const q = url.searchParams.get('csrf') || '';
  return !!(cookie && q && constantTimeEqual(cookie, q));
}
async function createSession(env) {
  await env.DB.prepare("DELETE FROM admin_sessions WHERE expires_at <= datetime('now')").run();
  const token = randomToken();
  await env.DB.prepare(
    "INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, datetime('now', '+1 day'))"
  ).bind(await sha256(token)).run();
  return [
    ['Set-Cookie', 'admin_session=' + token + '; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=86400'],
    ['Set-Cookie', csrfCookie()],
  ];
}

async function handleActivate(request, env) {
  const failKey = 'activate-fail:' + clientIp(request);
  if ((await failCount(env, failKey, 3600)) >= 5) return err('Thử quá nhiều lần, vui lòng chờ 1 giờ.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const code = cleanStr(body.code, 100);
  const password = typeof body.password === 'string' ? body.password : '';
  if (password.length < 8 || password.length > 200) return err('Mật khẩu admin cần từ 8 đến 200 ký tự.');
  const existing = await getSetting(env, 'admin_password_hash');
  if (existing) return err('Admin đã được kích hoạt. Hãy đăng nhập.', 409);
  const activationHash = await getSetting(env, 'admin_activation_hash');
  if (!activationHash) return err('Chưa có mã kích hoạt. Liên hệ người dựng web.', 409);
  if (!constantTimeEqual(await sha256(code), activationHash)) {
    await recordFail(env, failKey, 3600);
    await audit(env, 'admin_activate_fail', '', 'ip=' + clientIp(request));
    return err('Mã kích hoạt không đúng.', 403);
  }
  await setSetting(env, 'admin_password_hash', await hashPassword(password));
  await env.DB.prepare("DELETE FROM settings WHERE key = 'admin_activation_hash'").run();
  await clearFails(env, failKey);
  await audit(env, 'admin_activate', '', 'ip=' + clientIp(request));
  return json({ ok: true }, 200, await createSession(env));
}

async function handleLogin(request, env) {
  // Khóa tạm: sai 5 lần trong 15 phút theo IP thì phải chờ (như checklist BookAff)
  const failKey = 'login-fail:' + clientIp(request);
  if ((await failCount(env, failKey, 900)) >= 5) {
    return err('Đăng nhập sai quá nhiều lần. Vui lòng chờ 15 phút rồi thử lại.', 429);
  }
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  if (!(await verifyTurnstile(request, env, body.turnstile_token))) {
    return err('Xác minh chống bot chưa đạt, vui lòng thử lại.', 403);
  }
  const stored = await getSetting(env, 'admin_password_hash');
  if (!stored) return err('Admin chưa kích hoạt. Dùng mã kích hoạt một lần trước.', 409);
  const password = typeof body.password === 'string' ? body.password : '';
  const check = await verifyPassword(password, stored);
  if (!check.ok) {
    await recordFail(env, failKey, 900);
    await audit(env, 'admin_login_fail', '', 'ip=' + clientIp(request));
    return err('Mật khẩu không đúng.', 403);
  }
  const totpSecret = await getSetting(env, 'admin_totp_secret');
  const totpEnabled = (await getSetting(env, 'admin_totp_enabled')) === '1' && totpSecret;
  if (totpEnabled && !(await verifyTotp(totpSecret, body.totp))) {
    await recordFail(env, failKey, 900);
    await audit(env, 'admin_login_fail', '', 'totp ip=' + clientIp(request));
    return err('Cần mã xác thực 2 lớp (6 số) đúng.', 403);
  }
  await clearFails(env, failKey);
  if (check.needsRehash) await setSetting(env, 'admin_password_hash', await hashPassword(password));
  await audit(env, 'admin_login', '', 'ip=' + clientIp(request));
  return json({ ok: true }, 200, await createSession(env));
}

// ---------- public API ----------
function publicProduct(r) {
  return {
    id: r.id, name: r.name, category: r.category, category_name: catOf(r.category).name,
    // Hàng mẫu: không lộ giá/tồn/mô tả nội bộ ra public
    price: r.is_sample ? null : r.price, stock: r.is_sample ? 0 : r.stock,
    description: r.is_sample ? '' : r.description, is_sample: !!r.is_sample,
    compare_price: r.is_sample ? null : (r.compare_price || null),
    variants: r.is_sample ? '' : (r.variants || ''),
    fuel_status: r.is_sample ? '' : (r.fuel_status || ''),
    status: r.status || (r.active ? 'selling' : 'hidden'),
    image_url: r.image_key ? '/img/' + r.image_key : null,
    image_urls: productImages(r).map((k) => '/img/' + k),
    url: productPath(r), created_at: r.created_at, updated_at: r.updated_at,
  };
}
function productImages(r) {
  let keys = [];
  try { keys = JSON.parse(r.images || '[]'); } catch (e) { keys = []; }
  if (!Array.isArray(keys)) keys = [];
  keys = keys.filter((k) => typeof k === 'string' && /^products\/[A-Za-z0-9._-]+$/.test(k)).slice(0, 12);
  if (r.image_key && !keys.includes(r.image_key)) keys.unshift(r.image_key);
  return keys;
}
async function samplesHidden(env) {
  return (await getSetting(env, 'samples_hidden')) === '1';
}
const SORTS = {
  'mac-dinh': 'sort ASC, id ASC',
  'gia-tang': '(price IS NULL) ASC, price ASC, id ASC',
  'gia-giam': '(price IS NULL) ASC, price DESC, id ASC',
  'moi-nhat': 'id DESC',
};

async function handleProducts(url, env) {
  const hideSamples = await samplesHidden(env);
  const category = url.searchParams.get('category') || '';
  const q = cleanStr(url.searchParams.get('q') || '', 100);
  const sort = SORTS[url.searchParams.get('sort')] ? url.searchParams.get('sort') : 'mac-dinh';
  let sql = "SELECT * FROM products WHERE active = 1 AND status = 'selling'" + (hideSamples ? ' AND is_sample = 0' : '');
  const binds = [];
  if (category && CAT_IDS.has(category)) { sql += ' AND category = ?'; binds.push(category); }
  if (url.searchParams.get('in_stock') === '1') sql += ' AND stock > 0 AND price IS NOT NULL AND is_sample = 0';
  if (q) {
    const like = '%' + q.replace(/[%_\\]/g, '\\$&') + '%';
    sql += " AND (name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')";
    binds.push(like, like);
  }
  sql += ' ORDER BY ' + SORTS[sort] + ' LIMIT 500';
  const { results } = await env.DB.prepare(sql).bind(...binds).all();
  return json({ ok: true, products: results.map(publicProduct) }, 200,
    { 'Cache-Control': 'public, max-age=60' });
}

async function handleProductDetail(request, env, id) {
  const hideSamples = await samplesHidden(env);
  let p = await env.DB.prepare(
    "SELECT * FROM products WHERE id = ? AND active = 1 AND status = 'selling'" + (hideSamples ? ' AND is_sample = 0' : '')
  ).bind(id).first();
  let preview = false;
  if (!p && await currentAdmin(request, env)) {
    p = await env.DB.prepare('SELECT * FROM products WHERE id = ?').bind(id).first();
    preview = !!p;
  }
  if (!p) return err('Không tìm thấy sản phẩm.', 404);
  const { results: related } = await env.DB.prepare(
    "SELECT * FROM products WHERE active = 1 AND status = 'selling' AND category = ? AND id != ?"
    + (hideSamples ? ' AND is_sample = 0' : '') + ' ORDER BY sort ASC, id ASC LIMIT 8'
  ).bind(p.category, p.id).all();
  const product = preview
    ? { ...publicProduct(p), price: p.price, stock: p.stock, description: p.description,
        variants: p.variants || '', fuel_status: p.fuel_status || '', compare_price: p.compare_price }
    : publicProduct(p);
  return json({ ok: true, product, related: related.map(publicProduct) }, 200,
    { 'Cache-Control': preview ? 'no-store' : 'public, max-age=60' });
}

async function handleSuggest(url, env) {
  const q = cleanStr(url.searchParams.get('q') || '', 100);
  if (q.length < 2) return json({ ok: true, suggestions: [] });
  const like = '%' + q.replace(/[%_\\]/g, '\\$&') + '%';
  const { results } = await env.DB.prepare(
    "SELECT * FROM products WHERE active = 1 AND status = 'selling' AND is_sample = 0 AND name LIKE ? ESCAPE '\\' ORDER BY sort ASC, id ASC LIMIT 8"
  ).bind(like).all();
  return json({ ok: true, suggestions: results.map((r) => ({ id: r.id, name: r.name, price: r.price, url: productPath(r) })) });
}

async function handleOrderLookup(request, env) {
  if (!(await rateLimit(env, 'lookup:' + clientIp(request), 10, 3600))) return err('Tra cứu quá nhiều lần, vui lòng chờ một lúc.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const code = cleanStr(body.code, 40).toUpperCase();
  const phone = cleanStr(body.phone, 20).replace(/[\s.]/g, '');
  if (!code || !/^0[235789]\d{8}$/.test(phone)) return err('Vui lòng nhập đúng mã đơn và số điện thoại đã đặt hàng.');
  const order = await env.DB.prepare('SELECT * FROM orders WHERE code = ? AND phone = ?').bind(code, phone).first();
  if (!order) return err('Không tìm thấy đơn với mã và số điện thoại này. Kiểm tra lại thông tin nhé.', 404);
  const { results: items } = await env.DB.prepare('SELECT name, price, qty FROM order_items WHERE order_id = ? ORDER BY id ASC').bind(order.id).all();
  return json({ ok: true, order: { code: order.code, status: order.status, total: order.total, created_at: order.created_at, items } });
}

async function handleCreateOrder(request, env) {
  if (!(await rateLimit(env, 'order:' + clientIp(request), 10, 3600))) return err('Đặt hàng quá nhiều lần, vui lòng chờ một lúc.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const name = cleanStr(body.name, 100);
  const phone = cleanStr(body.phone, 20).replace(/[\s.]/g, '');
  const address = cleanStr(body.address, 300);
  const note = cleanStr(body.note, 500);
  if (name.length < 2) return err('Vui lòng nhập họ tên.');
  if (!/^0[235789]\d{8}$/.test(phone)) return err('Số điện thoại không hợp lệ (10 số, bắt đầu bằng 0).');
  if (!(await rateLimit(env, 'order-phone:' + phone, 5, 3600))) return err('Số điện thoại này đặt quá nhiều đơn trong 1 giờ, vui lòng chờ hoặc liên hệ shop.', 429);
  if (!(await verifyTurnstile(request, env, body.turnstile_token))) return err('Xác minh chống bot chưa đạt, vui lòng thử lại.', 403);
  const idempotencyKey = cleanStr(body.idempotency_key, 80);
  if (idempotencyKey && !/^[A-Za-z0-9_-]{16,80}$/.test(idempotencyKey)) return err('Giỏ hàng không hợp lệ.');
  if (idempotencyKey) {
    const dup = await env.DB.prepare('SELECT code, total, phone FROM orders WHERE idempotency_key = ?').bind(idempotencyKey).first();
    if (dup) {
      if (dup.phone !== phone) return err('Giỏ hàng không hợp lệ.', 409);
      return json({ ok: true, code: dup.code, total: dup.total, duplicate: true });
    }
  }
  if (address.length < 5) return err('Vui lòng nhập địa chỉ giao hàng.');
  if (body.age_confirmed !== true) return err('Bạn cần xác nhận đã đủ 18 tuổi.');
  if (!Array.isArray(body.items) || body.items.length === 0 || body.items.length > 50) return err('Giỏ hàng trống.');

  // Gộp trùng sản phẩm, kiểm tra số lượng
  const wanted = new Map();
  for (const it of body.items) {
    const id = toInt(it && it.id);
    const qty = toInt(it && it.qty);
    if (!Number.isInteger(id) || id <= 0 || !Number.isInteger(qty) || qty <= 0 || qty > 999) {
      return err('Giỏ hàng không hợp lệ.');
    }
    wanted.set(id, (wanted.get(id) || 0) + qty);
    if (wanted.get(id) > 999) return err('Số lượng sản phẩm quá lớn, vui lòng liên hệ shop.');
  }

  // Server tự lấy giá + tồn kho từ DB, không tin giá client gửi
  const lines = [];
  let total = 0;
  for (const [id, qty] of wanted) {
    const p = await env.DB.prepare("SELECT * FROM products WHERE id = ? AND active = 1 AND status = 'selling'").bind(id).first();
    if (!p) return err('Có sản phẩm không còn bán. Vui lòng tải lại trang.');
    if (p.is_sample) return err('"' + p.name + '" sắp bán, chưa đặt hàng được.');
    if (p.price === null || p.price === undefined) return err('"' + p.name + '" chưa có giá, chưa đặt được.');
    if (p.stock < qty) return err('"' + p.name + '" chỉ còn ' + p.stock + ' sản phẩm.');
    lines.push({ p, qty });
    total += p.price * qty;
    if (!Number.isSafeInteger(total) || total > 100000000000) return err('Tổng tiền quá lớn, vui lòng liên hệ shop.');
  }

  // Trừ tồn kho có điều kiện; lỗi giữa chừng thì hoàn lại
  const deducted = [];
  for (const { p, qty } of lines) {
    const res = await env.DB.prepare("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ? AND is_sample = 0 AND active = 1 AND status = 'selling'")
      .bind(qty, p.id, qty).run();
    if (!res.meta || res.meta.changes !== 1) {
      for (const d of deducted) {
        await env.DB.prepare('UPDATE products SET stock = stock + ? WHERE id = ?').bind(d.qty, d.p.id).run();
      }
      return err('"' + p.name + '" vừa hết hàng. Vui lòng thử lại.');
    }
    deducted.push({ p, qty });
  }

  const code = 'DH' + Date.now().toString(36).toUpperCase() + randomToken(5).toUpperCase();
  let orderId;
  try {
    const orderRes = await env.DB.prepare(
      'INSERT INTO orders (code, customer_name, phone, address, note, total, idempotency_key) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).bind(code, name, phone, address, note, total, idempotencyKey || null).run();
    orderId = orderRes.meta.last_row_id;
  } catch (e) {
    // Trùng idempotency_key do gửi song song: hoàn tồn kho, trả đơn đã tạo
    for (const d of deducted) {
      await env.DB.prepare('UPDATE products SET stock = stock + ? WHERE id = ?').bind(d.qty, d.p.id).run();
    }
    if (idempotencyKey) {
      const dup = await env.DB.prepare('SELECT code, total, phone FROM orders WHERE idempotency_key = ?').bind(idempotencyKey).first();
      if (dup && dup.phone === phone) return json({ ok: true, code: dup.code, total: dup.total, duplicate: true });
    }
    throw e;
  }
  for (const { p, qty } of lines) {
    await env.DB.prepare('INSERT INTO order_items (order_id, product_id, name, price, qty) VALUES (?, ?, ?, ?, ?)')
      .bind(orderId, p.id, p.name, p.price, qty).run();
  }
  await notifyNewOrder(env, { code, total, name, phone, lines }).catch(() => {});
  return json({ ok: true, code, total });
}
async function notifyNewOrder(env, order) {
  const text = 'Đơn mới ' + order.code + '\nKhách: ' + order.name + ' — ' + order.phone
    + '\n' + order.lines.map(({ p, qty }) => '- ' + p.name + ' x' + qty).join('\n')
    + '\nTổng: ' + order.total.toLocaleString('vi-VN') + '₫ (chưa gồm phí giao)'
    + '\nShop gọi xác nhận phí và thời gian giao.';
  const jobs = [];
  const [botToken, chatId, notifyEmail] = await Promise.all([
    getSetting(env, 'admin_telegram_bot_token'),
    getSetting(env, 'telegram_chat_id'),
    getSetting(env, 'notify_email'),
  ]);
  if (botToken && chatId) {
    jobs.push(fetch('https://api.telegram.org/bot' + botToken + '/sendMessage', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text }),
      signal: AbortSignal.timeout(4000),
    }).then(async (r) => { await audit(env, 'notify_telegram', order.code, r.ok ? 'sent' : 'http ' + r.status); }));
  }
  if (notifyEmail && env.RESEND_API_KEY && env.EMAIL_FROM) {
    jobs.push(fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + env.RESEND_API_KEY },
      body: JSON.stringify({ from: env.EMAIL_FROM, to: [notifyEmail],
        subject: 'Đơn mới ' + order.code, text }),
      signal: AbortSignal.timeout(4000),
    }).then(async (r) => { await audit(env, 'notify_email', order.code, r.ok ? 'sent' : 'http ' + r.status); }));
  }
  await Promise.allSettled(jobs);
}

const SHOP_SETTING_KEYS = ['shop_name', 'shop_phone', 'shop_zalo', 'shop_address', 'shop_hours',
  'shop_logo_key', 'shipping_fee', 'delivery_time', 'return_window', 'payment_methods', 'turnstile_site_key',
  'delivery_area', 'delivery_time_local', 'delivery_time_province', 'free_shipping_threshold',
  'return_zalo', 'return_shipping_fee_policy'];
async function shopInfo(env) {
  const { results } = await env.DB.prepare(
    'SELECT key, value FROM settings WHERE key IN (' + SHOP_SETTING_KEYS.map(() => '?').join(',') + ')'
  ).bind(...SHOP_SETTING_KEYS).all();
  const m = {};
  for (const r of results) m[r.key] = r.value;
  const zalo = (m.shop_zalo || DEFAULT_ZALO).replace(/[^0-9]/g, '');
  return {
    shop_name: m.shop_name || 'Cửa hàng phụ kiện',
    shop_phone: m.shop_phone || '',
    shop_zalo: zalo || DEFAULT_ZALO,
    zalo_url: 'https://zalo.me/' + (zalo || DEFAULT_ZALO),
    shop_address: m.shop_address || '',
    shop_hours: m.shop_hours || '',
    shop_logo_key: m.shop_logo_key || '',
    shop_logo_url: m.shop_logo_key ? '/img/' + m.shop_logo_key : '',
    shipping_fee: m.shipping_fee === undefined || m.shipping_fee === '' ? null : Number(m.shipping_fee),
    delivery_time: m.delivery_time || '',
    return_window: m.return_window || '',
    payment_methods: m.payment_methods || '',
    turnstile_site_key: m.turnstile_site_key || '',
    delivery_area: m.delivery_area || '',
    delivery_time_local: m.delivery_time_local || '',
    delivery_time_province: m.delivery_time_province || '',
    free_shipping_threshold: m.free_shipping_threshold === undefined || m.free_shipping_threshold === ''
      ? null : Number(m.free_shipping_threshold),
    return_zalo: (m.return_zalo || '').replace(/[^0-9]/g, '') || zalo || DEFAULT_ZALO,
    return_shipping_fee_policy: m.return_shipping_fee_policy || '',
  };
}
function csvCell(v) {
  let t = String(v == null ? '' : v);
  // Chống CSV/formula injection: ô bắt đầu bằng = + - @ hoặc tab/CR thì thêm dấu '
  if (/^[=+\-@\t\r]/.test(t)) t = "'" + t;
  return /[",\n]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
}
function csvResponse(filename, rows) {
  const body = '\uFEFF' + rows.map((r) => r.map(csvCell).join(',')).join('\r\n');
  return new Response(body, {
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="' + filename + '"',
      'Cache-Control': 'no-store', ...SECURITY_HEADERS,
    },
  });
}

// ---------- upload ảnh: kiểm tra nội dung thật (như BookAff) ----------
function sniffImage(buf) {
  const b = new Uint8Array(buf);
  if (b.length > 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return 'image/jpeg';
  if (b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47) return 'image/png';
  if (b.length > 6 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return 'image/gif';
  if (b.length > 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46
      && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  return '';
}
function imageDimensions(buf, type) {
  const b = new Uint8Array(buf);
  try {
    if (type === 'image/png' && b.length >= 24) {
      return { w: (b[16] << 24 | b[17] << 16 | b[18] << 8 | b[19]) >>> 0,
               h: (b[20] << 24 | b[21] << 16 | b[22] << 8 | b[23]) >>> 0 };
    }
    if (type === 'image/gif' && b.length >= 10) {
      return { w: b[6] | (b[7] << 8), h: b[8] | (b[9] << 8) };
    }
    if (type === 'image/jpeg') {
      let i = 2;
      while (i + 9 < b.length && b[i] === 0xFF) {
        const marker = b[i + 1];
        const len = (b[i + 2] << 8) | b[i + 3];
        if (len < 2) break;
        if (marker >= 0xC0 && marker <= 0xCF && marker !== 0xC4 && marker !== 0xC8 && marker !== 0xCC) {
          return { h: (b[i + 5] << 8) | b[i + 6], w: (b[i + 7] << 8) | b[i + 8] };
        }
        i += 2 + len;
      }
    }
    if (type === 'image/webp' && b.length >= 30) {
      const fourcc = String.fromCharCode(b[12], b[13], b[14], b[15]);
      if (fourcc === 'VP8X') {
        return { w: 1 + (b[24] | (b[25] << 8) | (b[26] << 16)),
                 h: 1 + (b[27] | (b[28] << 8) | (b[29] << 16)) };
      }
      if (fourcc === 'VP8L' && b.length >= 25) {
        const bits = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24);
        return { w: 1 + (bits & 0x3FFF), h: 1 + ((bits >>> 14) & 0x3FFF) };
      }
      if (fourcc === 'VP8 ' && b.length >= 30) {
        return { w: (b[26] | (b[27] << 8)) & 0x3FFF, h: (b[28] | (b[29] << 8)) & 0x3FFF };
      }
    }
  } catch (e) { return null; }
  return null;
}
// Xóa EXIF/XMP khỏi JPEG, chunk text/EXIF khỏi PNG, chunk EXIF/XMP khỏi WebP
function stripImageMetadata(buf, type) {
  const b = new Uint8Array(buf);
  try {
    if (type === 'image/jpeg' && b[0] === 0xFF && b[1] === 0xD8) {
      const out = [b[0], b[1]]; let i = 2;
      while (i + 4 <= b.length && b[i] === 0xFF) {
        const marker = b[i + 1];
        if (marker === 0xDA) { for (; i < b.length; i++) out.push(b[i]); break; }
        const len = (b[i + 2] << 8) | b[i + 3];
        if (len < 2 || i + 2 + len > b.length) return buf;
        if (marker !== 0xE1) for (let j = i; j < i + 2 + len; j++) out.push(b[j]);
        i += 2 + len;
      }
      return new Uint8Array(out).buffer;
    }
    if (type === 'image/png' && b[0] === 0x89) {
      const drop = new Set(['eXIf', 'tEXt', 'iTXt', 'zTXt']);
      const parts = [b.slice(0, 8)]; let i = 8;
      while (i + 12 <= b.length) {
        const len = ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
        const name = String.fromCharCode(b[i + 4], b[i + 5], b[i + 6], b[i + 7]);
        if (i + 12 + len > b.length) return buf;
        if (!drop.has(name)) parts.push(b.slice(i, i + 12 + len));
        i += 12 + len;
        if (name === 'IEND') break;
      }
      const total = parts.reduce((a, x) => a + x.length, 0);
      const out = new Uint8Array(total); let o = 0;
      for (const part of parts) { out.set(part, o); o += part.length; }
      return out.buffer;
    }
    if (type === 'image/webp' && b.length >= 12) {
      const drop = new Set(['EXIF', 'XMP ']);
      const parts = []; let i = 12, kept = 0;
      while (i + 8 <= b.length) {
        const name = String.fromCharCode(b[i], b[i + 1], b[i + 2], b[i + 3]);
        const len = (b[i + 4] | (b[i + 5] << 8) | (b[i + 6] << 16) | (b[i + 7] << 24)) >>> 0;
        const chunkLen = 8 + len + (len % 2);
        if (i + chunkLen > b.length) return buf;
        if (!drop.has(name)) { parts.push(b.slice(i, i + chunkLen)); kept += chunkLen; }
        i += chunkLen;
      }
      const out = new Uint8Array(12 + kept);
      out.set(b.slice(0, 12), 0);
      const riffSize = 4 + kept;
      out[4] = riffSize & 0xff; out[5] = (riffSize >>> 8) & 0xff;
      out[6] = (riffSize >>> 16) & 0xff; out[7] = (riffSize >>> 24) & 0xff;
      let o = 12;
      for (const part of parts) { out.set(part, o); o += part.length; }
      return out.buffer;
    }
  } catch (e) { return buf; }
  return buf;
}

// ---------- admin API ----------
function validateProduct(body) {
  const status = PRODUCT_STATUSES.includes(body.status) ? body.status
    : (body.active === false ? 'hidden' : 'selling');
  let name = cleanStr(body.name, 200);
  const category = cleanStr(body.category, 50);
  const description = cleanStr(body.description, 2000);
  const variants = cleanStr(body.variants, 500);
  const fuelStatus = ['co-gas', 'chua-gas', 'co-xang', 'chua-xang'].includes(body.fuel_status)
    ? body.fuel_status : '';
  const price = body.price === null || body.price === '' || body.price === undefined ? null : toInt(body.price);
  const comparePrice = body.compare_price === null || body.compare_price === '' || body.compare_price === undefined
    ? null : toInt(body.compare_price);
  const stock = body.stock === undefined ? 0 : toInt(body.stock);
  const sort = body.sort === undefined ? 0 : toInt(body.sort);
  if (status === 'draft' && name.length < 2) name = 'Sản phẩm nháp';
  if (name.length < 2) return { error: 'Thiếu tên sản phẩm.' };
  if (!CAT_IDS.has(category)) return { error: 'Thiếu hoặc sai danh mục sản phẩm.' };
  if (price !== null && (!Number.isInteger(price) || price < 0 || price > 1000000000)) return { error: 'Giá không hợp lệ.' };
  if (comparePrice !== null && (!Number.isInteger(comparePrice) || comparePrice < 0 || comparePrice > 1000000000)) return { error: 'Giá gốc không hợp lệ.' };
  if (!Number.isInteger(stock) || stock < 0 || stock > 1000000) return { error: 'Tồn kho không hợp lệ.' };
  if (!Number.isInteger(sort)) return { error: 'Thứ tự không hợp lệ.' };
  let imageKeys = Array.isArray(body.image_keys) ? body.image_keys.slice(0, 12) : [];
  imageKeys = imageKeys.map((k) => cleanStr(k, 200)).filter(Boolean);
  const cover = body.image_key ? cleanStr(body.image_key, 200) : (imageKeys[0] || null);
  if (cover && !imageKeys.includes(cover)) imageKeys.unshift(cover);
  for (const k of imageKeys) {
    if (!/^products\/[A-Za-z0-9._-]+$/.test(k)) return { error: 'Ảnh không hợp lệ.' };
  }
  if (status === 'selling' && !body.is_sample) {
    if (price === null) return { error: 'Muốn Đang bán phải nhập giá. Lưu Nháp nếu chưa có giá.' };
    if (!imageKeys.length) return { error: 'Muốn Đang bán phải có ít nhất 1 ảnh. Lưu Nháp nếu chưa có ảnh.' };
  }
  return { name, category, description, variants, fuelStatus, price, comparePrice, stock, sort,
           imageKey: cover, imageKeys, status,
           isSample: body.is_sample ? 1 : 0, active: status === 'selling' ? 1 : 0 };
}

async function handleAdmin(request, env, url) {
  const path = url.pathname;
  const method = request.method;

  if (path === '/api/admin/activate' && method === 'POST') return handleActivate(request, env);
  if (path === '/api/admin/login' && method === 'POST') return handleLogin(request, env);
  if (path === '/api/admin/status' && method === 'GET') {
    // Chỉ cho biết đã kích hoạt hay chưa (để ẩn form kích hoạt), không lộ dữ liệu khác
    return json({ ok: true, activated: !!(await getSetting(env, 'admin_password_hash')) });
  }

  if (!(await isAdmin(request, env))) return err('Chưa đăng nhập admin.', 401);
  // Mọi thao tác thay đổi dữ liệu admin phải qua CSRF token (double-submit)
  if (method !== 'GET' && !csrfOk(request, url)) return err('Phiên làm việc hết hạn, vui lòng tải lại trang.', 403);
  if (method === 'GET' && path.startsWith('/api/admin/export/') && !csrfOk(request, url)) {
    return err('Phiên làm việc hết hạn, vui lòng tải lại trang.', 403);
  }

  if (path === '/api/admin/me' && method === 'GET') {
    const info = await shopInfo(env);
    const totpEnabled = (await getSetting(env, 'admin_totp_enabled')) === '1';
    const [botToken, chatId, notifyEmail, hideSamples] = await Promise.all([
      getSetting(env, 'admin_telegram_bot_token'), getSetting(env, 'telegram_chat_id'),
      getSetting(env, 'notify_email'), samplesHidden(env),
    ]);
    const extra = parseCookies(request)['csrf_token'] ? {} : [['Set-Cookie', csrfCookie()]];
    return json({ ok: true, ...info, totp_enabled: totpEnabled,
      telegram_chat_id: chatId || '', telegram_configured: !!(botToken && chatId),
      notify_email: notifyEmail || '',
      email_configured: !!(notifyEmail && env.RESEND_API_KEY && env.EMAIL_FROM),
      samples_hidden: hideSamples }, 200, extra);
  }
  if (path === '/api/admin/audit' && method === 'GET') {
    const { results } = await env.DB.prepare(
      'SELECT id, action, target, detail, created_at FROM audit_logs ORDER BY id DESC LIMIT 100'
    ).all();
    return json({ ok: true, logs: results });
  }
  if (path === '/api/admin/export/backup.json' && method === 'GET') {
    const [products, orders, items, settings] = await Promise.all([
      env.DB.prepare('SELECT * FROM products ORDER BY id ASC').all(),
      env.DB.prepare('SELECT * FROM orders ORDER BY id ASC').all(),
      env.DB.prepare('SELECT * FROM order_items ORDER BY id ASC').all(),
      env.DB.prepare("SELECT key, value FROM settings WHERE key NOT LIKE 'admin_%' ORDER BY key ASC").all(),
    ]);
    await audit(env, 'admin_export', 'backup.json', '');
    return new Response(JSON.stringify({
      exported_at: new Date().toISOString(),
      products: products.results, orders: orders.results,
      order_items: items.results, settings: settings.results,
    }, null, 2), {
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="shop-backup.json"',
        'Cache-Control': 'no-store', ...SECURITY_HEADERS,
      },
    });
  }
  if (path === '/api/admin/totp/setup' && method === 'POST') {
    if ((await getSetting(env, 'admin_totp_enabled')) === '1') return err('2FA đã bật. Tắt 2FA trước khi tạo mã mới.', 409);
    const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
    await setSetting(env, 'admin_totp_secret', secret);
    await setSetting(env, 'admin_totp_enabled', '0');
    await audit(env, 'admin_totp_setup', '', '');
    const info = await shopInfo(env);
    return json({ ok: true, secret,
      otpauth: 'otpauth://totp/' + encodeURIComponent(info.shop_name + ':admin')
        + '?secret=' + secret + '&issuer=' + encodeURIComponent(info.shop_name) + '&digits=6&period=30' });
  }
  if (path === '/api/admin/totp/enable' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    const secret = await getSetting(env, 'admin_totp_secret');
    if (!body || !secret || !(await verifyTotp(secret, body.code))) return err('Mã 2FA không đúng.', 403);
    await setSetting(env, 'admin_totp_enabled', '1');
    await audit(env, 'admin_totp_enable', '', '');
    return json({ ok: true, totp_enabled: true });
  }
  if (path === '/api/admin/totp/disable' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const stored = await getSetting(env, 'admin_password_hash');
    const check = await verifyPassword(typeof body.password === 'string' ? body.password : '', stored);
    if (!check.ok) return err('Mật khẩu không đúng.', 403);
    await env.DB.prepare("DELETE FROM settings WHERE key IN ('admin_totp_secret','admin_totp_enabled')").run();
    await audit(env, 'admin_totp_disable', '', '');
    return json({ ok: true, totp_enabled: false });
  }
  if (path === '/api/admin/stats' && method === 'GET') {
    const one = async (sql) => (await env.DB.prepare(sql).first()) || {};
    const products = await one('SELECT COUNT(*) AS n, SUM(CASE WHEN active=1 THEN 1 ELSE 0 END) AS active_n, SUM(CASE WHEN stock<=0 THEN 1 ELSE 0 END) AS out_n FROM products');
    const orders = await one("SELECT COUNT(*) AS n, SUM(CASE WHEN status='moi' THEN 1 ELSE 0 END) AS new_n, SUM(CASE WHEN status='hoan_thanh' THEN total ELSE 0 END) AS revenue_done, SUM(CASE WHEN status IN ('moi','da_xac_nhan','dang_giao') THEN total ELSE 0 END) AS revenue_pending FROM orders");
    return json({ ok: true, stats: {
      products: products.n || 0, products_active: products.active_n || 0, products_out_of_stock: products.out_n || 0,
      orders: orders.n || 0, orders_new: orders.new_n || 0,
      revenue_done: orders.revenue_done || 0, revenue_pending: orders.revenue_pending || 0,
    } });
  }
  if (path === '/api/admin/logout' && method === 'POST') {
    const token = parseCookies(request)['admin_session'];
    if (token) await env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').bind(await sha256(token)).run();
    await audit(env, 'admin_logout', '', '');
    return json({ ok: true }, 200, [
      ['Set-Cookie', 'admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0'],
      ['Set-Cookie', 'csrf_token=; Secure; SameSite=Strict; Path=/; Max-Age=0'],
    ]);
  }
  if (path === '/api/admin/password' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const stored = await getSetting(env, 'admin_password_hash');
    const check = await verifyPassword(typeof body.current === 'string' ? body.current : '', stored);
    if (!check.ok) return err('Mật khẩu hiện tại không đúng.', 403);
    if (typeof body.next !== 'string' || body.next.length < 8 || body.next.length > 200) return err('Mật khẩu mới cần từ 8 đến 200 ký tự.');
    await setSetting(env, 'admin_password_hash', await hashPassword(body.next));
    // Thu hồi mọi phiên cũ, cấp phiên mới cho trình duyệt hiện tại
    await env.DB.prepare('DELETE FROM admin_sessions').run();
    await audit(env, 'admin_password_change', '', 'revoked all sessions');
    return json({ ok: true }, 200, await createSession(env));
  }
  if (path === '/api/admin/settings' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const shopName = cleanStr(body.shop_name, 100);
    if (shopName.length < 2) return err('Tên shop quá ngắn.');
    const normalizePhone = (v) => {
      let d = cleanStr(v, 20).replace(/[^0-9+]/g, '');
      if (d.startsWith('+84')) d = '0' + d.slice(3);
      else if (d.startsWith('84') && d.length === 11) d = '0' + d.slice(2);
      return d;
    };
    const phone = normalizePhone(body.shop_phone);
    if (phone && !/^0[0-9]{9}$/.test(phone)) return err('Số điện thoại shop không hợp lệ.');
    const zalo = normalizePhone(body.shop_zalo || DEFAULT_ZALO);
    if (!/^0[0-9]{9}$/.test(zalo)) return err('Số Zalo CSKH không hợp lệ (10 số, bắt đầu bằng 0).');
    let shippingFee = '';
    if (body.shipping_fee !== null && body.shipping_fee !== '' && body.shipping_fee !== undefined) {
      const fee = toInt(body.shipping_fee);
      if (!Number.isInteger(fee) || fee < 0 || fee > 10000000) return err('Phí giao không hợp lệ.');
      shippingFee = String(fee);
    }
    const logoKey = body.shop_logo_key ? cleanStr(body.shop_logo_key, 200) : '';
    if (logoKey && !/^products\/[A-Za-z0-9._-]+$/.test(logoKey)) return err('Logo không hợp lệ.');
    await setSetting(env, 'shop_name', shopName);
    await setSetting(env, 'shop_phone', phone);
    await setSetting(env, 'shop_zalo', zalo);
    await setSetting(env, 'shop_address', cleanStr(body.shop_address, 300));
    await setSetting(env, 'shop_hours', cleanStr(body.shop_hours, 100));
    await setSetting(env, 'shop_logo_key', logoKey);
    await setSetting(env, 'shipping_fee', shippingFee);
    await setSetting(env, 'delivery_time', cleanStr(body.delivery_time, 200));
    await setSetting(env, 'return_window', cleanStr(body.return_window, 200));
    await setSetting(env, 'payment_methods', cleanStr(body.payment_methods, 300));
    await setSetting(env, 'turnstile_site_key', cleanStr(body.turnstile_site_key, 100));
    let freeThreshold = '';
    if (body.free_shipping_threshold !== null && body.free_shipping_threshold !== ''
        && body.free_shipping_threshold !== undefined) {
      const th = toInt(body.free_shipping_threshold);
      if (!Number.isInteger(th) || th < 0 || th > 100000000) return err('Ngưỡng miễn phí giao không hợp lệ.');
      freeThreshold = String(th);
    }
    const returnZalo = normalizePhone(body.return_zalo || '');
    if (returnZalo && !/^0[0-9]{9}$/.test(returnZalo)) return err('Số Zalo nhận đổi trả không hợp lệ.');
    await setSetting(env, 'delivery_area', cleanStr(body.delivery_area, 300));
    await setSetting(env, 'delivery_time_local', cleanStr(body.delivery_time_local, 200));
    await setSetting(env, 'delivery_time_province', cleanStr(body.delivery_time_province, 200));
    await setSetting(env, 'free_shipping_threshold', freeThreshold);
    await setSetting(env, 'return_zalo', returnZalo);
    await setSetting(env, 'return_shipping_fee_policy', cleanStr(body.return_shipping_fee_policy, 300));
    const chatId = cleanStr(body.telegram_chat_id, 40);
    if (chatId && !/^-?[0-9]{5,20}$/.test(chatId)) return err('Telegram chat ID không hợp lệ.');
    await setSetting(env, 'telegram_chat_id', chatId);
    const notifyEmail = cleanStr(body.notify_email, 200);
    if (notifyEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(notifyEmail)) return err('Email nhận thông báo không hợp lệ.');
    await setSetting(env, 'notify_email', notifyEmail);
    if (body.telegram_bot_token) {
      const token = cleanStr(body.telegram_bot_token, 200);
      if (!/^[0-9]{6,}:[A-Za-z0-9_-]{20,}$/.test(token)) return err('Telegram bot token không hợp lệ.');
      await setSetting(env, 'admin_telegram_bot_token', token);
    }
    if (body.clear_telegram_token) {
      await env.DB.prepare("DELETE FROM settings WHERE key = 'admin_telegram_bot_token'").run();
    }
    await audit(env, 'admin_settings', '', 'shop settings updated');
    return json({ ok: true, ...(await shopInfo(env)) });
  }

  if (path === '/api/admin/samples-visibility' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    await setSetting(env, 'samples_hidden', body.hidden ? '1' : '0');
    await audit(env, 'samples_visibility', '', body.hidden ? 'hidden' : 'shown');
    return json({ ok: true, samples_hidden: !!body.hidden });
  }
  if (path === '/api/admin/products' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM products ORDER BY sort ASC, id ASC').all();
    return json({ ok: true, products: results.map((r) => ({ ...publicProduct(r), price: r.price, compare_price: r.compare_price, stock: r.stock, description: r.description, variants: r.variants || '', fuel_status: r.fuel_status || '', image_key: r.image_key, image_keys: productImages(r), active: !!r.active, status: r.status || 'selling', sort: r.sort })) });
  }
  if (path === '/api/admin/products' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const v = validateProduct(body);
    if (v.error) return err(v.error);
    const res = await env.DB.prepare(
      'INSERT INTO products (name, category, price, compare_price, stock, description, variants, fuel_status, image_key, images, is_sample, active, status, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(v.name, v.category, v.price, v.comparePrice, v.stock, v.description, v.variants, v.fuelStatus,
      v.imageKey, JSON.stringify(v.imageKeys), v.isSample, v.active, v.status, v.sort).run();
    await audit(env, 'product_create', String(res.meta.last_row_id), v.name + ' [' + v.status + ']');
    return json({ ok: true, id: res.meta.last_row_id });
  }
  const productMatch = path.match(/^\/api\/admin\/products\/(\d+)$/);
  if (productMatch && method === 'PUT') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const v = validateProduct(body);
    if (v.error) return err(v.error);
    const res = await env.DB.prepare(
      "UPDATE products SET name=?, category=?, price=?, compare_price=?, stock=?, description=?, variants=?, fuel_status=?, image_key=?, images=?, is_sample=?, active=?, status=?, sort=?, updated_at=datetime('now') WHERE id=?"
    ).bind(v.name, v.category, v.price, v.comparePrice, v.stock, v.description, v.variants, v.fuelStatus,
      v.imageKey, JSON.stringify(v.imageKeys), v.isSample, v.active, v.status, v.sort, Number(productMatch[1])).run();
    if (!res.meta || res.meta.changes !== 1) return err('Không tìm thấy sản phẩm.', 404);
    await audit(env, 'product_update', productMatch[1], v.name);
    return json({ ok: true });
  }
  if (productMatch && method === 'DELETE') {
    const res = await env.DB.prepare('DELETE FROM products WHERE id = ?').bind(Number(productMatch[1])).run();
    if (!res.meta || res.meta.changes !== 1) return err('Không tìm thấy sản phẩm.', 404);
    await audit(env, 'product_delete', productMatch[1], '');
    return json({ ok: true });
  }

  const dupMatch = path.match(/^\/api\/admin\/products\/(\d+)\/duplicate$/);
  if (dupMatch && method === 'POST') {
    const src = await env.DB.prepare('SELECT * FROM products WHERE id = ?').bind(Number(dupMatch[1])).first();
    if (!src) return err('Không tìm thấy sản phẩm.', 404);
    const res = await env.DB.prepare(
      "INSERT INTO products (name, category, price, compare_price, stock, description, variants, fuel_status, image_key, images, is_sample, active, status, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'draft', ?)"
    ).bind((src.name + ' (bản sao)').slice(0, 200), src.category, src.price, src.compare_price, src.stock,
      src.description, src.variants, src.fuel_status, src.image_key, src.images, src.is_sample, src.sort).run();
    await audit(env, 'product_duplicate', dupMatch[1], 'new=' + res.meta.last_row_id);
    return json({ ok: true, id: res.meta.last_row_id });
  }
  if (path === '/api/admin/export/products.csv' && method === 'GET') {
    await audit(env, 'admin_export', 'products.csv', '');
    const { results } = await env.DB.prepare('SELECT * FROM products ORDER BY sort ASC, id ASC').all();
    return csvResponse('san-pham.csv', [
      ['id', 'ten', 'danh_muc', 'gia_vnd', 'gia_goc_vnd', 'ton_kho', 'mo_ta', 'mau_loai', 'mau', 'trang_thai', 'url'],
      ...results.map((r) => [r.id, r.name, catOf(r.category).name, r.price == null ? '' : r.price,
        r.compare_price == null ? '' : r.compare_price, r.stock, r.description, r.variants || '',
        r.is_sample ? 'Mẫu' : '', r.status || 'selling', productPath(r)]),
    ]);
  }
  if (path === '/api/admin/export/orders.csv' && method === 'GET') {
    await audit(env, 'admin_export', 'orders.csv', '');
    const { results: orders } = await env.DB.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 1000').all();
    const { results: items } = await env.DB.prepare('SELECT * FROM order_items ORDER BY id ASC').all();
    const byOrder = {};
    for (const it of items) (byOrder[it.order_id] = byOrder[it.order_id] || []).push(it.name + ' x' + it.qty);
    return csvResponse('don-hang.csv', [
      ['ma_don', 'ngay_tao', 'khach', 'sdt', 'dia_chi', 'ghi_chu', 'san_pham', 'tong_vnd', 'trang_thai'],
      ...orders.map((o) => [o.code, o.created_at, o.customer_name, o.phone, o.address, o.note, (byOrder[o.id] || []).join('; '), o.total, o.status]),
    ]);
  }

  if (path === '/api/admin/upload' && method === 'POST') {
    if (!(await rateLimit(env, 'upload:admin', 40, 86400))) return err('Đã đạt giới hạn 40 ảnh/ngày.', 429);
    const declared = Number(request.headers.get('Content-Length') || 0);
    if (declared > 6 * 1024 * 1024) return err('Ảnh tối đa 5MB.', 413);
    const form = await request.formData().catch(() => null);
    const file = form && form.get('file');
    if (!file || typeof file === 'string') return err('Chưa chọn ảnh.');
    if (file.size > 5 * 1024 * 1024) return err('Ảnh tối đa 5MB.', 413);
    const raw = await file.arrayBuffer();
    // Kiểm tra nội dung thật bằng magic bytes, không tin Content-Type/đuôi file (chặn SVG/script giả ảnh)
    const sniffed = sniffImage(raw);
    const types = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif' };
    if (!types[sniffed]) return err('File không phải ảnh JPG/PNG/WebP/GIF thật.');
    const dims = imageDimensions(raw, sniffed);
    if (dims && (dims.w > 8000 || dims.h > 8000 || dims.w * dims.h > 40000000)) {
      return err('Ảnh quá lớn (tối đa 8000×8000, 40 megapixel).');
    }
    const cleaned = stripImageMetadata(raw, sniffed);
    const key = 'products/' + randomToken(16) + '.' + types[sniffed];
    await env.IMAGES.put(key, cleaned, { httpMetadata: { contentType: sniffed } });
    await audit(env, 'admin_upload', key, sniffed + ' ' + cleaned.byteLength + ' bytes');
    return json({ ok: true, image_key: key, image_url: '/img/' + key });
  }

  if (path === '/api/admin/orders' && method === 'GET') {
    const status = url.searchParams.get('status') || '';
    const q = cleanStr(url.searchParams.get('q') || '', 100);
    let sql = 'SELECT * FROM orders WHERE 1=1';
    const binds = [];
    if (ORDER_STATUSES.includes(status)) { sql += ' AND status = ?'; binds.push(status); }
    if (q) {
      const like = '%' + q.replace(/[%_\\]/g, '\\$&') + '%';
      sql += " AND (code LIKE ? ESCAPE '\\' OR phone LIKE ? ESCAPE '\\' OR customer_name LIKE ? ESCAPE '\\')";
      binds.push(like, like, like);
    }
    sql += ' ORDER BY id DESC LIMIT 200';
    const { results: orders } = await env.DB.prepare(sql).bind(...binds).all();
    let items = [];
    if (orders.length) {
      const marks = orders.map(() => '?').join(',');
      items = (await env.DB.prepare(
        'SELECT * FROM order_items WHERE order_id IN (' + marks + ') ORDER BY id ASC'
      ).bind(...orders.map((o) => o.id)).all()).results;
    }
    const byOrder = {};
    for (const it of items) (byOrder[it.order_id] = byOrder[it.order_id] || []).push(it);
    return json({ ok: true, orders: orders.map((o) => ({ ...o, items: byOrder[o.id] || [] })) });
  }
  const orderMatch = path.match(/^\/api\/admin\/orders\/(\d+)$/);
  if (orderMatch && method === 'PATCH') {
    const body = await readJson(request).catch(() => null);
    if (!body || !ORDER_STATUSES.includes(body.status)) return err('Trạng thái không hợp lệ.');
    const order = await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(Number(orderMatch[1])).first();
    if (!order) return err('Không tìm thấy đơn.', 404);
    const { results: items } = await env.DB.prepare(
      'SELECT * FROM order_items WHERE order_id = ? AND product_id IS NOT NULL'
    ).bind(order.id).all();
    if (body.status === 'huy' && order.status !== 'huy' && !order.stock_restored) {
      // Hủy đơn: hoàn tồn kho đúng một lần (cờ stock_restored chống hoàn hai lần)
      const claim = await env.DB.prepare(
        'UPDATE orders SET stock_restored = 1 WHERE id = ? AND stock_restored = 0'
      ).bind(order.id).run();
      if (claim.meta && claim.meta.changes === 1) {
        for (const it of items) {
          await env.DB.prepare('UPDATE products SET stock = stock + ? WHERE id = ?').bind(it.qty, it.product_id).run();
        }
      }
    } else if (body.status !== 'huy' && order.status === 'huy' && order.stock_restored) {
      // Mở lại đơn đã hủy: trừ tồn lại, không đủ tồn thì giữ nguyên trạng thái hủy
      const deducted = [];
      for (const it of items) {
        const res = await env.DB.prepare(
          'UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?'
        ).bind(it.qty, it.product_id, it.qty).run();
        if (!res.meta || res.meta.changes !== 1) {
          for (const d of deducted) {
            await env.DB.prepare('UPDATE products SET stock = stock + ? WHERE id = ?').bind(d.qty, d.product_id).run();
          }
          return err('Không đủ tồn kho để mở lại đơn này.');
        }
        deducted.push(it);
      }
      await env.DB.prepare('UPDATE orders SET stock_restored = 0 WHERE id = ?').bind(order.id).run();
    }
    const res = await env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?')
      .bind(body.status, order.id).run();
    if (!res.meta || res.meta.changes !== 1) return err('Không tìm thấy đơn.', 404);
    await audit(env, 'order_status', orderMatch[1], order.status + ' -> ' + body.status);
    return json({ ok: true });
  }

  return err('Không tìm thấy.', 404);
}

// ---------- giao diện ----------
const PAGE = `<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
__SEO_HEAD__
<style>
:root{--bg:#f6f4f0;--card:#fff;--ink:#1c1a17;--muted:#6f6a61;--line:#e5e0d6;--accent:#8a5a2b;--accent2:#6d451f;--danger:#b3261e;--ok:#1e7d32}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink)}
a{color:var(--accent2)}button{font:inherit;cursor:pointer}
.warn{background:#2b2118;color:#f5e6d3;text-align:center;padding:8px 12px;font-size:13px;font-weight:600}
header{background:var(--card);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:20}
.hwrap{max-width:1100px;margin:0 auto;padding:12px 16px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.logo{font-size:20px;font-weight:800;margin-right:auto}
.search{flex:1;min-width:160px}.search input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:10px;font-size:15px}
.cartbtn{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:10px 16px;font-weight:700;min-height:44px}
main{max-width:1100px;margin:0 auto;padding:16px}
.hero{background:linear-gradient(135deg,#3a2c1e,#8a5a2b);color:#fff;border-radius:16px;padding:22px;margin-bottom:16px}
.hero h1{margin:0 0 6px;font-size:24px}.hero p{margin:0;opacity:.92}
.prelaunch{background:#fff3d6;border:1px solid #e3c878;color:#6b4e12;border-radius:14px;padding:14px 16px;margin-bottom:16px;font-weight:700;line-height:1.5}
.samplenote{font-size:13px;font-weight:700;color:#7a4d16;background:#f3e2c7;border-radius:8px;padding:6px 9px}
.chips{display:flex;gap:8px;flex-wrap:wrap;padding:4px 0 12px}
.chip{white-space:nowrap;border:1px solid var(--line);background:var(--card);border-radius:999px;padding:9px 14px;min-height:40px}
.chip.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden;display:flex;flex-direction:column}
.thumb{aspect-ratio:4/3;background:#efe7da;display:flex;align-items:center;justify-content:center;font-size:34px;font-weight:800;color:var(--accent)}
.thumb img{width:100%;height:100%;object-fit:cover}
.cbody{padding:12px;display:flex;flex-direction:column;gap:6px;flex:1}
.cname{font-weight:700;line-height:1.3}
.cdesc{color:var(--muted);font-size:13px;line-height:1.4;flex:1}
.price{font-size:17px;font-weight:800;color:var(--accent2)}
.noprice{font-size:14px;font-weight:700;color:var(--muted)}
.badge{display:inline-block;background:#f3e2c7;color:#7a4d16;border-radius:6px;padding:1px 7px;font-size:12px;font-weight:700}
.stock{font-size:12px;color:var(--muted)}
.add{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:11px;font-weight:700;min-height:44px;width:100%}
.add:disabled{background:#c9c2b4;cursor:not-allowed}
footer{max-width:1100px;margin:24px auto;padding:16px;color:var(--muted);font-size:13px;border-top:1px solid var(--line)}
.overlay{position:fixed;inset:0;background:rgba(20,15,10,.72);z-index:50;display:flex;align-items:center;justify-content:center;padding:16px}
.gate{background:#fff;border-radius:16px;max-width:420px;width:100%;padding:24px;text-align:center}
.gate h2{margin:0 0 10px}.gate .big{font-size:44px;font-weight:900;color:var(--danger)}
.gate button{width:100%;padding:13px;border-radius:10px;border:0;font-weight:700;min-height:48px;margin-top:10px}
.gate .yes{background:var(--accent);color:#fff}.gate .no{background:#eee7db}
.drawer{position:fixed;inset:0;z-index:40;display:none}
.drawer.open{display:block}
.scrim{position:absolute;inset:0;background:rgba(20,15,10,.5)}
.panel{position:absolute;right:0;top:0;bottom:0;width:min(430px,100%);background:#fff;overflow-y:auto;padding:18px}
.panel h2{margin:0 40px 12px 0}
.close{position:absolute;top:12px;right:12px;border:0;background:#eee7db;border-radius:50%;width:38px;height:38px;font-size:17px}
.line{display:flex;gap:10px;align-items:center;border-bottom:1px solid var(--line);padding:10px 0}
.line .grow{flex:1}.qty{display:flex;align-items:center;gap:6px}
.qty button{width:34px;height:34px;border-radius:8px;border:1px solid var(--line);background:#fff;font-weight:800}
.total{font-size:18px;font-weight:800;text-align:right;margin:14px 0}
form label{display:block;font-weight:600;margin:12px 0 5px;font-size:14px}
form input,form textarea,form select{width:100%;padding:11px;border:1px solid var(--line);border-radius:10px;font:inherit}
.check{display:flex;gap:9px;align-items:flex-start;margin:14px 0;font-size:14px}
.check input{width:20px;height:20px;margin-top:1px}
.submit{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:14px;width:100%;font-weight:800;min-height:50px}
.msg{border-radius:10px;padding:12px;margin:12px 0;font-size:14px;display:none}
.msg.err{background:#fdecea;color:var(--danger);display:block}
.msg.ok{background:#e6f4ea;color:var(--ok);display:block}
.hidden{display:none!important}
.adminbar{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
.adminbar button{border:1px solid var(--line);background:#fff;border-radius:10px;padding:10px 14px;font-weight:700;min-height:44px}
.adminbar button.on{background:var(--accent);color:#fff}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{padding:9px;border-bottom:1px solid var(--line);text-align:left;font-size:14px;vertical-align:top}
.small{font-size:12px;color:var(--muted)}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:4px 0 14px}
.toolbar select{padding:10px;border:1px solid var(--line);border-radius:10px;background:#fff;min-height:44px;font:inherit}
.toolbar .check{margin:0}
.chip{text-decoration:none;color:var(--ink);display:inline-flex;align-items:center}
.card .thumb{position:relative}
.fav{position:absolute;top:8px;right:8px;width:38px;height:38px;border-radius:50%;border:1px solid var(--line);background:#fff;font-size:17px;line-height:1}
.fav.on{color:#c21807;border-color:#e8b4ac;background:#fff3f1}
.cname a{color:var(--ink);text-decoration:none}
.cardbtns{display:flex;flex-direction:column;gap:8px}.cardbtns .add,.cardbtns .detailbtn{width:100%;white-space:normal;line-height:1.35}
.detailbtn{border:1px solid var(--accent);color:var(--accent2);background:#fff;border-radius:10px;padding:11px 14px;font-weight:700;min-height:44px}
.intro{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-top:22px;line-height:1.65}
.intro h2{margin-top:0;font-size:19px}
.footlinks{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0}
.crumb{font-size:13px;color:var(--muted);margin-bottom:10px}
.detailimg{aspect-ratio:4/3;background:#efe7da;border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:44px;font-weight:800;color:var(--accent);overflow:hidden;margin-bottom:14px}
.detailimg img{width:100%;height:100%;object-fit:cover}
.relgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-top:10px}
.statgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.stat{background:#fff;border:1px solid var(--line);border-radius:12px;padding:14px}
.stat b{font-size:21px;display:block}
.compare{color:var(--muted);text-decoration:line-through;font-size:14px;font-weight:600;margin-left:8px}.variants{font-size:13px;color:var(--muted)}.thumbs{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.thumbs figure{margin:0;text-align:center}.thumbs img{width:76px;height:76px;object-fit:cover;border-radius:10px;border:2px solid var(--line)}.thumbs figure.cover img{border-color:var(--accent)}.thumbs button{border:1px solid var(--line);background:#fff;border-radius:8px;padding:5px 8px;font-size:12px;font-weight:700}.gallery{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}.gallery img{width:72px;height:72px;object-fit:cover;border-radius:10px;border:2px solid var(--line);cursor:pointer}.preview{max-width:220px;border-radius:10px;border:1px solid var(--line);margin-top:8px}
.remove{border:0;background:none;color:var(--danger);font-weight:700;padding:6px}
@media(max-width:560px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.hero h1{font-size:20px}.chips{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;padding-bottom:10px}.chip{flex:0 0 auto}.cardbtns .add,.cardbtns .detailbtn{padding:10px 8px;font-size:14px}}
.logo img{height:38px;width:auto;display:block;border-radius:8px}
#adminView form{margin-bottom:28px}#adminView form .submit{margin-top:18px}
body.admin-page #ageGate,body.admin-page .cartbtn,body.admin-page .search,body.admin-page .zalo-wrap{display:none!important}
__ZALO_CSS__
</style>
</head>
<body class="__BODY_CLASS__">
<div class="warn">⚠ Cảnh báo: Thuốc lá có hại cho sức khỏe. Shop chỉ bán phụ kiện và thảo mộc, không bán thuốc lá. Chỉ dành cho người đủ 18 tuổi.</div>
<header><div class="hwrap">
  <a class="logo" id="shopName" href="/" style="color:var(--ink);text-decoration:none">__LOGO_HTML__</a>
  <div class="search"><input id="search" type="search" list="suggestList" placeholder="Tìm bật lửa, gạt tàn, hộp đựng…" aria-label="Tìm sản phẩm" autocomplete="off"><datalist id="suggestList"></datalist></div>
  <a href="/tra-cuu-don" style="font-weight:700;white-space:nowrap">Tra cứu đơn</a>
  <button class="cartbtn" id="cartBtn">Giỏ hàng (<span id="cartCount">0</span>)</button>
</div></header>

<main id="shopView">
  <section class="hero">
    <h1 id="heroTitle">__HERO_TITLE__</h1>
    <p id="heroDesc">__HERO_DESC__</p>
  </section>
  __PRELAUNCH_BANNER__
  <nav class="chips" id="chips" aria-label="Danh mục phụ kiện"></nav>
  <div class="toolbar">
    <label for="sortSel" style="font-weight:600">Sắp xếp</label>
    <select id="sortSel" aria-label="Sắp xếp sản phẩm">
      <option value="mac-dinh">Mặc định</option>
      <option value="gia-tang">Giá thấp → cao</option>
      <option value="gia-giam">Giá cao → thấp</option>
      <option value="moi-nhat">Mới nhất</option>
    </select>
    <label class="check"><input type="checkbox" id="inStock"> <span>Chỉ còn hàng</span></label>
    <label class="check"><input type="checkbox" id="favOnly"> <span>Yêu thích</span></label>
  </div>
  <div class="msg err" id="catWarn"></div>
  <h2 id="gridTitle" style="font-size:19px;margin:6px 0 12px">Sản phẩm</h2>
  <section class="grid" id="grid" aria-live="polite"></section>
  <p id="empty" class="hidden">Không tìm thấy sản phẩm phù hợp.</p>
  <section id="recentWrap" class="hidden">
    <h2 style="font-size:19px">Đã xem gần đây</h2>
    <div class="grid" id="recentGrid"></div>
  </section>
  __INTRO_HTML__
  __SSR_LINKS__
</main>

<main id="adminView" class="hidden">
  <h1>Quản trị cửa hàng</h1>
  <div id="adminAuth">
    <form id="loginForm">
      <h2>Đăng nhập admin</h2>
      <label for="loginPass">Mật khẩu</label><input type="password" id="loginPass" autocomplete="current-password">
      <label for="loginTotp">Mã 2FA (chỉ nhập nếu đã bật xác thực 2 lớp)</label>
      <input id="loginTotp" inputmode="numeric" autocomplete="one-time-code">
      <div id="turnstileLogin"></div>
      <div class="msg" id="loginMsg"></div>
      <button class="submit" type="submit">Đăng nhập</button>
    </form>
    <form id="activateForm" style="margin-top:28px">
      <h2>Kích hoạt admin lần đầu</h2>
      <p class="small">Nhập mã kích hoạt một lần được cấp riêng và đặt mật khẩu admin của bạn.</p>
      <label for="actCode">Mã kích hoạt</label><input id="actCode" autocomplete="off">
      <label for="actPass">Mật khẩu mới (tối thiểu 8 ký tự)</label><input type="password" id="actPass" autocomplete="new-password">
      <div class="msg" id="actMsg"></div>
      <button class="submit" type="submit">Kích hoạt</button>
    </form>
  </div>
  <div id="adminMain" class="hidden">
    <div class="adminbar">
      <button data-tab="products" class="on">Sản phẩm</button>
      <button data-tab="orders">Đơn hàng</button>
      <button data-tab="settings">Cài đặt</button>
      <button data-tab="audit">Nhật ký</button>
      <button id="logoutBtn">Đăng xuất</button>
    </div>
    <div class="statgrid" id="adminStats" aria-label="Thống kê nhanh"></div>
    <section id="tab-products">
      <form id="productForm">
        <h2 id="pfTitle">Thêm sản phẩm</h2>
        <input type="hidden" id="pfId"><input type="hidden" id="pfImageKey">
        <label for="pfName">Tên sản phẩm</label>
        <input id="pfName" placeholder="Vd: Gạt tàn gốm có nắp, đường kính 12 cm">
        <p class="small">Gợi ý đặt tên: [Loại] + [chất liệu/kiểu] + [điểm chính].</p>
        <label for="pfCategory">Danh mục</label><select id="pfCategory"></select>
        <label for="pfPrice">Giá bán (VNĐ)</label><input id="pfPrice" type="number" min="0" step="1000">
        <label for="pfComparePrice">Giá gốc (VNĐ, để trống nếu không có)</label><input id="pfComparePrice" type="number" min="0" step="1000">
        <label for="pfStock">Tồn kho</label><input id="pfStock" type="number" min="0" value="0">
        <label for="pfVariants">Màu / loại (vd: Đen, Bạc, Vàng — khách ghi chú khi đặt)</label><input id="pfVariants">
        <label for="pfDesc">Mô tả</label>
        <textarea id="pfDesc" rows="6" placeholder="Chất liệu: ...&#10;Kích thước, trọng lượng: ...&#10;Màu/loại: ...&#10;Trong hộp gồm: ...&#10;Lưu ý sử dụng: ..."></textarea>
        <label for="pfImage">Ảnh sản phẩm (chọn nhiều ảnh từ điện thoại, web tự nén trước khi tải lên)</label>
        <input id="pfImage" type="file" accept="image/jpeg,image/png,image/webp,image/gif" multiple>
        <div class="thumbs" id="pfThumbs"></div>
        <p class="small">Ảnh đầu tiên là ảnh bìa. Bấm "Làm bìa" để đổi ảnh bìa, "Xóa" để bỏ ảnh.
        Gợi ý ảnh: 1 ảnh bìa nền sáng, 2 góc khác, 1 ảnh cận chất liệu, 1 ảnh thấy kích thước; nên dùng ảnh vuông.</p>
        <label for="pfFuel">Bật lửa: đã có sẵn gas/xăng chưa? (chỉ áp dụng danh mục Bật lửa)</label>
        <select id="pfFuel">
          <option value="">Không áp dụng / chưa ghi</option>
          <option value="co-gas">Đã có sẵn gas</option>
          <option value="chua-gas">Chưa có gas (khách tự nạp)</option>
          <option value="co-xang">Đã có sẵn xăng</option>
          <option value="chua-xang">Chưa có xăng (khách tự nạp)</option>
        </select>
        <p class="small">Lưu ý vận chuyển: bật lửa đã có gas/xăng là hàng dễ cháy, một số đơn vị
        vận chuyển có thể từ chối hoặc hạn chế tuyến. Ghi rõ tình trạng để khách biết trước.</p>
        <label for="pfStatus">Trạng thái</label>
        <select id="pfStatus">
          <option value="draft">Nháp (chưa hiện trên web, được thiếu giá/ảnh)</option>
          <option value="selling" selected>Đang bán (hiện trên web + sitemap)</option>
          <option value="hidden">Ẩn (không hiện trên web)</option>
        </select>
        <label for="pfSort">Thứ tự hiển thị</label><input id="pfSort" type="number" value="0">
        <label class="check"><input type="checkbox" id="pfSample"> <span>Là sản phẩm mẫu (Sắp bán, không đặt được)</span></label>
        <div class="msg" id="pfMsg"></div>
        <button class="submit" type="submit">Lưu sản phẩm</button>
        <button type="button" id="pfReset" style="width:100%;padding:11px;margin-top:8px;border-radius:10px;border:1px solid var(--line);background:#fff">Hủy sửa / thêm mới</button>
      </form>
      <h2>Danh sách sản phẩm</h2>
      <p><a id="exportProducts" href="/api/admin/export/products.csv" download>⬇ Xuất CSV sản phẩm</a>
      · <button type="button" id="toggleSamples" style="font-weight:700">Ẩn toàn bộ hàng mẫu</button></p>
      <div style="overflow-x:auto"><table><thead><tr><th>Tên</th><th>Danh mục</th><th>Giá</th><th>Tồn</th><th>Trạng thái</th><th></th></tr></thead><tbody id="adminProducts"></tbody></table></div>
    </section>
    <section id="tab-orders" class="hidden">
      <h2>Đơn hàng</h2>
      <div class="toolbar">
        <select id="orderStatusFilter" aria-label="Lọc đơn theo trạng thái">
          <option value="">Tất cả trạng thái</option>
          <option value="moi">Mới</option><option value="da_xac_nhan">Đã xác nhận</option>
          <option value="dang_giao">Đang giao</option>
          <option value="hoan_thanh">Hoàn tất</option><option value="huy">Hủy (hoàn tồn kho)</option>
        </select>
        <input id="orderSearch" type="search" placeholder="Tìm mã đơn / SĐT / tên khách" aria-label="Tìm đơn hàng"
          style="flex:1;min-width:180px;padding:10px;border:1px solid var(--line);border-radius:10px">
        <a id="exportOrders" href="/api/admin/export/orders.csv" download style="font-weight:700">⬇ Xuất CSV đơn</a>
      </div>
      <div style="overflow-x:auto"><table><thead><tr><th>Mã đơn</th><th>Khách</th><th>Sản phẩm</th><th>Tổng</th><th>Trạng thái</th></tr></thead><tbody id="adminOrders"></tbody></table></div>
    </section>
    <section id="tab-audit" class="hidden">
      <h2>Nhật ký quản trị</h2>
      <p class="small">Đăng nhập, thay đổi sản phẩm/đơn/cài đặt và xuất dữ liệu gần nhất.</p>
      <div style="overflow-x:auto"><table><thead><tr><th>Thời gian</th><th>Hành động</th><th>Đối tượng</th><th>Chi tiết</th></tr></thead>
      <tbody id="adminAudit"></tbody></table></div>
    </section>
    <section id="tab-settings" class="hidden">
      <form id="settingsForm"><h2>Thông tin cửa hàng</h2>
        <label for="setShopName">Tên shop hiển thị trên web</label><input id="setShopName" placeholder="Vd: Shop phụ kiện ABC">
        <label for="setLogo">Logo shop (ảnh, để trống nếu giữ logo hiện tại)</label>
        <input id="setLogo" type="file" accept="image/jpeg,image/png,image/webp,image/gif">
        <img id="setLogoPreview" class="preview hidden" alt="Xem trước logo shop">
        <input type="hidden" id="setLogoKey">
        <label for="setShopPhone">Số điện thoại liên hệ (để trống nếu chưa có)</label><input id="setShopPhone" inputmode="tel" placeholder="09xxxxxxxx">
        <label for="setShopZalo">Số Zalo CSKH (hiện nút Zalo + mã QR trên web)</label><input id="setShopZalo" inputmode="tel">
        <label for="setShopAddress">Địa chỉ shop (để trống nếu chưa có)</label><input id="setShopAddress" placeholder="Số nhà, đường, phường/xã, quận/huyện, tỉnh/thành">
        <label for="setShopHours">Giờ làm việc (từ–đến, các ngày)</label><input id="setShopHours" placeholder="Vd: 8h–22h, thứ 2 đến chủ nhật">
        <label for="setShippingFee">Phí giao hàng (VNĐ, để trống = shop xác nhận khi gọi điện)</label>
        <input id="setShippingFee" type="number" min="0" step="1000">
        <label for="setDeliveryArea">Khu vực giao hàng</label>
        <input id="setDeliveryArea" placeholder="Vd: Giao toàn quốc / chỉ nội thành Hà Nội và TP.HCM">
        <label for="setDeliveryLocal">Thời gian giao nội thành</label>
        <input id="setDeliveryLocal" placeholder="Vd: 1–2 ngày">
        <label for="setDeliveryProvince">Thời gian giao tỉnh khác</label>
        <input id="setDeliveryProvince" placeholder="Vd: 3–5 ngày">
        <label for="setDeliveryTime">Thời gian giao chung (nếu không tách nội thành/tỉnh)</label><input id="setDeliveryTime" placeholder="Vd: 1–3 ngày">
        <label for="setFreeThreshold">Ngưỡng miễn phí giao (VNĐ, tùy chọn, để trống = không áp dụng)</label>
        <input id="setFreeThreshold" type="number" min="0" step="10000" placeholder="Vd: 500000">
        <label for="setReturnWindow">Hạn đổi trả (vd: 7 ngày kể từ khi nhận hàng)</label><input id="setReturnWindow">
        <label for="setReturnZalo">Zalo nhận đổi trả (để trống = dùng Zalo CSKH)</label><input id="setReturnZalo" inputmode="tel" placeholder="09xxxxxxxx">
        <label for="setReturnFee">Phí gửi đổi hàng: lỗi do shop / khách chịu thế nào</label>
        <input id="setReturnFee" placeholder="Vd: Lỗi do shop: shop chịu phí gửi đổi. Đổi do khách: khách chịu phí gửi.">
        <label for="setPaymentMethods">Cách thanh toán</label>
        <input id="setPaymentMethods" placeholder="Vd: COD (trả khi nhận hàng), chuyển khoản sau khi shop xác nhận đơn">
        <label for="setTurnstile">Turnstile site key (chống bot, để trống = tắt)</label><input id="setTurnstile">
        <h3 style="margin:22px 0 4px">Báo đơn mới</h3>
        <p class="small" id="notifyState">Đang kiểm tra trạng thái thông báo…</p>
        <label for="setTelegramToken">Telegram bot token (để trống = giữ nguyên; token chỉ lưu phía server, không hiện lại)</label>
        <input id="setTelegramToken" type="password" autocomplete="off" placeholder="123456:ABC-DEF...">
        <label for="setTelegramChat">Telegram chat ID nhận báo đơn</label><input id="setTelegramChat" inputmode="numeric">
        <label class="check"><input type="checkbox" id="clearTelegramToken"> <span>Xóa Telegram bot token đã lưu</span></label>
        <label for="setNotifyEmail">Email nhận báo đơn (cần cấu hình dịch vụ gửi email phía server)</label>
        <input id="setNotifyEmail" type="email" autocomplete="email">
        <div class="msg" id="setMsg"></div>
        <button class="submit" type="submit">Lưu cài đặt</button>
      </form>
      <section style="margin-top:28px"><h2>Sao lưu dữ liệu</h2>
        <p class="small">Tải bản sao lưu sản phẩm, đơn hàng và cài đặt (không gồm mật khẩu/phiên đăng nhập).
        Web cũng tự sao lưu hằng tuần vào kho ảnh riêng tư của shop.</p>
        <p><a id="exportBackup" href="/api/admin/export/backup.json" download style="font-weight:700">⬇ Tải bản sao lưu (JSON)</a></p>
      </section>
      <section style="margin-top:28px"><h2>Xác thực 2 lớp (2FA) cho admin</h2>
        <p class="small" id="totpState">Đang kiểm tra trạng thái 2FA…</p>
        <div id="totpSetupBox" class="hidden">
          <p class="small">Thêm mã bí mật này vào ứng dụng xác thực (Google Authenticator/Authy) bằng khóa thủ công,
          rồi nhập mã 6 số để bật. Lưu mã bí mật ở nơi an toàn, không chia sẻ.</p>
          <p><code id="totpSecret" style="word-break:break-all"></code></p>
          <label for="totpCode">Mã 6 số từ ứng dụng</label><input id="totpCode" inputmode="numeric" autocomplete="one-time-code">
          <button class="submit" type="button" id="totpEnableBtn">Bật 2FA</button>
        </div>
        <button class="submit" type="button" id="totpSetupBtn">Tạo mã 2FA</button>
        <div id="totpDisableBox" class="hidden">
          <label for="totpDisablePass">Mật khẩu admin (để tắt 2FA)</label>
          <input type="password" id="totpDisablePass" autocomplete="current-password">
          <button class="submit" type="button" id="totpDisableBtn">Tắt 2FA</button>
        </div>
        <div class="msg" id="totpMsg"></div>
      </section>
      <form id="passwordForm" style="margin-top:28px"><h2>Đổi mật khẩu admin</h2>
        <label for="pwCurrent">Mật khẩu hiện tại</label><input type="password" id="pwCurrent" autocomplete="current-password">
        <label for="pwNext">Mật khẩu mới</label><input type="password" id="pwNext" autocomplete="new-password">
        <div class="msg" id="pwMsg"></div>
        <button class="submit" type="submit">Đổi mật khẩu</button>
      </form>
    </section>
  </div>
</main>

<footer>
  <p><strong>Cảnh báo sức khỏe:</strong> Thuốc lá có hại cho sức khỏe, gây nghiện và nhiều bệnh nghiêm trọng.
  Shop chỉ bán phụ kiện và thảo mộc cho người đủ 18 tuổi, không bán thuốc lá, thuốc lá điện tử, thuốc lá nung nóng, shisha hay nicotine.</p>
  __FOOTER_CONTACT__
  <nav class="footlinks" aria-label="Thông tin shop">
    <a href="/huong-dan-mua-hang">Hướng dẫn mua hàng</a>
    <a href="/giao-hang-doi-tra">Giao hàng &amp; đổi trả</a>
    <a href="/faq">Câu hỏi thường gặp</a>
    <a href="/tra-cuu-don">Tra cứu đơn hàng</a>
    <a href="/dieu-khoan">Điều khoản</a>
    <a href="/bao-mat">Bảo mật</a>
  </nav>
  <p id="shopInfoLine">__SHOP_INFO_LINE__</p>
</footer>

<div class="overlay" id="ageGate">
  <div class="gate" role="dialog" aria-modal="true" aria-labelledby="ageTitle">
    <div class="big">18+</div>
    <h2 id="ageTitle">Xác nhận độ tuổi</h2>
    <p>Trang này bán phụ kiện và thảo mộc, không bán thuốc lá. Thuốc lá có hại cho sức khỏe và trang chỉ dành cho người đủ 18 tuổi.</p>
    <button class="yes" id="ageYes">Tôi đã đủ 18 tuổi</button>
    <button class="no" id="ageNo">Tôi chưa đủ 18 tuổi</button>
    <p class="small hidden" id="ageBlocked">Bạn chưa đủ tuổi để vào trang này. Vui lòng đóng trang.</p>
  </div>
</div>

<div class="drawer" id="cartDrawer" aria-hidden="true">
  <div class="scrim" id="cartScrim"></div>
  <aside class="panel">
    <button class="close" id="cartClose" aria-label="Đóng giỏ hàng">✕</button>
    <h2>Giỏ hàng</h2>
    <p class="small">⚠ Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.</p>
    <div id="cartLines"></div>
    <div class="total">Tổng cộng: <span id="cartTotal">0₫</span></div>
    <form id="orderForm">
      <h2>Thông tin đặt hàng</h2>
      <p class="small">Đặt hàng trên web để nhận mã đơn. Shop sẽ gọi điện xác nhận phí giao và thời gian giao trước khi gửi.</p>
      <label for="oName">Họ tên</label><input id="oName" autocomplete="name" required>
      <label for="oPhone">Số điện thoại</label><input id="oPhone" autocomplete="tel" inputmode="tel" placeholder="09xxxxxxxx" required>
      <label for="oAddress">Địa chỉ giao hàng</label><textarea id="oAddress" rows="2" autocomplete="street-address" required></textarea>
      <label for="oNote">Ghi chú (không bắt buộc)</label><textarea id="oNote" rows="2"></textarea>
      <label class="check"><input type="checkbox" id="oAge"> <span>Tôi xác nhận đã đủ 18 tuổi và hiểu cảnh báo sức khỏe về thuốc lá.</span></label>
      <div id="turnstileOrder"></div>
      <div class="msg" id="orderMsg"></div>
      <button class="submit" type="submit" id="orderSubmit">Đặt hàng</button>
    </form>
  </aside>
</div>

<div class="drawer" id="detailDrawer" aria-hidden="true">
  <div class="scrim" id="detailScrim"></div>
  <aside class="panel" role="dialog" aria-modal="true" aria-labelledby="detailName">
    <button class="close" id="detailClose" aria-label="Đóng chi tiết sản phẩm">✕</button>
    <div id="detailBody"></div>
  </aside>
</div>
__ZALO_WIDGET__
<script>
"use strict";
var INITIAL = __INITIAL_JSON__;
var CATS = __CATEGORIES_JSON__;
var state = { products: [], category: INITIAL.category || "all", q: "", sort: "mac-dinh",
  inStock: false, favOnly: false, cart: {}, favs: {}, recent: [], cartNotice: "" };
try { state.cart = JSON.parse(localStorage.getItem("cart") || "{}") || {}; } catch (e) { state.cart = {}; }
try { state.favs = JSON.parse(localStorage.getItem("favs") || "{}") || {}; } catch (e) { state.favs = {}; }
try { state.recent = JSON.parse(localStorage.getItem("recent") || "[]") || []; } catch (e) { state.recent = []; }
(function initFromUrl(){
  var u = new URLSearchParams(location.search);
  state.q = u.get("q") || "";
  if (["gia-tang","gia-giam","moi-nhat"].indexOf(u.get("sort")) >= 0) state.sort = u.get("sort");
  state.inStock = u.get("con-hang") === "1";
})();
function syncUrl(){
  if (location.pathname.indexOf("/p/") === 0 || location.pathname === "/admin") return;
  var path = state.category === "all" ? "/" : "/danh-muc/" + state.category;
  var u = new URLSearchParams();
  if (state.q) u.set("q", state.q);
  if (state.sort !== "mac-dinh") u.set("sort", state.sort);
  if (state.inStock) u.set("con-hang", "1");
  var qs = u.toString();
  history.replaceState(null, "", path + (qs ? "?" + qs : ""));
}
function saveFavs(){ try { localStorage.setItem("favs", JSON.stringify(state.favs)); } catch(e){} }
function pushRecent(id){
  state.recent = [id].concat(state.recent.filter(function(x){ return x !== id; })).slice(0, 8);
  try { localStorage.setItem("recent", JSON.stringify(state.recent)); } catch(e){}
}

function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function money(n){return Number(n||0).toLocaleString("vi-VN") + "₫";}
function catName(id){for(var i=0;i<CATS.length;i++)if(CATS[i].id===id)return CATS[i].name;return id;}
function saveCart(){try{localStorage.setItem("cart",JSON.stringify(state.cart));}catch(e){}}
var SHOP = {};
function csrfToken(){
  var m = document.cookie.match(/(?:^|; )csrf_token=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : "";
}
function adminFetch(url, opts){
  opts = opts || {};
  opts.headers = opts.headers || {};
  if (opts.method && opts.method !== "GET") opts.headers["X-CSRF-Token"] = csrfToken();
  return fetch(url, opts);
}
function refreshExportLinks(){
  var t = csrfToken();
  [["exportProducts","/api/admin/export/products.csv"],["exportOrders","/api/admin/export/orders.csv"],
   ["exportBackup","/api/admin/export/backup.json"]].forEach(function(pair){
    var a = document.getElementById(pair[0]);
    if (a) a.href = pair[1] + "?csrf=" + encodeURIComponent(t);
  });
}
function cartQty(){var n=0;for(var k in state.cart)n+=state.cart[k];return n;}
function productById(id){for(var i=0;i<state.products.length;i++)if(state.products[i].id===id)return state.products[i];return null;}

function renderChips(){
  var html = '<a class="chip' + (state.category==="all"?" on":"") + '" href="/" data-cat="all">Tất cả phụ kiện</a>';
  CATS.forEach(function(c){
    html += '<a class="chip' + (state.category===c.id?" on":"") + '" href="/danh-muc/' + c.id + '" data-cat="' + c.id + '">' + esc(c.name) + '</a>';
  });
  document.getElementById("chips").innerHTML = html;
  var cat = CATS.filter(function(c){ return c.id === state.category; })[0];
  if (!INITIAL.product_id) document.getElementById("heroTitle").textContent = cat ? cat.name : "Phụ kiện và thảo mộc";
  document.getElementById("gridTitle").textContent = cat ? cat.name : "Tất cả phụ kiện";
  var warn = document.getElementById("catWarn");
  if (state.category === "thao-moc") {
    warn.textContent = "⚠ Chỉ dành cho người đủ 18 tuổi. Shop không bán thuốc lá, thuốc lá điện tử, thuốc lá nung nóng, shisha hay nicotine.";
    warn.style.display = "block";
  } else { warn.style.display = "none"; }
}

function cardHtml(p){
  var canBuy = !p.is_sample && p.price !== null && p.price !== undefined && p.stock > 0;
  var thumb = p.image_url
    ? '<img src="' + esc(p.image_url) + '" alt="' + esc(p.name) + '" loading="lazy" width="400" height="300">'
    : esc(catName(p.category).charAt(0));
  var price = p.is_sample
    ? '<div class="samplenote">Sắp bán</div>'
    : (p.price === null || p.price === undefined)
    ? '<div class="noprice">Chưa có giá — chưa bán</div>'
    : '<div class="price">' + money(p.price)
      + (p.compare_price && p.compare_price > p.price
          ? '<span class="compare">' + money(p.compare_price) + '</span>' : '') + '</div>';
  var fav = !!state.favs[p.id];
  return '<article class="card"><div class="thumb">' + thumb
    + '<button class="fav' + (fav ? " on" : "") + '" data-fav="' + p.id + '" aria-label="'
    + (fav ? "Bỏ yêu thích " : "Yêu thích ") + esc(p.name) + '" aria-pressed="' + fav + '">' + (fav ? "♥" : "♡") + '</button></div>'
    + '<div class="cbody"><h3 class="cname" style="margin:0;font-size:15px"><a href="' + esc(p.url) + '" data-detail="' + p.id + '">'
    + esc(p.name) + '</a></h3>'
    + (p.is_sample ? '' : '<div class="cdesc">' + esc(p.description) + '</div>')
    + (!p.is_sample && p.variants ? '<div class="variants">Màu/loại: ' + esc(p.variants) + '</div>' : '') + price
    + '<div class="stock">' + (p.is_sample ? "Chưa mở bán" : (p.stock > 0 ? "Còn " + p.stock + " sản phẩm" : "Hết hàng")) + ' · '
    + '<a href="/danh-muc/' + p.category + '">' + esc(catName(p.category)) + '</a></div>'
    + '<div class="cardbtns"><button class="detailbtn" data-detail="' + p.id + '">Chi tiết</button>'
    + '<button class="add" data-add="' + p.id + '"' + (canBuy ? "" : " disabled") + '>'
    + (p.is_sample ? "Sắp bán" : (canBuy ? "Thêm vào giỏ" : (p.stock <= 0 ? "Hết hàng" : "Chưa đặt được"))) + '</button></div></div></article>';
}
function renderRecent(){
  var list = state.recent.map(productById).filter(Boolean)
    .filter(function(p){ return p.category !== "thao-moc"; }).slice(0, 4);
  document.getElementById("recentWrap").classList.toggle("hidden", list.length === 0);
  document.getElementById("recentGrid").innerHTML = list.map(cardHtml).join("");
}
function renderGrid(){
  var list = state.products.filter(function(p){
    if (state.favOnly && !state.favs[p.id]) return false;
    if (state.category === "all") return p.category !== "thao-moc";
    return p.category === state.category;
  });
  document.getElementById("empty").classList.toggle("hidden", list.length > 0);
  document.getElementById("empty").textContent = state.favOnly
    ? "Chưa có sản phẩm yêu thích nào. Bấm ♡ trên sản phẩm để lưu lại."
    : "Không tìm thấy sản phẩm phù hợp.";
  document.getElementById("grid").innerHTML = list.map(cardHtml).join("");
  renderRecent();
}

function pruneSampleCart(){
  var removed = [];
  Object.keys(state.cart).forEach(function(k){
    var p = productById(Number(k));
    if (p && p.is_sample) { removed.push(p.name); delete state.cart[k]; }
  });
  if (removed.length) {
    state.cartNotice = "Đã loại khỏi giỏ sản phẩm sắp bán (chưa đặt được): " + removed.join(", ") + ".";
    saveCart();
  }
  return removed;
}
function renderCart(){
  pruneSampleCart();
  document.getElementById("cartCount").textContent = cartQty();
  var total = 0, html = "";
  Object.keys(state.cart).forEach(function(k){
    var p = productById(Number(k)); if (!p) return;
    var qty = state.cart[k]; total += (p.price || 0) * qty;
    html += '<div class="line"><div class="grow"><strong>' + esc(p.name) + '</strong><br>'
      + '<span class="small">' + money(p.price) + '</span></div>'
      + '<div class="qty"><button data-dec="' + p.id + '" aria-label="Giảm">−</button><span>' + qty + '</span>'
      + '<button data-inc="' + p.id + '" aria-label="Tăng">+</button></div>'
      + '<strong>' + money((p.price || 0) * qty) + '</strong>'
      + '<button class="remove" data-remove="' + p.id + '" aria-label="Xóa ' + esc(p.name) + ' khỏi giỏ">Xóa</button></div>';
  });
  document.getElementById("cartLines").innerHTML =
    (state.cartNotice ? '<p class="samplenote">' + esc(state.cartNotice) + '</p>' : '')
    + (html || '<p>Giỏ hàng đang trống.</p>')
    + (html ? '<p style="text-align:right"><button class="remove" id="clearCart">Xóa toàn bộ giỏ</button></p>'
      + '<p class="small">Tạm tính chưa gồm phí giao hàng (shop xác nhận khi liên hệ).</p>' : '');
  document.getElementById("cartTotal").textContent = money(total);
  var submitBtn = document.getElementById("orderSubmit");
  if (submitBtn) submitBtn.disabled = !html;
  saveCart();
}

function loadProducts(){
  var params = new URLSearchParams();
  if (state.q) params.set("q", state.q);
  if (state.sort !== "mac-dinh") params.set("sort", state.sort);
  if (state.inStock) params.set("in_stock", "1");
  fetch("/api/products?" + params.toString()).then(function(r){return r.json();}).then(function(d){
    if (d.ok) { state.products = d.products; renderGrid(); renderCart(); }
  }).catch(function(){});
}
function fillSettings(d){
  SHOP = d;
  var set = function(id, v){ var el = document.getElementById(id); if (el) el.value = v == null ? "" : v; };
  set("setShopName", d.shop_name); set("setShopPhone", d.shop_phone);
  set("setShopZalo", d.shop_zalo); set("setShopAddress", d.shop_address);
  set("setShopHours", d.shop_hours); set("setShippingFee", d.shipping_fee);
  set("setDeliveryTime", d.delivery_time); set("setReturnWindow", d.return_window);
  set("setPaymentMethods", d.payment_methods); set("setTurnstile", d.turnstile_site_key);
  set("setDeliveryArea", d.delivery_area); set("setDeliveryLocal", d.delivery_time_local);
  set("setDeliveryProvince", d.delivery_time_province); set("setFreeThreshold", d.free_shipping_threshold);
  set("setReturnZalo", d.return_zalo); set("setReturnFee", d.return_shipping_fee_policy);
  set("setLogoKey", d.shop_logo_key);
  var pv = document.getElementById("setLogoPreview");
  if (pv && d.shop_logo_url) { pv.src = d.shop_logo_url; pv.classList.remove("hidden"); }
  if (typeof d.totp_enabled === "boolean") renderTotpState(d.totp_enabled);
  var ns = document.getElementById("notifyState");
  if (ns && (typeof d.telegram_configured === "boolean" || typeof d.email_configured === "boolean")) {
    var parts = [];
    parts.push(d.telegram_configured ? "Telegram: ĐÃ BẬT báo đơn mới." : "Telegram: chưa bật thông báo.");
    parts.push(d.email_configured ? "Email: ĐÃ BẬT báo đơn mới."
      : "Email: chưa bật thông báo (cần email nhận + dịch vụ gửi email phía server).");
    ns.textContent = parts.join(" ");
    set("setTelegramChat", d.telegram_chat_id); set("setNotifyEmail", d.notify_email);
  }
  var tg = document.getElementById("toggleSamples");
  if (tg && typeof d.samples_hidden === "boolean") {
    tg.setAttribute("data-hidden", d.samples_hidden ? "1" : "0");
    tg.textContent = d.samples_hidden ? "Hiện lại hàng mẫu" : "Ẩn toàn bộ hàng mẫu";
  }
}
function loadShop(){
  fetch("/api/shop").then(function(r){return r.json();}).then(function(d){
    if (d.ok && d.shop_name) {
      SHOP = d;
      var logo = document.getElementById("shopName");
      if (!d.shop_logo_url) logo.textContent = d.shop_name;
      fillSettings(d);
      maybeLoadTurnstile(d.turnstile_site_key);
    }
  }).catch(function(){});
}
var turnstileLoaded = false;
function maybeLoadTurnstile(siteKey){
  if (!siteKey || turnstileLoaded) return;
  turnstileLoaded = true;
  var sc = document.createElement("script");
  sc.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
  sc.async = true;
  sc.onload = function(){
    ["turnstileOrder", "turnstileLogin"].forEach(function(id){
      var el = document.getElementById(id);
      if (el && window.turnstile) window.turnstile.render(el, { sitekey: siteKey });
    });
  };
  document.head.appendChild(sc);
}
function turnstileToken(containerId){
  var el = document.getElementById(containerId);
  var input = el ? el.querySelector('input[name="cf-turnstile-response"]') : null;
  return input ? input.value : "";
}

// age gate
(function(){
  var gate = document.getElementById("ageGate");
  if (location.pathname === "/admin") { gate.style.display = "none"; return; }
  var ok = false;
  try { ok = localStorage.getItem("age_ok") === "1"; } catch(e){}
  if (ok) gate.style.display = "none";
  else {
    document.body.style.overflow = "hidden";
    var yes = document.getElementById("ageYes");
    if (yes) yes.focus();
  }
  document.getElementById("ageYes").addEventListener("click", function(){
    try { localStorage.setItem("age_ok", "1"); } catch(e){}
    gate.style.display = "none";
    document.body.style.overflow = "";
  });
  document.getElementById("ageNo").addEventListener("click", function(){
    document.getElementById("ageBlocked").classList.remove("hidden");
    document.getElementById("ageYes").disabled = true;
  });
})();

document.getElementById("chips").addEventListener("click", function(e){
  var b = e.target.closest("[data-cat]"); if (!b) return;
  e.preventDefault();
  state.category = b.getAttribute("data-cat"); renderChips(); renderGrid(); syncUrl();
});
document.getElementById("sortSel").addEventListener("change", function(e){
  state.sort = e.target.value; syncUrl(); loadProducts();
});
document.getElementById("inStock").addEventListener("change", function(e){
  state.inStock = e.target.checked; syncUrl(); loadProducts();
});
document.getElementById("favOnly").addEventListener("change", function(e){
  state.favOnly = e.target.checked; renderGrid();
});
var searchTimer = null, suggestTimer = null;
var searchInput = document.getElementById("search");
searchInput.value = state.q;
searchInput.addEventListener("input", function(e){
  clearTimeout(searchTimer); clearTimeout(suggestTimer);
  var v = e.target.value.trim();
  suggestTimer = setTimeout(function(){
    if (v.length < 2) { document.getElementById("suggestList").innerHTML = ""; return; }
    fetch("/api/suggest?q=" + encodeURIComponent(v)).then(function(r){ return r.json(); }).then(function(d){
      if (!d.ok) return;
      document.getElementById("suggestList").innerHTML = d.suggestions.map(function(x){
        return '<option value="' + esc(x.name) + '"></option>';
      }).join("");
    }).catch(function(){});
  }, 200);
  searchTimer = setTimeout(function(){ state.q = v; syncUrl(); loadProducts(); }, 300);
});
function addToCart(id, qty, btn){
  var p = productById(Number(id));
  if (!p || p.is_sample || p.price === null || p.price === undefined || p.stock <= 0) return;
  var next = (state.cart[id] || 0) + qty;
  if (p && p.stock > 0 && next > p.stock) next = p.stock;
  state.cart[id] = next; renderCart();
  if (btn) { var old = btn.textContent; btn.textContent = "Đã thêm ✓";
    setTimeout(function(){ btn.textContent = old; }, 900); }
}
function gridClick(e){
  var fav = e.target.closest("[data-fav]");
  if (fav) {
    var fid = fav.getAttribute("data-fav");
    if (state.favs[fid]) delete state.favs[fid]; else state.favs[fid] = 1;
    saveFavs(); renderGrid(); return;
  }
  var det = e.target.closest("[data-detail]");
  if (det) { e.preventDefault(); openDetail(Number(det.getAttribute("data-detail"))); return; }
  var b = e.target.closest("[data-add]"); if (!b || b.disabled) return;
  addToCart(b.getAttribute("data-add"), 1, b);
}
document.getElementById("grid").addEventListener("click", gridClick);
document.getElementById("recentGrid").addEventListener("click", gridClick);

// ---------- chi tiết sản phẩm ----------
var detailDrawer = document.getElementById("detailDrawer");
var detailQty = 1, detailId = null;
function closeDetail(){ detailDrawer.classList.remove("open"); detailDrawer.setAttribute("aria-hidden","true"); }
document.getElementById("detailClose").addEventListener("click", closeDetail);
document.getElementById("detailScrim").addEventListener("click", closeDetail);
function openDetail(id){
  detailId = id; detailQty = 1; pushRecent(id);
  var body = document.getElementById("detailBody");
  body.innerHTML = "<p>Đang tải…</p>";
  detailDrawer.classList.add("open"); detailDrawer.setAttribute("aria-hidden","false");
  fetch("/api/products/" + id).then(function(r){ return r.json(); }).then(function(d){
    if (!d.ok) { body.innerHTML = "<p>" + esc(d.error || "Không tìm thấy sản phẩm.") + "</p>"; return; }
    var p = d.product;
    if (!productById(p.id)) state.products.push(p);
    var canBuy = !p.is_sample && p.price !== null && p.price !== undefined && p.stock > 0;
    var fav = !!state.favs[p.id];
    body.innerHTML =
      '<nav class="crumb" aria-label="Đường dẫn"><a href="/">Trang chủ</a> › '
      + '<a href="/danh-muc/' + p.category + '">' + esc(catName(p.category)) + '</a> › ' + esc(p.name) + '</nav>'
      + '<div class="detailimg">' + (p.image_url
          ? '<img id="detailMainImg" src="' + esc(p.image_url) + '" alt="' + esc(p.name) + '" width="600" height="450">'
          : esc(catName(p.category).charAt(0))) + '</div>'
      + (p.image_urls && p.image_urls.length > 1
          ? '<div class="gallery">' + p.image_urls.map(function(u){
              return '<img src="' + esc(u) + '" alt="' + esc(p.name) + '" loading="lazy" data-gallery="' + esc(u) + '">';
            }).join("") + '</div>' : '')
      + '<h2 id="detailName" style="margin:0 0 8px">' + esc(p.name) + '</h2>'
      + (p.category === "thao-moc" ? '<p class="small">⚠ Chỉ dành cho người đủ 18 tuổi. Shop không bán thuốc lá, thuốc lá điện tử, thuốc lá nung nóng, shisha hay nicotine.</p>' : '')
      + (p.is_sample ? '' : '<p style="line-height:1.6">' + esc(p.description || "Chưa có mô tả chi tiết.") + '</p>')
      + (p.is_sample
          ? '<div class="samplenote">Sắp bán</div>'
          : ((p.price !== null && p.price !== undefined)
          ? '<div class="price" style="font-size:22px">' + money(p.price)
            + (p.compare_price && p.compare_price > p.price
                ? '<span class="compare">' + money(p.compare_price) + '</span>' : '') + '</div>'
            + (p.variants ? '<p class="variants">Màu/loại: ' + esc(p.variants) + ' (ghi chú lựa chọn khi đặt hàng)</p>' : '')
            + (p.fuel_status ? '<p class="variants">' + esc({
                "co-gas": "Đã có sẵn gas. Lưu ý: hàng dễ cháy, một số đơn vị vận chuyển có thể hạn chế tuyến giao.",
                "chua-gas": "Chưa có gas, khách tự nạp trước khi dùng.",
                "co-xang": "Đã có sẵn xăng. Lưu ý: hàng dễ cháy, một số đơn vị vận chuyển có thể hạn chế tuyến giao.",
                "chua-xang": "Chưa có xăng, khách tự nạp trước khi dùng."
              }[p.fuel_status] || "") + '</p>' : '')
          : '<div class="noprice">Chưa có giá — chưa bán</div>'))
      + '<p class="stock">' + (p.is_sample ? "Chưa mở bán" : (p.stock > 0 ? "Còn " + p.stock + " sản phẩm" : "Hết hàng")) + '</p>'
      + '<div class="qty" style="margin:12px 0"><span style="font-weight:600;margin-right:4px">Số lượng</span>'
      + '<button id="dqDec" aria-label="Giảm số lượng">−</button><span id="dqVal">1</span>'
      + '<button id="dqInc" aria-label="Tăng số lượng">+</button></div>'
      + '<button class="submit" id="detailAdd"' + (canBuy ? "" : " disabled") + '>'
      + (p.is_sample ? "Sắp bán" : (canBuy ? "Thêm vào giỏ" : "Chưa đặt được")) + '</button>'
      + '<div style="display:flex;gap:8px;margin-top:10px">'
      + '<button class="detailbtn" id="detailFav" style="flex:1">' + (fav ? "♥ Đã yêu thích" : "♡ Yêu thích") + '</button>'
      + '<button class="detailbtn" id="detailShare" style="flex:1">Chia sẻ / copy link</button></div>'
      + '<div class="msg" id="detailMsg"></div>'
      + (d.related && d.related.length
          ? '<h3>Sản phẩm liên quan</h3><div class="relgrid">' + d.related.slice(0,4).map(cardHtml).join("") + '</div>' : '');
    var dq = document.getElementById("dqVal");
    document.getElementById("dqDec").addEventListener("click", function(){
      detailQty = Math.max(1, detailQty - 1); dq.textContent = detailQty; });
    document.getElementById("dqInc").addEventListener("click", function(){
      detailQty = Math.min(p.stock || 1, detailQty + 1); dq.textContent = detailQty; });
    document.getElementById("detailAdd").addEventListener("click", function(){
      addToCart(p.id, detailQty, this); });
    document.getElementById("detailFav").addEventListener("click", function(){
      if (state.favs[p.id]) delete state.favs[p.id]; else state.favs[p.id] = 1;
      saveFavs(); renderGrid(); openDetail(p.id); });
    document.getElementById("detailShare").addEventListener("click", function(){
      var link = location.origin + p.url;
      if (navigator.share) { navigator.share({ title: p.name, url: link }).catch(function(){}); }
      else if (navigator.clipboard) {
        navigator.clipboard.writeText(link).then(function(){
          showMsg("detailMsg", "Đã copy link sản phẩm: " + link, true); });
      } else { showMsg("detailMsg", link, true); }
    });
    body.querySelector(".relgrid") && body.querySelector(".relgrid").addEventListener("click", gridClick);
    body.querySelectorAll("[data-gallery]").forEach(function(img){
      img.addEventListener("click", function(){
        var main = document.getElementById("detailMainImg");
        if (main) main.src = img.getAttribute("data-gallery");
      });
    });
    renderRecent();
  }).catch(function(){ body.innerHTML = "<p>Lỗi mạng, vui lòng thử lại.</p>"; });
}

var drawer = document.getElementById("cartDrawer");
function openCart(){ drawer.classList.add("open"); drawer.setAttribute("aria-hidden","false"); renderCart(); }
function closeCart(){ drawer.classList.remove("open"); drawer.setAttribute("aria-hidden","true"); }
document.getElementById("cartBtn").addEventListener("click", openCart);
document.getElementById("cartClose").addEventListener("click", closeCart);
document.getElementById("cartScrim").addEventListener("click", closeCart);
document.getElementById("cartLines").addEventListener("click", function(e){
  if (e.target.id === "clearCart") { state.cart = {}; renderCart(); return; }
  var inc = e.target.closest("[data-inc]"), dec = e.target.closest("[data-dec]"),
      rem = e.target.closest("[data-remove]");
  if (rem) delete state.cart[rem.getAttribute("data-remove")];
  if (inc) { var i = inc.getAttribute("data-inc");
    var p = productById(Number(i));
    state.cart[i] = Math.min(p && p.stock > 0 ? p.stock : 999, (state.cart[i] || 0) + 1); }
  if (dec) { var d = dec.getAttribute("data-dec"); state.cart[d] = (state.cart[d] || 0) - 1; if (state.cart[d] <= 0) delete state.cart[d]; }
  renderCart();
});

function showMsg(id, text, ok){
  var el = document.getElementById(id);
  el.textContent = text; el.className = "msg " + (ok ? "ok" : "err");
}
document.getElementById("orderForm").addEventListener("submit", function(e){
  e.preventDefault();
  var removedSamples = pruneSampleCart();
  if (removedSamples.length) {
    renderCart();
    showMsg("orderMsg", "Đã loại khỏi giỏ sản phẩm sắp bán (chưa đặt được): "
      + removedSamples.join(", ") + ". Vui lòng kiểm tra lại giỏ rồi bấm Đặt hàng.", false);
    return;
  }
  var items = Object.keys(state.cart).map(function(k){ return { id: Number(k), qty: state.cart[k] }; });
  if (!items.length) { showMsg("orderMsg", "Giỏ hàng đang trống.", false); return; }
  var custName = document.getElementById("oName").value.trim();
  var custPhone = document.getElementById("oPhone").value.replace(/[\s.]/g, "");
  var custAddr = document.getElementById("oAddress").value.trim();
  if (custName.length < 2) { showMsg("orderMsg", "Vui lòng nhập họ tên người nhận.", false); return; }
  if (!/^0[235789]\d{8}$/.test(custPhone)) {
    showMsg("orderMsg", "Số điện thoại chưa đúng: cần 10 số bắt đầu bằng 0 (vd 09xxxxxxxx).", false); return; }
  if (custAddr.length < 5) { showMsg("orderMsg", "Vui lòng nhập địa chỉ giao hàng đầy đủ.", false); return; }
  if (!document.getElementById("oAge").checked) { showMsg("orderMsg", "Bạn cần xác nhận đã đủ 18 tuổi.", false); return; }
  var summary = items.map(function(it){
    var p = productById(it.id); return p ? (p.name + " ×" + it.qty) : "";
  }).filter(Boolean).join(", ");
  var btn = document.getElementById("orderSubmit"); btn.disabled = true;
  var idem = "";
  try {
    idem = sessionStorage.getItem("order_idem") || "";
    if (!idem) {
      idem = "ord-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 14);
      sessionStorage.setItem("order_idem", idem);
    }
  } catch(e) { idem = "ord-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 14); }
  fetch("/api/orders", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: document.getElementById("oName").value,
      phone: document.getElementById("oPhone").value,
      address: document.getElementById("oAddress").value,
      note: document.getElementById("oNote").value,
      age_confirmed: true, items: items, idempotency_key: idem,
      turnstile_token: turnstileToken("turnstileOrder")
    })
  }).then(function(r){ return r.json(); }).then(function(d){
    btn.disabled = false;
    if (d.ok) {
      try { sessionStorage.removeItem("order_idem"); } catch(e) {}
      state.cart = {}; renderCart(); loadProducts();
      var el = document.getElementById("orderMsg");
      el.className = "msg ok";
      el.innerHTML = "Đặt hàng thành công!<br><strong>Mã đơn: " + esc(d.code) + "</strong> · Tổng: "
        + money(d.total) + "<br>" + esc(summary)
        + '<br>Shop sẽ gọi điện xác nhận phí giao và thời gian giao.'
        + (SHOP.payment_methods ? ' Cách thanh toán: ' + esc(SHOP.payment_methods) + '.' : '')
        + ' Bạn tra cứu trạng thái tại <a href="/tra-cuu-don">Tra cứu đơn hàng</a> bằng mã đơn + số điện thoại.';
      e.target.reset();
    } else { showMsg("orderMsg", d.error || "Đặt hàng thất bại.", false); }
  }).catch(function(){ btn.disabled = false; showMsg("orderMsg", "Lỗi mạng, vui lòng thử lại.", false); });
});

// ---------- admin ----------
var isAdminPage = location.pathname === "/admin";
if (isAdminPage) {
  document.getElementById("shopView").classList.add("hidden");
  document.getElementById("adminView").classList.remove("hidden");
  document.getElementById("pfCategory").innerHTML = CATS.map(function(c){
    return '<option value="' + c.id + '">' + esc(c.name) + '</option>';
  }).join("");
  checkAdmin();
}
function checkAdmin(){
  fetch("/api/admin/status").then(function(r){ return r.json(); }).then(function(d){
    if (d.ok && d.activated) document.getElementById("activateForm").classList.add("hidden");
  }).catch(function(){});
  fetch("/api/admin/me").then(function(r){ return r.json(); }).then(function(d){
    if (d.ok) {
      document.getElementById("adminAuth").classList.add("hidden");
      document.getElementById("adminMain").classList.remove("hidden");
      fillSettings(d); refreshExportLinks();
      loadAdminProducts(); loadAdminOrders(); loadAdminStats(); loadAdminAudit();
    }
  }).catch(function(){});
}
function loadAdminAudit(){
  fetch("/api/admin/audit").then(function(r){ return r.json(); }).then(function(d){
    if (!d.ok) return;
    document.getElementById("adminAudit").innerHTML = d.logs.map(function(l){
      return "<tr><td>" + esc(l.created_at) + "</td><td>" + esc(l.action) + "</td><td>"
        + esc(l.target) + "</td><td>" + esc(l.detail) + "</td></tr>";
    }).join("") || '<tr><td colspan="4">Chưa có nhật ký.</td></tr>';
  }).catch(function(){});
}
function renderTotpState(enabled){
  var st = document.getElementById("totpState");
  if (!st) return;
  st.textContent = enabled
    ? "2FA đang BẬT: đăng nhập admin cần thêm mã 6 số từ ứng dụng xác thực."
    : "2FA đang tắt. Bật để đăng nhập admin cần thêm mã 6 số từ ứng dụng xác thực.";
  document.getElementById("totpSetupBtn").classList.toggle("hidden", !!enabled);
  document.getElementById("totpDisableBox").classList.toggle("hidden", !enabled);
  if (enabled) document.getElementById("totpSetupBox").classList.add("hidden");
}
document.getElementById("loginForm").addEventListener("submit", function(e){
  e.preventDefault();
  fetch("/api/admin/login", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ password: document.getElementById("loginPass").value, totp: document.getElementById("loginTotp").value.trim(), turnstile_token: turnstileToken("turnstileLogin") }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) checkAdmin(); else showMsg("loginMsg", d.error || "Đăng nhập thất bại.", false);
    });
});
document.getElementById("activateForm").addEventListener("submit", function(e){
  e.preventDefault();
  fetch("/api/admin/activate", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ code: document.getElementById("actCode").value.trim(),
      password: document.getElementById("actPass").value }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) checkAdmin(); else showMsg("actMsg", d.error || "Kích hoạt thất bại.", false);
    });
});
document.getElementById("logoutBtn").addEventListener("click", function(){
  adminFetch("/api/admin/logout", { method:"POST" }).then(function(){ location.reload(); });
});
document.querySelector(".adminbar").addEventListener("click", function(e){
  var b = e.target.closest("[data-tab]"); if (!b) return;
  document.querySelectorAll(".adminbar [data-tab]").forEach(function(x){ x.classList.toggle("on", x === b); });
  ["products","orders","settings","audit"].forEach(function(t){
    document.getElementById("tab-" + t).classList.toggle("hidden", t !== b.getAttribute("data-tab"));
  });
});

function loadAdminStats(){
  fetch("/api/admin/stats").then(function(r){return r.json();}).then(function(d){
    if (!d.ok) return;
    var t = d.stats;
    document.getElementById("adminStats").innerHTML =
      '<div class="stat"><span class="small">Sản phẩm đang bán</span><b>' + t.products_active + "/" + t.products + '</b>'
      + '<span class="small">Hết hàng: ' + t.products_out_of_stock + '</span></div>'
      + '<div class="stat"><span class="small">Đơn mới chờ xử lý</span><b>' + t.orders_new + '</b>'
      + '<span class="small">Tổng đơn: ' + t.orders + '</span></div>'
      + '<div class="stat"><span class="small">Doanh thu đơn hoàn thành</span><b>' + money(t.revenue_done) + '</b></div>'
      + '<div class="stat"><span class="small">Giá trị đơn đang chờ/giao</span><b>' + money(t.revenue_pending) + '</b></div>';
  }).catch(function(){});
}
var adminProducts = [];
var pfImageKeys = [];
function renderPfThumbs(){
  var box = document.getElementById("pfThumbs");
  if (!box) return;
  box.innerHTML = pfImageKeys.map(function(k, i){
    return '<figure class="' + (i === 0 ? "cover" : "") + '"><img src="/img/' + esc(k) + '" alt="Ảnh sản phẩm">'
      + '<figcaption>' + (i === 0 ? '<span class="small">Ảnh bìa</span>'
          : '<button type="button" data-cover="' + i + '">Làm bìa</button>')
      + ' <button type="button" data-rmimg="' + i + '">Xóa</button></figcaption></figure>';
  }).join("");
  document.getElementById("pfImageKey").value = pfImageKeys[0] || "";
}
document.getElementById("pfThumbs").addEventListener("click", function(e){
  var cover = e.target.closest("[data-cover]"), rm = e.target.closest("[data-rmimg]");
  if (cover) {
    var i = Number(cover.getAttribute("data-cover"));
    pfImageKeys.unshift(pfImageKeys.splice(i, 1)[0]);
  }
  if (rm) pfImageKeys.splice(Number(rm.getAttribute("data-rmimg")), 1);
  renderPfThumbs();
});
// Nén ảnh phía trình duyệt trước upload: tối đa 1600px, JPEG chất lượng 0.82
function compressImage(file){
  return new Promise(function(resolve){
    if (!/^image\/(jpeg|png|webp)$/.test(file.type)) { resolve(file); return; }
    var url = URL.createObjectURL(file);
    var img = new Image();
    img.onload = function(){
      URL.revokeObjectURL(url);
      var scale = Math.min(1, 1600 / Math.max(img.width, img.height));
      if (scale === 1 && file.size < 600000) { resolve(file); return; }
      var canvas = document.createElement("canvas");
      canvas.width = Math.round(img.width * scale);
      canvas.height = Math.round(img.height * scale);
      canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
      canvas.toBlob(function(blob){
        resolve(blob ? new File([blob], "anh-san-pham.jpg", { type: "image/jpeg" }) : file);
      }, "image/jpeg", 0.82);
    };
    img.onerror = function(){ URL.revokeObjectURL(url); resolve(file); };
    img.src = url;
  });
}
function loadAdminProducts(){
  fetch("/api/admin/products").then(function(r){return r.json();}).then(function(d){
    if (!d.ok) return;
    adminProducts = d.products;
    document.getElementById("adminProducts").innerHTML = d.products.map(function(p){
      var st = p.is_sample ? "Mẫu — Sắp bán"
        : p.status === "draft" ? "Nháp"
        : p.status === "hidden" ? "Đang ẩn"
        : (p.stock > 0 ? "Đang bán" : "Hết hàng");
      return "<tr><td><strong>" + esc(p.name) + "</strong></td><td>" + esc(catName(p.category))
        + "</td><td>" + (p.price === null ? "—" : money(p.price)) + "</td><td>" + p.stock + "</td>"
        + "<td>" + st + "</td>"
        + '<td><button data-edit="' + p.id + '">Sửa</button> <button data-dup="' + p.id + '">Nhân bản</button> '
        + '<a href="' + esc(p.url) + '?preview=1" target="_blank" rel="noopener"><button type="button">Xem trước</button></a> '
        + '<button data-del="' + p.id + '">Xóa</button></td></tr>';
    }).join("");
  });
}
document.getElementById("adminProducts").addEventListener("click", function(e){
  var ed = e.target.closest("[data-edit]"), del = e.target.closest("[data-del]"),
      dup = e.target.closest("[data-dup]");
  if (dup) {
    adminFetch("/api/admin/products/" + dup.getAttribute("data-dup") + "/duplicate", { method:"POST" })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) { loadAdminProducts(); loadAdminStats(); alert("Đã nhân bản thành sản phẩm #" + d.id + " (đang ẩn, sửa rồi bật hiển thị)."); }
        else alert(d.error || "Nhân bản thất bại.");
      });
    return;
  }
  if (ed) {
    var p = adminProducts.filter(function(x){ return x.id === Number(ed.getAttribute("data-edit")); })[0];
    if (!p) return;
    document.getElementById("pfId").value = p.id;
    document.getElementById("pfImageKey").value = p.image_key || "";
    document.getElementById("pfName").value = p.name;
    document.getElementById("pfCategory").value = p.category;
    document.getElementById("pfPrice").value = p.price === null ? "" : p.price;
    document.getElementById("pfComparePrice").value = p.compare_price == null ? "" : p.compare_price;
    document.getElementById("pfStock").value = p.stock;
    document.getElementById("pfVariants").value = p.variants || "";
    document.getElementById("pfFuel").value = p.fuel_status || "";
    document.getElementById("pfDesc").value = p.description;
    document.getElementById("pfSort").value = p.sort;
    document.getElementById("pfSample").checked = !!p.is_sample;
    document.getElementById("pfStatus").value = p.status || "selling";
    pfImageKeys = (p.image_keys || []).slice();
    renderPfThumbs();
    document.getElementById("pfTitle").textContent = "Sửa sản phẩm #" + p.id;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  if (del && confirm("Xóa sản phẩm này?")) {
    adminFetch("/api/admin/products/" + del.getAttribute("data-del"), { method:"DELETE" })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) { loadAdminProducts(); loadProducts(); } else alert(d.error || "Xóa thất bại.");
      });
  }
});
document.getElementById("pfImage").addEventListener("change", function(e){
  var files = Array.prototype.slice.call(e.target.files || []);
  if (!files.length) return;
  showMsg("pfMsg", "Đang nén và tải " + files.length + " ảnh lên…", true);
  var chain = Promise.resolve();
  files.forEach(function(f){
    chain = chain.then(function(){ return compressImage(f); }).then(function(compressed){
      var fd = new FormData(); fd.append("file", compressed);
      return adminFetch("/api/admin/upload", { method:"POST", body: fd })
        .then(function(r){ return r.json(); }).then(function(d){
          if (d.ok) { pfImageKeys.push(d.image_key); renderPfThumbs(); }
          else throw new Error(d.error || "Tải ảnh thất bại.");
        });
    });
  });
  chain.then(function(){
    showMsg("pfMsg", "Đã tải ảnh xong. Ảnh đầu tiên là ảnh bìa.", true);
    e.target.value = "";
  }).catch(function(err){ showMsg("pfMsg", err.message || "Tải ảnh thất bại.", false); });
});
function resetProductForm(){
  document.getElementById("productForm").reset();
  pfImageKeys = []; renderPfThumbs();
  document.getElementById("pfId").value = ""; document.getElementById("pfImageKey").value = "";
  document.getElementById("pfStatus").value = "selling";
  document.getElementById("pfTitle").textContent = "Thêm sản phẩm";
}
document.getElementById("pfReset").addEventListener("click", resetProductForm);
document.getElementById("productForm").addEventListener("submit", function(e){
  e.preventDefault();
  var status = document.getElementById("pfStatus").value;
  var isSample = document.getElementById("pfSample").checked;
  var name = document.getElementById("pfName").value.trim();
  var priceRaw = document.getElementById("pfPrice").value;
  if (status === "selling" && !isSample) {
    if (name.length < 2) { showMsg("pfMsg", "Thiếu tên sản phẩm.", false); return; }
    if (!document.getElementById("pfCategory").value) { showMsg("pfMsg", "Thiếu danh mục sản phẩm.", false); return; }
    if (priceRaw === "") { showMsg("pfMsg", "Muốn Đang bán phải nhập giá. Chọn Nháp nếu chưa có giá.", false); return; }
    if (!pfImageKeys.length) { showMsg("pfMsg", "Muốn Đang bán phải có ít nhất 1 ảnh. Chọn Nháp nếu chưa có ảnh.", false); return; }
  }
  var id = document.getElementById("pfId").value;
  var compareRaw = document.getElementById("pfComparePrice").value;
  adminFetch(id ? "/api/admin/products/" + id : "/api/admin/products", {
    method: id ? "PUT" : "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({
      name: name,
      category: document.getElementById("pfCategory").value,
      price: priceRaw === "" ? null : Number(priceRaw),
      compare_price: compareRaw === "" ? null : Number(compareRaw),
      stock: Number(document.getElementById("pfStock").value || 0),
      variants: document.getElementById("pfVariants").value,
      fuel_status: document.getElementById("pfFuel").value,
      description: document.getElementById("pfDesc").value,
      image_key: pfImageKeys[0] || null,
      image_keys: pfImageKeys,
      sort: Number(document.getElementById("pfSort").value || 0),
      is_sample: isSample,
      status: status
    })
  }).then(function(r){return r.json();}).then(function(d){
    if (d.ok) {
      showMsg("pfMsg", status === "selling"
        ? "Đã lưu. Sản phẩm đang bán sẽ hiện trên web và vào sitemap."
        : "Đã lưu sản phẩm.", true);
      resetProductForm(); loadAdminProducts(); loadAdminStats(); loadProducts();
    } else showMsg("pfMsg", d.error || "Lưu thất bại.", false);
  });
});
document.getElementById("toggleSamples").addEventListener("click", function(){
  var btn = this;
  var hide = btn.getAttribute("data-hidden") !== "1";
  adminFetch("/api/admin/samples-visibility", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ hidden: hide }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) {
        btn.setAttribute("data-hidden", d.samples_hidden ? "1" : "0");
        btn.textContent = d.samples_hidden ? "Hiện lại hàng mẫu" : "Ẩn toàn bộ hàng mẫu";
        loadProducts();
      } else alert(d.error || "Không đổi được trạng thái hàng mẫu.");
    });
});

var STATUS_LABEL = { moi:"Mới", da_xac_nhan:"Đã xác nhận", dang_giao:"Đang giao", hoan_thanh:"Hoàn tất", huy:"Đã hủy" };
function loadAdminOrders(){
  var params = new URLSearchParams();
  var st = document.getElementById("orderStatusFilter").value;
  var q = document.getElementById("orderSearch").value.trim();
  if (st) params.set("status", st);
  if (q) params.set("q", q);
  fetch("/api/admin/orders?" + params.toString()).then(function(r){return r.json();}).then(function(d){
    if (!d.ok) return;
    document.getElementById("adminOrders").innerHTML = d.orders.map(function(o){
      var items = (o.items || []).map(function(it){
        return esc(it.name) + " ×" + it.qty + " (" + money(it.price) + ")";
      }).join("<br>");
      var opts = Object.keys(STATUS_LABEL).map(function(s){
        return '<option value="' + s + '"' + (o.status === s ? " selected" : "") + ">" + STATUS_LABEL[s] + "</option>";
      }).join("");
      return "<tr><td><strong>" + esc(o.code) + '</strong><br><span class="small">' + esc(o.created_at) + "</span></td>"
        + "<td>" + esc(o.customer_name) + "<br>" + esc(o.phone) + "<br>" + esc(o.address)
        + (o.note ? "<br><em>" + esc(o.note) + "</em>" : "") + "</td><td>" + items + "</td>"
        + "<td><strong>" + money(o.total) + '</strong></td><td><select data-order="' + o.id + '">' + opts + "</select></td></tr>";
    }).join("") || '<tr><td colspan="5">Chưa có đơn hàng.</td></tr>';
  });
}
document.getElementById("orderStatusFilter").addEventListener("change", loadAdminOrders);
var orderSearchTimer = null;
document.getElementById("orderSearch").addEventListener("input", function(){
  clearTimeout(orderSearchTimer); orderSearchTimer = setTimeout(loadAdminOrders, 300);
});
document.getElementById("adminOrders").addEventListener("change", function(e){
  var sel = e.target.closest("[data-order]"); if (!sel) return;
  adminFetch("/api/admin/orders/" + sel.getAttribute("data-order"), {
    method:"PATCH", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ status: sel.value })
  }).then(function(r){return r.json();}).then(function(d){
    if (!d.ok) alert(d.error || "Cập nhật thất bại."); else loadAdminStats();
  });
});
document.getElementById("setLogo").addEventListener("change", function(e){
  var f = e.target.files && e.target.files[0];
  var pv = document.getElementById("setLogoPreview");
  if (f) { pv.src = URL.createObjectURL(f); pv.classList.remove("hidden"); }
});
document.getElementById("settingsForm").addEventListener("submit", function(e){
  e.preventDefault();
  var save = function(logoKey){
    adminFetch("/api/admin/settings", { method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({
        shop_name: document.getElementById("setShopName").value,
        shop_phone: document.getElementById("setShopPhone").value,
        shop_zalo: document.getElementById("setShopZalo").value,
        shop_address: document.getElementById("setShopAddress").value,
        shop_hours: document.getElementById("setShopHours").value,
        shop_logo_key: logoKey || "",
        shipping_fee: document.getElementById("setShippingFee").value === "" ? null
          : Number(document.getElementById("setShippingFee").value),
        delivery_time: document.getElementById("setDeliveryTime").value,
        return_window: document.getElementById("setReturnWindow").value,
        payment_methods: document.getElementById("setPaymentMethods").value,
        delivery_area: document.getElementById("setDeliveryArea").value,
        delivery_time_local: document.getElementById("setDeliveryLocal").value,
        delivery_time_province: document.getElementById("setDeliveryProvince").value,
        free_shipping_threshold: document.getElementById("setFreeThreshold").value === "" ? null
          : Number(document.getElementById("setFreeThreshold").value),
        return_zalo: document.getElementById("setReturnZalo").value,
        return_shipping_fee_policy: document.getElementById("setReturnFee").value,
        turnstile_site_key: document.getElementById("setTurnstile").value,
        telegram_bot_token: document.getElementById("setTelegramToken").value.trim(),
        telegram_chat_id: document.getElementById("setTelegramChat").value.trim(),
        clear_telegram_token: document.getElementById("clearTelegramToken").checked,
        notify_email: document.getElementById("setNotifyEmail").value.trim()
      }) })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) {
          document.getElementById("setTelegramToken").value = "";
          document.getElementById("clearTelegramToken").checked = false;
          showMsg("setMsg", "Đã lưu cài đặt. Tải lại trang để xem giao diện mới.", true);
          checkAdmin();
        }
        else showMsg("setMsg", d.error || "Lưu thất bại.", false);
      });
  };
  var logoInput = document.getElementById("setLogo");
  if (logoInput.files && logoInput.files[0]) {
    var fd = new FormData(); fd.append("file", logoInput.files[0]);
    adminFetch("/api/admin/upload", { method:"POST", body: fd })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) save(d.image_key); else showMsg("setMsg", d.error || "Tải logo thất bại.", false);
      });
  } else { save(document.getElementById("setLogoKey").value || ""); }
});
document.getElementById("totpSetupBtn").addEventListener("click", function(){
  adminFetch("/api/admin/totp/setup", { method:"POST" })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) {
        document.getElementById("totpSecret").textContent = d.secret;
        document.getElementById("totpSetupBox").classList.remove("hidden");
        showMsg("totpMsg", "Đã tạo mã bí mật 2FA. Thêm vào ứng dụng xác thực rồi nhập mã 6 số để bật.", true);
      } else showMsg("totpMsg", d.error || "Không tạo được mã 2FA.", false);
    });
});
document.getElementById("totpEnableBtn").addEventListener("click", function(){
  adminFetch("/api/admin/totp/enable", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ code: document.getElementById("totpCode").value.trim() }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) { renderTotpState(true); showMsg("totpMsg", "Đã bật 2FA cho admin.", true); }
      else showMsg("totpMsg", d.error || "Bật 2FA thất bại.", false);
    });
});
document.getElementById("totpDisableBtn").addEventListener("click", function(){
  adminFetch("/api/admin/totp/disable", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ password: document.getElementById("totpDisablePass").value }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) { renderTotpState(false); showMsg("totpMsg", "Đã tắt 2FA.", true); }
      else showMsg("totpMsg", d.error || "Tắt 2FA thất bại.", false);
    });
});
document.getElementById("passwordForm").addEventListener("submit", function(e){
  e.preventDefault();
  adminFetch("/api/admin/password", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ current: document.getElementById("pwCurrent").value,
      next: document.getElementById("pwNext").value }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) showMsg("pwMsg", "Đã đổi mật khẩu.", true);
      else showMsg("pwMsg", d.error || "Đổi mật khẩu thất bại.", false);
    });
});

document.getElementById("sortSel").value = state.sort;
document.getElementById("inStock").checked = state.inStock;
renderChips(); loadShop(); loadProducts();
if (new URLSearchParams(location.search).get("cart") === "1") openCart();
if (INITIAL.product_id) openDetail(INITIAL.product_id);
</script>
</body>
</html>`;


// ---------- QR code tự tạo (không dùng dịch vụ ngoài) ----------
// Byte mode, mức sửa lỗi M, phiên bản 1-6 (đủ cho URL Zalo). Mask cố định 0.
const QR_M_TABLE = [ // [tổng codeword dữ liệu, EC codeword/block, số block]
  null, [16, 10, 1], [28, 16, 1], [44, 26, 1], [64, 18, 2], [86, 24, 2], [108, 16, 4],
];
const QR_ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34]];
const GF_EXP = new Uint8Array(512), GF_LOG = new Uint8Array(256);
(function initGf() {
  let x = 1;
  for (let i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();
function gfMul(a, b) { return a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0; }
function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= gfMul(poly[j], GF_EXP[i]);
      next[j + 1] ^= poly[j];
    }
    poly = next;
  }
  return poly.reverse(); // hệ số bậc cao -> thấp, bỏ hệ số đầu khi chia
}
function rsRemainder(data, gen) {
  const result = new Array(gen.length - 1).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift();
    result.push(0);
    for (let i = 0; i < result.length; i++) result[i] ^= gfMul(gen[i + 1], factor);
  }
  return result;
}
function qrMatrix(text) {
  const bytes = [...enc.encode(text)];
  let version = 0;
  for (let v = 1; v <= 6; v++) {
    if (4 + 8 + bytes.length * 8 <= QR_M_TABLE[v][0] * 8) { version = v; break; }
  }
  if (!version) return null;
  const [dataCw, ecPerBlock, numBlocks] = QR_M_TABLE[version];
  // Dòng bit dữ liệu: mode byte (0100) + độ dài 8 bit + dữ liệu + terminator + pad
  const bits = [];
  const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  pushBits(0b0100, 4); pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);
  const capacity = dataCw * 8;
  pushBits(0, Math.min(4, capacity - bits.length));
  while (bits.length % 8) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  for (let pad = 0xec; data.length < dataCw; pad ^= 0xec ^ 0x11) data.push(pad);
  // Chia block, tính EC, đan xen
  const gen = rsGenerator(ecPerBlock);
  const blockSize = dataCw / numBlocks;
  const blocks = [], ecBlocks = [];
  for (let i = 0; i < numBlocks; i++) {
    const block = data.slice(i * blockSize, (i + 1) * blockSize);
    blocks.push(block);
    ecBlocks.push(rsRemainder(block, gen));
  }
  const finalBits = [];
  const pushByte = (b) => { for (let i = 7; i >= 0; i--) finalBits.push((b >>> i) & 1); };
  for (let i = 0; i < blockSize; i++) for (const block of blocks) pushByte(block[i]);
  for (let i = 0; i < ecPerBlock; i++) for (const block of ecBlocks) pushByte(block[i]);
  for (let i = 0; i < 7; i++) finalBits.push(0); // remainder bits (v2-v6: 7; v1: 0, thừa bị bỏ qua khi đặt)
  const size = version * 4 + 17;
  const mod = Array.from({ length: size }, () => new Array(size).fill(-1));
  const set = (x, y, v) => { if (x >= 0 && x < size && y >= 0 && y < size) mod[y][x] = v; };
  const finder = (x0, y0) => {
    for (let dy = -1; dy <= 7; dy++) for (let dx = -1; dx <= 7; dx++) {
      const x = x0 + dx, y = y0 + dy;
      if (x < 0 || x >= size || y < 0 || y >= size) continue;
      const ring = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
      set(x, y, ring === 2 || ring === 4 ? 0 : 1);
    }
  };
  finder(0, 0); finder(size - 7, 0); finder(0, size - 7);
  for (let i = 8; i < size - 8; i++) { set(i, 6, i % 2 === 0 ? 1 : 0); set(6, i, i % 2 === 0 ? 1 : 0); }
  for (const cy of QR_ALIGN[version]) for (const cx of QR_ALIGN[version]) {
    if (mod[cy][cx] !== -1) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
      set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) === 1 ? 0 : 1);
    }
  }
  // Dành chỗ format info + dark module
  for (let i = 0; i < 9; i++) { if (mod[8][i] === -1) mod[8][i] = 0; if (mod[i][8] === -1) mod[i][8] = 0; }
  for (let i = 0; i < 8; i++) { mod[8][size - 1 - i] = 0; mod[size - 1 - i][8] = 0; }
  mod[size - 8][8] = 1;
  // Đặt dữ liệu zigzag từ góc phải dưới, mask 0: đảo bit khi (x+y) chẵn
  let bitIdx = 0, upward = true;
  for (let x = size - 1; x > 0; x -= 2) {
    if (x === 6) x = 5;
    for (let i = 0; i < size; i++) {
      const y = upward ? size - 1 - i : i;
      for (const xx of [x, x - 1]) {
        if (mod[y][xx] === -1) {
          let bit = bitIdx < finalBits.length ? finalBits[bitIdx++] : 0;
          if ((xx + y) % 2 === 0) bit ^= 1;
          mod[y][xx] = bit;
        }
      }
    }
    upward = !upward;
  }
  // Format info: mức M = 00, mask 0 -> 5 bit dữ liệu + BCH 10 bit, xor mask 0x5412
  const formatData = (0b00 << 3) | 0;
  let rem = formatData;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const formatBits = ((formatData << 10) | rem) ^ 0x5412;
  const fbit = (i) => (formatBits >>> i) & 1;
  for (let i = 0; i < 15; i++) {
    if (i < 6) mod[i][8] = fbit(i);
    else if (i < 8) mod[i + 1][8] = fbit(i);
    else mod[size - 15 + i][8] = fbit(i);
    if (i < 8) mod[8][size - i - 1] = fbit(i);
    else if (i === 8) mod[8][7] = fbit(i);
    else mod[8][14 - i] = fbit(i);
  }
  mod[size - 8][8] = 1;
  return mod;
}
function qrSvg(text, px) {
  const mod = qrMatrix(text);
  if (!mod) return '';
  const size = mod.length, quiet = 4, total = size + quiet * 2;
  let d = '';
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if (mod[y][x] === 1) d += 'M' + (x + quiet) + ' ' + (y + quiet) + 'h1v1h-1z';
  }
  return '<svg width="' + px + '" height="' + px + '" viewBox="0 0 ' + total + ' ' + total + '" '
    + 'role="img" aria-label="Mã QR Zalo CSKH" xmlns="http://www.w3.org/2000/svg">'
    + '<rect width="' + total + '" height="' + total + '" fill="#fff"/>'
    + '<path d="' + d + '" fill="#111"/></svg>';
}
function zaloWidgetHtml(info) {
  const url = info.zalo_url, phone = info.shop_zalo;
  return '<div class="zalo-wrap">'
    + '<div class="zalo-pop hidden" id="zaloPop" role="dialog" aria-label="Zalo chăm sóc khách hàng">'
    + '<button class="zalo-close" id="zaloClose" aria-label="Đóng">✕</button>'
    + '<strong>Zalo CSKH</strong><p class="small">Quét mã QR hoặc bấm nút dưới để chat với shop.</p>'
    + qrSvg(url, 180)
    + '<p><a href="tel:' + escHtml(phone) + '" style="font-weight:800;font-size:17px">' + escHtml(phone) + '</a></p>'
    + '<a class="zalo-open" href="' + escHtml(url) + '" target="_blank" rel="noopener noreferrer">Mở Zalo chat với shop</a>'
    + '</div>'
    + '<button class="zalo-btn" id="zaloBtn" aria-haspopup="dialog" aria-expanded="false">'
    + '<span class="zalo-ico" aria-hidden="true">Z</span> Zalo CSKH</button></div>'
    + '<script>(function(){var b=document.getElementById("zaloBtn"),p=document.getElementById("zaloPop");'
    + 'if(!b||!p)return;b.addEventListener("click",function(){var open=p.classList.toggle("hidden")===false;'
    + 'b.setAttribute("aria-expanded",open?"true":"false");});'
    + 'document.getElementById("zaloClose").addEventListener("click",function(){p.classList.add("hidden");'
    + 'b.setAttribute("aria-expanded","false");});})();</' + 'script>';
}
const ZALO_CSS = '.zalo-wrap{position:fixed;right:16px;bottom:16px;z-index:30;display:flex;flex-direction:column;align-items:flex-end;gap:10px}'
  + '.zalo-btn{display:flex;align-items:center;gap:8px;background:#0068ff;color:#fff;border:0;border-radius:999px;'
  + 'padding:12px 18px 12px 12px;font-weight:800;font-size:15px;min-height:52px;box-shadow:0 6px 20px rgba(0,0,0,.25);cursor:pointer}'
  + '.zalo-ico{display:flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:50%;'
  + 'background:#fff;color:#0068ff;font-weight:900;font-size:17px}'
  + '.zalo-pop{position:relative;background:#fff;border:1px solid #e5e0d6;border-radius:16px;padding:18px;'
  + 'width:min(260px,calc(100vw - 32px));text-align:center;box-shadow:0 12px 36px rgba(0,0,0,.28)}'
  + '.zalo-pop svg{max-width:100%;height:auto}'
  + '.zalo-close{position:absolute;top:8px;right:8px;border:0;background:#eee7db;border-radius:50%;width:34px;height:34px;cursor:pointer}'
  + '.zalo-open{display:block;background:#0068ff;color:#fff;text-decoration:none;font-weight:800;'
  + 'border-radius:10px;padding:12px;margin-top:10px}'
  + '@media(max-width:560px){.zalo-wrap{right:12px;bottom:12px}.zalo-btn{padding:10px 16px 10px 10px}}';

// ---------- SEO / SSR ----------
function fmtMoney(n) {
  return String(Math.round(Number(n) || 0)).replace(/\B(?=(\d{3})+(?!\d))/g, '.') + '₫';
}
function jsonLdScript(obj) {
  return '<script type="application/ld+json">'
    + JSON.stringify(obj).replace(/</g, '\\u003c') + '</script>';
}
function seoHead(o) {
  let h = '<title>' + escHtml(o.title) + '</title>\n'
    + '<meta name="description" content="' + escHtml(o.desc) + '">\n'
    + '<link rel="canonical" href="' + escHtml(o.canonical) + '">\n';
  if (o.noindex) h += '<meta name="robots" content="noindex, nofollow">\n';
  else {
    h += '<meta name="robots" content="index, follow">\n'
      + '<meta property="og:type" content="' + (o.ogType || 'website') + '">\n'
      + '<meta property="og:site_name" content="' + escHtml(o.shopName) + '">\n'
      + '<meta property="og:title" content="' + escHtml(o.title) + '">\n'
      + '<meta property="og:description" content="' + escHtml(o.desc) + '">\n'
      + '<meta property="og:url" content="' + escHtml(o.canonical) + '">\n'
      + '<meta property="og:locale" content="vi_VN">\n'
      + (o.image ? '<meta property="og:image" content="' + escHtml(o.image) + '">\n' : '')
      + '<meta name="twitter:card" content="' + (o.image ? 'summary_large_image' : 'summary') + '">\n'
      + '<meta name="twitter:title" content="' + escHtml(o.title) + '">\n'
      + '<meta name="twitter:description" content="' + escHtml(o.desc) + '">\n'
      + (o.image ? '<meta name="twitter:image" content="' + escHtml(o.image) + '">\n' : '');
  }
  for (const ld of o.jsonld || []) h += jsonLdScript(ld) + '\n';
  return h;
}
function breadcrumbLd(origin, trail) {
  return {
    '@context': 'https://schema.org', '@type': 'BreadcrumbList',
    itemListElement: trail.map((t, i) => ({
      '@type': 'ListItem', position: i + 1, name: t.name, item: origin + t.path,
    })),
  };
}
function shopInfoLine(info) {
  const parts = [];
  if (info.shop_address) parts.push('Địa chỉ: ' + info.shop_address);
  if (info.shop_phone) parts.push('Điện thoại: ' + info.shop_phone);
  parts.push('Zalo CSKH: ' + info.shop_zalo);
  if (info.shop_hours) parts.push('Giờ mở cửa: ' + info.shop_hours);
  return parts.join(' · ');
}
function shopContactHtml(info) {
  const bits = [];
  if (info.shop_address) bits.push('Địa chỉ: ' + escHtml(info.shop_address));
  if (info.shop_phone) bits.push('Điện thoại: <a href="tel:' + escHtml(info.shop_phone) + '">' + escHtml(info.shop_phone) + '</a>');
  bits.push('Zalo CSKH: <a href="' + escHtml(info.zalo_url) + '" target="_blank" rel="noopener noreferrer">'
    + escHtml(info.shop_zalo) + '</a>');
  if (info.shop_hours) bits.push('Giờ mở cửa: ' + escHtml(info.shop_hours));
  return '<p>' + bits.join(' · ') + '</p>';
}
function logoHtml(info) {
  return info.shop_logo_url
    ? '<img src="' + escHtml(info.shop_logo_url) + '" alt="' + escHtml(info.shop_name) + '">'
    : escHtml(info.shop_name);
}
function fillTemplate(map) {
  let body = PAGE;
  for (const k of Object.keys(map)) body = body.split(k).join(map[k]);
  return body;
}

async function shopPage(env, url, opts = {}) {
  const info = await shopInfo(env);
  const origin = url.origin;
  const shop = info.shop_name;
  const product = opts.product || null;
  const category = opts.category || (product ? product.category : 'all');
  const isSample = !!(product && product.is_sample);
  const realRow = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM products WHERE active = 1 AND status = 'selling' AND is_sample = 0 AND price IS NOT NULL AND stock > 0"
  ).first();
  const hasReal = !!(realRow && realRow.n);
  const hideSamples = await samplesHidden(env);
  let prelaunchBanner = '';
  let title, desc, canonical, jsonld = [], heroTitle, heroDesc, ssrLinks = '';
  let cache = opts.preview ? 'no-store' : 'public, max-age=300, s-maxage=600, stale-while-revalidate=86400';
  let image = null;

  if (opts.admin) {
    title = 'Quản trị — ' + shop;
    desc = 'Trang quản trị cửa hàng.';
    canonical = origin + '/admin';
    heroTitle = 'Phụ kiện và thảo mộc';
    heroDesc = 'Bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn, phụ kiện bảo quản và thảo mộc.';
    cache = 'no-store';
  } else if (product) {
    canonical = origin + productPath(product);
    heroTitle = product.name; // H1 trang sản phẩm là tên sản phẩm
    heroDesc = isSample
      ? 'Sắp bán — sản phẩm đang được shop cập nhật.'
      : (catOf(product.category).name
        + (product.price != null ? ' · Giá ' + fmtMoney(product.price) : '')
        + '. Đặt hàng trên web, nhận mã đơn, shop gọi xác nhận phí và thời gian giao.');
    if (isSample) {
      title = product.name + ' | ' + shop;
      desc = 'Sắp bán — shop đang cập nhật hàng thật. Chỉ dành cho người đủ 18 tuổi.';
      cache = 'no-store';
      jsonld = [breadcrumbLd(origin, [
        { name: 'Trang chủ', path: '/' },
        { name: catOf(product.category).name, path: categoryPath(product.category) },
        { name: product.name, path: productPath(product) },
      ])];
    } else {
      title = product.name + ' | ' + shop;
      desc = (product.description || catOf(product.category).desc || product.name)
        + (product.price != null ? ' Giá ' + fmtMoney(product.price) + '.' : '')
        + ' Đặt hàng trực tiếp trên web. Chỉ dành cho người đủ 18 tuổi.';
      image = product.image_key ? origin + '/img/' + product.image_key : null;
      const ld = {
        '@context': 'https://schema.org', '@type': 'Product',
        name: product.name, description: product.description || catOf(product.category).desc,
        category: catOf(product.category).name, url: canonical,
      };
      if (image) ld.image = image;
      if (product.price != null) {
        ld.offers = {
          '@type': 'Offer', url: canonical, priceCurrency: 'VND', price: product.price,
          availability: product.stock > 0 ? 'https://schema.org/InStock' : 'https://schema.org/OutOfStock',
          itemCondition: 'https://schema.org/NewCondition',
        };
      }
      jsonld = [ld, breadcrumbLd(origin, [
        { name: 'Trang chủ', path: '/' },
        { name: catOf(product.category).name, path: categoryPath(product.category) },
        { name: product.name, path: productPath(product) },
      ])];
    }
  } else if (category !== 'all') {
    const cat = catOf(category);
    canonical = origin + categoryPath(category);
    heroTitle = cat.name;
    {
      const catReal = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM products WHERE active = 1 AND status = 'selling' AND is_sample = 0 AND price IS NOT NULL AND stock > 0 AND category = ?"
      ).bind(category).first();
      const catHasReal = !!(catReal && catReal.n);
      title = catHasReal
        ? cat.name + ' — giá hiện rõ, đặt hàng online | ' + shop
        : cat.name + ' — sắp bán | ' + shop;
      desc = cat.desc + (catHasReal ? '' : ' Sắp khai trương, đang xem trước.') + ' Chỉ dành cho người đủ 18 tuổi.';
      heroDesc = cat.desc + (catHasReal ? '' : ' Sắp bán — shop đang cập nhật hàng thật.');
      const { results } = await env.DB.prepare(
        "SELECT * FROM products WHERE active = 1 AND status = 'selling' AND is_sample = 0 AND price IS NOT NULL AND stock > 0 AND category = ? ORDER BY sort ASC, id ASC LIMIT 50"
      ).bind(category).all();
      jsonld = [{
        '@context': 'https://schema.org', '@type': 'CollectionPage',
        name: title, description: desc, url: canonical,
        mainEntity: {
          '@type': 'ItemList',
          itemListElement: results.map((r, i) => ({
            '@type': 'ListItem', position: i + 1, name: r.name, url: origin + productPath(r),
          })),
        },
      }, breadcrumbLd(origin, [
        { name: 'Trang chủ', path: '/' }, { name: cat.name, path: categoryPath(category) },
      ])];
      ssrLinks = '<noscript><h2>' + escHtml(cat.name) + '</h2><ul>'
        + results.map((r) => '<li><a href="' + productPath(r) + '">' + escHtml(r.name) + '</a>'
          + (r.price != null ? ' — ' + fmtMoney(r.price) : '') + '</li>').join('')
        + '</ul></noscript>';
    }
  } else {
    title = shop + ' — Phụ kiện và thảo mộc: bật lửa, gạt tàn, hộp đựng, tẩu';
    desc = hasReal
      ? 'Shop phụ kiện và thảo mộc: bật lửa, gạt tàn, hộp đựng, ống điếu/tẩu, giấy cuốn, vệ sinh & bảo quản. '
        + 'Giá hiện trực tiếp trên web, đặt hàng online nhận mã đơn, shop gọi xác nhận phí và thời gian giao. Chỉ dành cho người đủ 18 tuổi.'
      : 'Shop phụ kiện và thảo mộc sắp khai trương: bật lửa, gạt tàn, hộp đựng, ống điếu/tẩu, giấy cuốn, vệ sinh & bảo quản. '
        + 'Đang xem trước danh mục, shop sẽ cập nhật hàng thật và giá thật khi khai trương. Chỉ dành cho người đủ 18 tuổi.';
    canonical = origin + '/';
    heroTitle = 'Phụ kiện và thảo mộc';
    heroDesc = hasReal
      ? 'Bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn, phụ kiện bảo quản và thảo mộc — giá hiện rõ, đặt hàng trên web nhận mã đơn, shop gọi xác nhận phí và thời gian giao.'
      : 'Bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn, phụ kiện bảo quản và thảo mộc — sắp khai trương, đang xem trước danh mục.';
    const { results } = await env.DB.prepare(
      "SELECT * FROM products WHERE active = 1 AND status = 'selling' AND is_sample = 0 AND price IS NOT NULL AND stock > 0 AND category != 'thao-moc' ORDER BY sort ASC, id ASC LIMIT 50"
    ).all();
    if (!hasReal) {
      prelaunchBanner = '<div class="prelaunch" role="note">Sắp khai trương — đang xem trước. '
        + 'Sản phẩm ghi “Sắp bán” chỉ để xem trước, chưa mở bán và không đặt hàng được. '
        + 'Shop sẽ cập nhật hàng thật, giá thật và ảnh thật khi khai trương.</div>';
    }
    jsonld = [
      { '@context': 'https://schema.org', '@type': 'WebSite', name: shop, url: origin + '/',
        inLanguage: 'vi-VN' },
      { '@context': 'https://schema.org', '@type': 'Organization', name: shop, url: origin + '/',
        ...(info.shop_phone ? { telephone: info.shop_phone } : {}),
        ...(info.shop_address ? { address: info.shop_address } : {}) },
      { '@context': 'https://schema.org', '@type': 'ItemList', name: 'Phụ kiện và thảo mộc',
        itemListElement: results.map((r, i) => ({
          '@type': 'ListItem', position: i + 1, name: r.name, url: origin + productPath(r),
        })) },
    ];
    ssrLinks = '<noscript><h2>Danh mục phụ kiện</h2><ul>'
      + ACCESSORY_CATS.map((c) => '<li><a href="' + categoryPath(c.id) + '">' + escHtml(c.name) + '</a></li>').join('')
      + '</ul><h2>Sản phẩm phụ kiện đang bán</h2><ul>'
      + results.map((r) => '<li><a href="' + productPath(r) + '">' + escHtml(r.name) + '</a>'
        + (r.price != null ? ' — ' + fmtMoney(r.price) : '') + '</li>').join('')
      + '</ul></noscript>';
  }

  const introHtml = '<section class="intro" aria-label="Giới thiệu shop">'
    + '<h2>' + (hasReal ? 'Phụ kiện và thảo mộc, giá rõ ràng' : 'Sắp khai trương — xem trước danh mục') + '</h2>'
    + '<p>Shop tập trung vào <strong>phụ kiện</strong>: <a href="/danh-muc/bat-lua">bật lửa</a>, '
    + '<a href="/danh-muc/gat-tan">gạt tàn</a>, <a href="/danh-muc/hop-dung">hộp đựng</a>, '
    + '<a href="/danh-muc/tau">ống điếu / tẩu</a>, <a href="/danh-muc/giay-cuon">giấy cuốn</a>, '
    + '<a href="/danh-muc/ve-sinh">dụng cụ vệ sinh, bảo quản</a> và <a href="/danh-muc/thao-moc">thảo mộc</a>. '
    + (hasReal
      ? 'Giá từng sản phẩm hiện trực tiếp trên web. Bạn đặt hàng trên web để nhận mã đơn, '
        + 'shop sẽ gọi điện xác nhận phí giao và thời gian giao'
        + (info.payment_methods ? '; cách thanh toán: ' + escHtml(info.payment_methods) : '')
        + '. Sau khi đặt, dùng mã đơn để <a href="/tra-cuu-don">tra cứu trạng thái đơn hàng</a>.'
      : 'Shop đang chuẩn bị khai trương: các sản phẩm ghi “Sắp bán” chỉ để xem trước, chưa đặt hàng được. '
        + 'Khi có hàng thật, giá và nút đặt hàng sẽ hiện tại đây.')
    + '</p>'
    + '<p>Trang chỉ dành cho người đủ 18 tuổi. ' + escHtml(HEALTH_WARNING)
    + ' Xem thêm <a href="/huong-dan-mua-hang">hướng dẫn mua hàng</a>, '
    + '<a href="/giao-hang-doi-tra">giao hàng &amp; đổi trả</a> và <a href="/faq">câu hỏi thường gặp</a>. '
    + 'Cần hỗ trợ, nhắn <a href="' + escHtml(info.zalo_url) + '" target="_blank" rel="noopener noreferrer">Zalo CSKH '
    + escHtml(info.shop_zalo) + '</a>.</p></section>';
  if (opts.preview) {
    prelaunchBanner = '<div class="prelaunch" role="note">Xem trước (chỉ admin thấy trang này ở trạng thái hiện tại). '
      + 'Trạng thái: ' + escHtml(product ? (product.status || 'selling') : '') + '.</div>' + prelaunchBanner;
  }
  const body = fillTemplate({
    __SEO_HEAD__: seoHead({
      title, desc, canonical, shopName: shop, image,
      ogType: product && !isSample ? 'product' : 'website',
      noindex: !!opts.admin || isSample || !!opts.preview, jsonld,
    }),
    __CATEGORIES_JSON__: JSON.stringify(CATEGORIES).replace(/</g, '\\u003c'),
    __INITIAL_JSON__: JSON.stringify({
      category: opts.admin ? 'all' : category,
      product_id: product ? product.id : null,
    }).replace(/</g, '\\u003c'),
    __SHOP_NAME__: escHtml(shop),
    __LOGO_HTML__: logoHtml(info),
    __BODY_CLASS__: opts.admin ? 'admin-page' : '',
    __INTRO_HTML__: introHtml,
    __ZALO_CSS__: ZALO_CSS,
    __ZALO_WIDGET__: opts.admin ? '' : zaloWidgetHtml(info),
    __FOOTER_CONTACT__: shopContactHtml(info),
    __HERO_TITLE__: escHtml(heroTitle),
    __HERO_DESC__: escHtml(heroDesc),
    __SSR_LINKS__: ssrLinks,
    __PRELAUNCH_BANNER__: prelaunchBanner,
    __SHOP_INFO_LINE__: escHtml(shopInfoLine(info)),
  });
  const headers = {
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': cache, ...SECURITY_HEADERS,
  };
  if (opts.admin || isSample || opts.preview) headers['X-Robots-Tag'] = 'noindex, nofollow';
  return new Response(body, { headers });
}

const INFO_PAGES = {
  'huong-dan-mua-hang': {
    title: 'Hướng dẫn mua hàng',
    desc: 'Cách chọn phụ kiện, thêm vào giỏ, đặt hàng và tra cứu đơn trên web.',
    body: (info) => '<ol>'
      + '<li><strong>Chọn sản phẩm:</strong> xem theo <a href="/">danh mục phụ kiện</a> (bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn…), dùng ô tìm kiếm, lọc còn hàng và sắp xếp theo giá. Giá từng sản phẩm hiện trực tiếp trên web.</li>'
      + '<li><strong>Thêm vào giỏ:</strong> bấm "Thêm vào giỏ" hoặc mở "Chi tiết" để chọn số lượng. Giỏ hàng được lưu trên trình duyệt của bạn.</li>'
      + '<li><strong>Đặt hàng:</strong> mở giỏ hàng, nhập họ tên, số điện thoại, địa chỉ giao hàng và xác nhận đã đủ 18 tuổi, rồi bấm "Đặt hàng".</li>'
      + '<li><strong>Nhận mã đơn:</strong> web hiện mã đơn ngay sau khi đặt thành công. Giữ mã này để <a href="/tra-cuu-don">tra cứu trạng thái đơn</a> bằng mã đơn + số điện thoại.</li>'
      + '<li><strong>Xác nhận &amp; giao hàng:</strong> shop gọi điện qua số bạn đã nhập để xác nhận đơn, phí giao và thời gian giao trước khi gửi.'
      + (info.shipping_fee != null ? ' Phí giao tham khảo: ' + fmtMoney(info.shipping_fee) + '.' : '')
      + (info.delivery_time ? ' Thời gian giao dự kiến: ' + escHtml(info.delivery_time) + '.' : '')
      + (info.payment_methods ? ' Cách thanh toán: ' + escHtml(info.payment_methods) + '.' : '')
      + '</li></ol>'
      + '<p>Trang chỉ dành cho người đủ 18 tuổi. ' + escHtml(HEALTH_WARNING) + '</p>'
      + '<p>' + escHtml(shopInfoLine(info)) + '</p>',
  },
  'giao-hang-doi-tra': {
    title: 'Giao hàng, thanh toán & đổi trả',
    desc: 'Khu vực giao, thời gian giao, phí giao, cách thanh toán và đổi trả phụ kiện.',
    body: (info) => '<h2>Giao hàng</h2>'
      + '<p>Khách đặt hàng trên web và nhận mã đơn. Sau đó shop gọi điện qua số đã nhập để xác nhận đơn, '
      + 'phí giao hàng và thời gian giao cụ thể trước khi gửi.</p>'
      + (info.delivery_area ? '<p><strong>Khu vực giao:</strong> ' + escHtml(info.delivery_area) + '.</p>' : '')
      + (info.delivery_time_local ? '<p><strong>Thời gian giao nội thành:</strong> ' + escHtml(info.delivery_time_local) + '.</p>' : '')
      + (info.delivery_time_province ? '<p><strong>Thời gian giao tỉnh khác:</strong> ' + escHtml(info.delivery_time_province) + '.</p>' : '')
      + (!info.delivery_time_local && !info.delivery_time_province
          ? (info.delivery_time ? '<p><strong>Thời gian giao dự kiến:</strong> ' + escHtml(info.delivery_time) + '.</p>'
              : '<p>Thời gian giao sẽ được shop xác nhận khi gọi điện.</p>') : '')
      + (info.shipping_fee != null
          ? '<p><strong>Phí giao:</strong> ' + fmtMoney(info.shipping_fee) + ' (shop xác nhận lại khi gọi điện).</p>'
          : '<p>Phí giao chưa được niêm yết cố định, shop sẽ thông báo rõ khi gọi xác nhận.</p>')
      + (info.free_shipping_threshold != null
          ? '<p><strong>Miễn phí giao</strong> cho đơn từ ' + fmtMoney(info.free_shipping_threshold) + '.</p>' : '')
      + '<p><strong>Lưu ý bật lửa:</strong> bật lửa đã có sẵn gas/xăng là hàng dễ cháy; một số đơn vị '
      + 'vận chuyển có thể từ chối hoặc hạn chế tuyến giao. Tình trạng gas/xăng của từng sản phẩm được '
      + 'ghi rõ ở trang chi tiết; shop sẽ xác nhận lại khi gọi điện nếu tuyến giao bị hạn chế.</p>'
      + '<p>Khi nhận hàng, vui lòng kiểm tra đúng sản phẩm, số lượng và tình trạng bên ngoài. '
      + 'Người nhận cần đủ 18 tuổi và có thể được yêu cầu xuất trình giấy tờ chứng minh tuổi.</p>'
      + '<h2>Thanh toán</h2>'
      + (info.payment_methods
          ? '<p>' + escHtml(info.payment_methods) + '. Chuyển khoản (nếu chọn) chỉ thực hiện sau khi shop '
            + 'gọi điện xác nhận đơn.</p>'
          : '<p>Shop sẽ thông báo cách thanh toán khi gọi điện xác nhận đơn; chuyển khoản chỉ thực hiện '
            + 'sau khi shop xác nhận.</p>')
      + '<h2>Đổi trả</h2>'
      + '<p>Nếu sản phẩm giao sai mẫu, thiếu số lượng hoặc hư hỏng do vận chuyển/lỗi sản xuất, '
      + 'hãy liên hệ shop ngay khi nhận hàng kèm mã đơn để được hướng dẫn đổi sản phẩm tương đương hoặc xử lý phù hợp. '
      + 'Sản phẩm đã qua sử dụng, hư hỏng do người dùng hoặc không còn nguyên trạng có thể không được đổi trả.</p>'
      + (info.return_window
          ? '<p><strong>Hạn đổi trả:</strong> ' + escHtml(info.return_window) + '.</p>'
          : '<p>Hạn đổi trả chi tiết shop sẽ xác nhận khi gọi điện; khi cần đổi trả, liên hệ shop kèm mã đơn để được hướng dẫn.</p>')
      + '<p><strong>Liên hệ đổi trả:</strong> nhắn Zalo <a href="https://zalo.me/' + escHtml(info.return_zalo)
      + '" target="_blank" rel="noopener noreferrer">' + escHtml(info.return_zalo) + '</a> kèm mã đơn.</p>'
      + (info.return_shipping_fee_policy
          ? '<p><strong>Phí gửi đổi hàng:</strong> ' + escHtml(info.return_shipping_fee_policy) + '</p>' : '')
      + '<p>' + escHtml(shopInfoLine(info)) + '</p>',
  },
  'faq': {
    title: 'Câu hỏi thường gặp',
    desc: 'Giải đáp về đặt hàng, giá, tra cứu đơn, độ tuổi và sản phẩm phụ kiện.',
    body: (info) => '<h2>Giá trên web đã gồm phí giao chưa?</h2>'
      + '<p>Giá sản phẩm hiện trực tiếp trên web. Tổng tiền trong giỏ chưa gồm phí giao hàng; '
      + 'shop thông báo phí giao khi liên hệ xác nhận đơn.</p>'
      + '<h2>Đặt hàng xong thì theo dõi đơn thế nào?</h2>'
      + '<p>Dùng mã đơn hiện sau khi đặt thành công và số điện thoại đã nhập tại trang '
      + '<a href="/tra-cuu-don">Tra cứu đơn hàng</a>.</p>'
      + '<h2>Ai được mua hàng trên web?</h2>'
      + '<p>Chỉ người đủ 18 tuổi. ' + escHtml(HEALTH_WARNING) + '</p>'
      + '<h2>Shop có bán thuốc lá không?</h2>'
      + '<p>Không. Shop chỉ bán phụ kiện và thảo mộc, không bán thuốc lá, thuốc lá điện tử, '
      + 'thuốc lá nung nóng, shisha hay nicotine.</p>'
      + '<h2>Sản phẩm ghi "Sắp bán" là gì?</h2>'
      + '<p>Đó là sản phẩm shop đang chuẩn bị: chưa mở bán, không đặt hàng được. '
      + 'Shop sẽ cập nhật hàng thật, giá thật và ảnh thật khi khai trương.</p>'
      + '<h2>Thanh toán thế nào?</h2><p>'
      + (info.payment_methods ? escHtml(info.payment_methods) + '. Chuyển khoản chỉ thực hiện sau khi shop gọi điện xác nhận đơn.'
          : 'Shop sẽ thông báo cách thanh toán khi gọi điện xác nhận đơn.') + '</p>'
      + '<h2>Liên hệ shop bằng cách nào?</h2><p>Nhắn <a href="' + escHtml(info.zalo_url)
      + '" target="_blank" rel="noopener noreferrer">Zalo CSKH ' + escHtml(info.shop_zalo) + '</a>. '
      + escHtml(shopInfoLine(info)) + '</p>',
  },
  'dieu-khoan': {
    title: 'Điều khoản sử dụng',
    desc: 'Điều khoản đặt hàng, độ tuổi, giá và trách nhiệm khi sử dụng web.',
    body: (info) => '<p>Khi sử dụng web và đặt hàng, bạn xác nhận đã đủ 18 tuổi và thông tin họ tên, '
      + 'số điện thoại, địa chỉ giao hàng bạn cung cấp là chính xác.</p>'
      + '<p>Giá và tồn kho hiển thị trên web có thể thay đổi; khách đặt hàng trên web nhận mã đơn và '
      + 'đơn chỉ được xác nhận sau khi shop gọi điện xác nhận phí giao, thời gian giao'
      + (info.payment_methods ? ' và cách thanh toán (' + escHtml(info.payment_methods) + ')' : '') + '. '
      + 'Shop có quyền từ chối hoặc hủy đơn nếu thông tin không xác thực được, sản phẩm hết hàng hoặc người nhận chưa đủ 18 tuổi.</p>'
      + '<p>' + escHtml(HEALTH_WARNING) + '</p>'
      + '<p>' + escHtml(shopInfoLine(info)) + '</p>',
  },
  'bao-mat': {
    title: 'Chính sách bảo mật',
    desc: 'Cách web thu thập và sử dụng thông tin đặt hàng của khách.',
    body: (info) => '<p>Web chỉ thu thập thông tin bạn nhập khi đặt hàng (họ tên, số điện thoại, địa chỉ giao hàng, ghi chú) '
      + 'để xử lý và giao đơn, cùng mã đơn để bạn tra cứu trạng thái.</p>'
      + '<p>Thông tin đơn hàng không được bán cho bên thứ ba. Tra cứu đơn yêu cầu đúng mã đơn và số điện thoại đã đặt hàng. '
      + 'Giỏ hàng, sản phẩm yêu thích và xác nhận độ tuổi được lưu trên trình duyệt của bạn (localStorage).</p>'
      + '<p>Nếu muốn sửa hoặc xóa thông tin đơn hàng, hãy liên hệ shop kèm mã đơn. '
      + escHtml(shopInfoLine(info)) + '</p>',
  },
};

function simplePage(env, url, { title, desc, canonical, noindex, jsonld, content, shopName, info }) {
  info = info || { shop_name: shopName, shop_zalo: DEFAULT_ZALO, zalo_url: 'https://zalo.me/' + DEFAULT_ZALO };
  const body = '<!doctype html>\n<html lang="vi">\n<head>\n<meta charset="utf-8">\n'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
    + seoHead({ title, desc, canonical, shopName, noindex, jsonld })
    + '<style>body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f6f4f0;color:#1c1a17;line-height:1.65}'
    + '.warn{background:#2b2118;color:#f5e6d3;text-align:center;padding:8px 12px;font-size:13px;font-weight:600}'
    + 'header{background:#fff;border-bottom:1px solid #e5e0d6}header div{max-width:860px;margin:0 auto;padding:14px 16px}'
    + '.logo{font-size:20px;font-weight:800;color:#1c1a17;text-decoration:none}'
    + 'main{max-width:860px;margin:0 auto;padding:20px 16px 8px}h1{font-size:26px;margin:8px 0 14px}'
    + 'a{color:#6d451f}.crumb{font-size:13px;color:#6f6a61}'
    + 'footer{max-width:860px;margin:24px auto;padding:16px;color:#6f6a61;font-size:13px;border-top:1px solid #e5e0d6}'
    + '.footlinks{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0}'
    + 'form label{display:block;font-weight:600;margin:12px 0 5px}form input{width:100%;padding:11px;border:1px solid #e5e0d6;border-radius:10px;font:inherit;box-sizing:border-box}'
    + '.submit{background:#8a5a2b;color:#fff;border:0;border-radius:10px;padding:14px;width:100%;font-weight:800;min-height:50px;margin-top:16px;cursor:pointer}'
    + '.msg{border-radius:10px;padding:12px;margin:12px 0;display:none}.msg.err{background:#fdecea;color:#b3261e;display:block}'
    + '.msg.ok{background:#e6f4ea;color:#1e7d32;display:block}'
    + '.hwrap{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.hwrap .logo{margin-right:auto}'
    + '.hwrap .logo img{height:38px;width:auto;display:block;border-radius:8px}'
    + '.search{flex:1;min-width:160px;display:flex;gap:8px}.search input{flex:1;padding:10px 12px;border:1px solid #e5e0d6;border-radius:10px;font-size:15px}'
    + '.search button,.cartbtn{background:#8a5a2b;color:#fff;border:0;border-radius:10px;padding:10px 16px;font-weight:700;min-height:44px;cursor:pointer;text-decoration:none}'
    + '.overlay{position:fixed;inset:0;background:rgba(20,15,10,.72);z-index:50;display:flex;align-items:center;justify-content:center;padding:16px}'
    + '.gate{background:#fff;border-radius:16px;max-width:420px;width:100%;padding:24px;text-align:center}'
    + '.gate .big{font-size:44px;font-weight:900;color:#b3261e}.gate button{width:100%;padding:13px;border-radius:10px;border:0;font-weight:700;min-height:48px;margin-top:10px;cursor:pointer}'
    + '.gate .yes{background:#8a5a2b;color:#fff}.gate .no{background:#eee7db}.hidden{display:none!important}'
    + ZALO_CSS + '</style>\n</head>\n<body>\n'
    + '<div class="warn">⚠ ' + escHtml(HEALTH_WARNING) + '</div>'
    + '<header><div class="hwrap"><a class="logo" href="/">' + logoHtml(info) + '</a>'
    + '<form class="search" action="/" method="get" role="search">'
    + '<input name="q" type="search" placeholder="Tìm bật lửa, gạt tàn, hộp đựng…" aria-label="Tìm sản phẩm">'
    + '<button type="submit">Tìm</button></form>'
    + '<a href="/tra-cuu-don" style="font-weight:700;white-space:nowrap">Tra cứu đơn</a>'
    + '<a class="cartbtn" href="/?cart=1">Giỏ hàng (<span id="cartCount">0</span>)</a></div></header>'
    + '<main>' + content + '</main>'
    + '<footer><p><strong>Cảnh báo sức khỏe:</strong> Thuốc lá có hại cho sức khỏe, gây nghiện và nhiều bệnh nghiêm trọng. '
    + 'Shop chỉ bán phụ kiện và thảo mộc cho người đủ 18 tuổi, không bán thuốc lá, thuốc lá điện tử, thuốc lá nung nóng, shisha hay nicotine.</p>'
    + shopContactHtml(info)
    + '<nav class="footlinks"><a href="/">Trang chủ</a><a href="/huong-dan-mua-hang">Hướng dẫn mua hàng</a>'
    + '<a href="/giao-hang-doi-tra">Giao hàng &amp; đổi trả</a><a href="/faq">Câu hỏi thường gặp</a>'
    + '<a href="/tra-cuu-don">Tra cứu đơn hàng</a><a href="/dieu-khoan">Điều khoản</a><a href="/bao-mat">Bảo mật</a></nav></footer>'
    + '<div class="overlay" id="ageGate"><div class="gate" role="dialog" aria-modal="true" aria-labelledby="ageTitle">'
    + '<div class="big">18+</div><h2 id="ageTitle">Xác nhận độ tuổi</h2>'
    + '<p>Trang này bán phụ kiện và thảo mộc, không bán thuốc lá. Thuốc lá có hại cho sức khỏe và trang chỉ dành cho người đủ 18 tuổi.</p>'
    + '<button class="yes" id="ageYes">Tôi đã đủ 18 tuổi</button>'
    + '<button class="no" id="ageNo">Tôi chưa đủ 18 tuổi</button>'
    + '<p class="hidden" id="ageBlocked">Bạn chưa đủ tuổi để vào trang này. Vui lòng đóng trang.</p></div></div>'
    + zaloWidgetHtml(info)
    + '<script>(function(){var gate=document.getElementById("ageGate");var ok=false;'
    + 'try{ok=localStorage.getItem("age_ok")==="1";}catch(e){}'
    + 'if(ok)gate.style.display="none";else{document.body.style.overflow="hidden";document.getElementById("ageYes").focus();}'
    + 'document.getElementById("ageYes").addEventListener("click",function(){'
    + 'try{localStorage.setItem("age_ok","1");}catch(e){}gate.style.display="none";document.body.style.overflow="";});'
    + 'document.getElementById("ageNo").addEventListener("click",function(){'
    + 'document.getElementById("ageBlocked").classList.remove("hidden");document.getElementById("ageYes").disabled=true;});'
    + 'try{var cart=JSON.parse(localStorage.getItem("cart")||"{}");var n=0;'
    + 'for(var k in cart)n+=cart[k];document.getElementById("cartCount").textContent=n;}catch(e){}})();</' + 'script>'
    + '</body>\n</html>';
  return new Response(body, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': noindex ? 'no-store' : 'public, max-age=3600, s-maxage=3600',
      ...(noindex ? { 'X-Robots-Tag': 'noindex, nofollow' } : {}),
      ...SECURITY_HEADERS,
    },
  });
}

async function infoPage(env, url, slug) {
  const page = INFO_PAGES[slug];
  const info = await shopInfo(env);
  const canonical = url.origin + '/' + slug;
  const content = '<nav class="crumb"><a href="/">Trang chủ</a> › ' + escHtml(page.title) + '</nav>'
    + '<h1>' + escHtml(page.title) + '</h1>' + page.body(info);
  return simplePage(env, url, {
    title: page.title + ' | ' + info.shop_name, desc: page.desc, canonical,
    shopName: info.shop_name, info,
    jsonld: [
      { '@context': 'https://schema.org', '@type': 'WebPage', name: page.title,
        description: page.desc, url: canonical, inLanguage: 'vi-VN' },
      breadcrumbLd(url.origin, [
        { name: 'Trang chủ', path: '/' }, { name: page.title, path: '/' + slug },
      ]),
    ],
    content,
  });
}

async function lookupPage(env, url) {
  const info = await shopInfo(env);
  const content = '<nav class="crumb"><a href="/">Trang chủ</a> › Tra cứu đơn hàng</nav>'
    + '<h1>Tra cứu đơn hàng</h1>'
    + '<p>Nhập mã đơn (hiện sau khi đặt hàng thành công) và số điện thoại đã dùng để đặt hàng.</p>'
    + '<form id="lookupForm"><label for="lkCode">Mã đơn</label>'
    + '<input id="lkCode" autocomplete="off" placeholder="VD: DH..." required>'
    + '<label for="lkPhone">Số điện thoại</label>'
    + '<input id="lkPhone" inputmode="tel" autocomplete="tel" placeholder="09xxxxxxxx" required>'
    + '<div class="msg" id="lkMsg"></div>'
    + '<button class="submit" type="submit">Tra cứu</button></form>'
    + '<div id="lkResult"></div>'
    + '<script>"use strict";'
    + 'var LABEL={moi:"Mới — shop đang xác nhận",da_xac_nhan:"Đã xác nhận",dang_giao:"Đang giao",hoan_thanh:"Hoàn tất",huy:"Đã hủy"};'
    + 'function esc(s){return String(s==null?"":s).replace(/[&<>"\']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",\'"\':"&quot;","\'":"&#39;"}[c];});}'
    + 'function money(n){return Number(n||0).toLocaleString("vi-VN")+"₫";}'
    + 'document.getElementById("lookupForm").addEventListener("submit",function(e){e.preventDefault();'
    + 'var msg=document.getElementById("lkMsg");msg.className="msg";msg.textContent="";'
    + 'fetch("/api/orders/lookup",{method:"POST",headers:{"Content-Type":"application/json"},'
    + 'body:JSON.stringify({code:document.getElementById("lkCode").value.trim(),'
    + 'phone:document.getElementById("lkPhone").value.trim()})})'
    + '.then(function(r){return r.json();}).then(function(d){'
    + 'if(!d.ok){msg.className="msg err";msg.textContent=d.error||"Không tra cứu được.";'
    + 'document.getElementById("lkResult").innerHTML="";return;}'
    + 'var o=d.order;var items=(o.items||[]).map(function(it){'
    + 'return "<li>"+esc(it.name)+" ×"+it.qty+" — "+money(it.price*it.qty)+"</li>";}).join("");'
    + 'document.getElementById("lkResult").innerHTML="<h2>Đơn "+esc(o.code)+"</h2>"'
    + '+"<p><strong>Trạng thái:</strong> "+esc(LABEL[o.status]||o.status)+"</p>"'
    + '+"<p><strong>Ngày đặt:</strong> "+esc(o.created_at)+"</p><ul>"+items+"</ul>"'
    + '+"<p><strong>Tổng tiền:</strong> "+money(o.total)+"</p>";'
    + '}).catch(function(){msg.className="msg err";msg.textContent="Lỗi mạng, vui lòng thử lại.";});});'
    + '</script>';
  return simplePage(env, url, {
    title: 'Tra cứu đơn hàng | ' + info.shop_name,
    desc: 'Tra cứu trạng thái đơn hàng bằng mã đơn và số điện thoại.',
    canonical: url.origin + '/tra-cuu-don', noindex: true,
    shopName: info.shop_name, info, content,
  });
}

async function sitemap(env, url) {
  const origin = url.origin;
  const { results } = await env.DB.prepare(
    "SELECT id, name, updated_at FROM products WHERE active = 1 AND status = 'selling' AND is_sample = 0 AND price IS NOT NULL AND stock > 0 ORDER BY sort ASC, id ASC LIMIT 1000"
  ).all();
  const urls = [
    { loc: origin + '/', freq: 'daily', pri: '1.0' },
    ...ACCESSORY_CATS.map((c) => ({ loc: origin + categoryPath(c.id), freq: 'daily', pri: '0.8' })),
    ...Object.keys(INFO_PAGES).map((slug) => ({ loc: origin + '/' + slug, freq: 'monthly', pri: '0.5' })),
    ...results.map((r) => ({
      loc: origin + productPath(r), freq: 'weekly', pri: '0.7',
      lastmod: r.updated_at ? String(r.updated_at).slice(0, 10) : null,
    })),
  ];
  const body = '<?xml version="1.0" encoding="UTF-8"?>\n'
    + '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    + urls.map((u) => '  <url><loc>' + escHtml(u.loc) + '</loc>'
      + (u.lastmod ? '<lastmod>' + u.lastmod + '</lastmod>' : '')
      + '<changefreq>' + u.freq + '</changefreq><priority>' + u.pri + '</priority></url>').join('\n')
    + '\n</urlset>\n';
  return new Response(body, {
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, s-maxage=3600',
      ...SECURITY_HEADERS,
    },
  });
}

function notFoundPage(url) {
  return new Response('<!doctype html><html lang="vi"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + '<meta name="robots" content="noindex, nofollow"><title>Không tìm thấy trang</title></head>'
    + '<body style="font-family:system-ui,sans-serif;margin:40px 16px;text-align:center">'
    + '<h1>Không tìm thấy trang</h1><p>Trang hoặc sản phẩm bạn tìm không còn tồn tại.</p>'
    + '<p><a href="/">Về trang chủ phụ kiện</a></p></body></html>', {
    status: 404,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS },
  });
}

// ---------- router ----------
export default {
  // Backup D1 định kỳ vào R2 (prefix backups/, không phục vụ qua /img).
  // Lịch cron đặt trong wrangler.toml / khi deploy; giữ 8 bản gần nhất.
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      const [products, orders, items, settings, auditLogs] = await Promise.all([
        env.DB.prepare('SELECT * FROM products ORDER BY id ASC').all(),
        env.DB.prepare('SELECT * FROM orders ORDER BY id ASC').all(),
        env.DB.prepare('SELECT * FROM order_items ORDER BY id ASC').all(),
        env.DB.prepare("SELECT key, value FROM settings WHERE key NOT LIKE 'admin_%' ORDER BY key ASC").all(),
        env.DB.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 1000').all(),
      ]);
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      await env.IMAGES.put('backups/backup-' + stamp + '.json', JSON.stringify({
        exported_at: new Date().toISOString(),
        products: products.results, orders: orders.results, order_items: items.results,
        settings: settings.results, audit_logs: auditLogs.results,
      }), { httpMetadata: { contentType: 'application/json' } });
      const listed = await env.IMAGES.list({ prefix: 'backups/' });
      const keys = listed.objects.map((o) => o.key).sort();
      for (const key of keys.slice(0, Math.max(0, keys.length - 8))) await env.IMAGES.delete(key);
    })());
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const isGet = request.method === 'GET' || request.method === 'HEAD';
    try {
      // CSRF lớp 1 cho mọi API thay đổi dữ liệu (đặt hàng, tra cứu, admin)
      if (!isGet && path.startsWith('/api/') && !sameOrigin(request, url)) {
        return err('Yêu cầu không hợp lệ (khác nguồn).', 403);
      }
      if (path === '/' && isGet) return shopPage(env, url);
      if (path === '/admin' && isGet) return shopPage(env, url, { admin: true });
      const catMatch = path.match(/^\/danh-muc\/([a-z-]+)$/);
      if (catMatch && isGet) {
        if (!CAT_IDS.has(catMatch[1])) return notFoundPage(url);
        return shopPage(env, url, { category: catMatch[1] });
      }
      const prodMatch = path.match(/^\/p\/(\d+)(?:-[a-z0-9-]*)?$/);
      if (prodMatch && isGet) {
        const product = await env.DB.prepare('SELECT * FROM products WHERE id = ?')
          .bind(Number(prodMatch[1])).first();
        if (!product) return notFoundPage(url);
        const preview = url.searchParams.get('preview') === '1' && (await isAdmin(request, env));
        const publiclyVisible = product.active && product.status === 'selling'
          && !(product.is_sample && (await samplesHidden(env)));
        if (!publiclyVisible && !preview) return notFoundPage(url);
        const canonical = productPath(product);
        if (path !== canonical && !preview) {
          return Response.redirect(url.origin + canonical, 301);
        }
        return shopPage(env, url, { product, preview });
      }
      if (INFO_PAGES[path.slice(1)] && isGet) return infoPage(env, url, path.slice(1));
      if (path === '/tra-cuu-don' && isGet) return lookupPage(env, url);
      if (path === '/sitemap.xml' && isGet) return sitemap(env, url);
      if (path === '/robots.txt' && isGet) {
        return new Response(
          'User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nDisallow: /tra-cuu-don\n'
          + '\nSitemap: ' + url.origin + '/sitemap.xml\n',
          { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=3600', ...SECURITY_HEADERS } });
      }
      if (path === '/api/shop' && request.method === 'GET') {
        return json({
          ok: true, ...(await shopInfo(env)),
          categories: CATEGORIES, health_warning: HEALTH_WARNING,
        }, 200, { 'Cache-Control': 'public, max-age=60' });
      }
      if (path === '/api/products' && request.method === 'GET') return handleProducts(url, env);
      const apiProd = path.match(/^\/api\/products\/(\d+)$/);
      if (apiProd && request.method === 'GET') return handleProductDetail(request, env, Number(apiProd[1]));
      if (path === '/api/suggest' && request.method === 'GET') return handleSuggest(url, env);
      if (path === '/api/orders/lookup' && request.method === 'POST') return handleOrderLookup(request, env);
      if (path === '/api/orders' && request.method === 'POST') return handleCreateOrder(request, env);
      if (path.startsWith('/api/admin/')) return handleAdmin(request, env, url);
      if (path.startsWith('/img/') && isGet) {
        const key = decodeURIComponent(path.slice(5));
        if (!/^products\/[A-Za-z0-9._-]+$/.test(key)) return err('Không tìm thấy ảnh.', 404);
        const obj = await env.IMAGES.get(key);
        if (!obj) return err('Không tìm thấy ảnh.', 404);
        const imgType = (obj.httpMetadata && obj.httpMetadata.contentType) || '';
        return new Response(obj.body, {
          headers: {
            'Content-Type': ['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(imgType)
              ? imgType : 'application/octet-stream',
            'Cache-Control': 'public, max-age=31536000, immutable',
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': "default-src 'none'; sandbox",
            'Content-Disposition': 'inline',
            'Cross-Origin-Resource-Policy': 'same-origin',
          },
        });
      }
      if (path.startsWith('/api/')) return err('Không tìm thấy.', 404);
      return notFoundPage(url);
    } catch (e) {
      console.error('worker error:', e && e.message ? String(e.message).slice(0, 200) : 'unknown');
      return err('Lỗi máy chủ, vui lòng thử lại sau.', 500);
    }
  },
};
