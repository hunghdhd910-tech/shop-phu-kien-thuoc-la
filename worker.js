// Shop phụ kiện thuốc lá — Cloudflare Worker (D1 + R2)
// Web bán lẻ: phụ kiện là chính, thuốc lá là danh mục phụ (18+, cảnh báo sức khỏe).
// Giá hiện trực tiếp trên web, đặt hàng trực tiếp trên web (không Zalo).

const CATEGORIES = [
  { id: 'bat-lua', name: 'Bật lửa' },
  { id: 'gat-tan', name: 'Gạt tàn' },
  { id: 'hop-dung', name: 'Hộp đựng thuốc lá' },
  { id: 'tau', name: 'Ống điếu / tẩu' },
  { id: 'giay-cuon', name: 'Giấy cuốn' },
  { id: 've-sinh', name: 'Vệ sinh / bảo quản' },
  { id: 'phu-kien-khac', name: 'Phụ kiện khác' },
  { id: 'thuoc-la', name: 'Thuốc lá' },
];
const CAT_IDS = new Set(CATEGORIES.map((c) => c.id));
const ORDER_STATUSES = ['moi', 'dang_giao', 'hoan_thanh', 'huy'];
const HEALTH_WARNING =
  'Cảnh báo: Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.';

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...extraHeaders },
  });
}
function err(message, status = 400) {
  return json({ ok: false, error: message }, status);
}

async function readJson(request, maxBytes = 65536) {
  const text = await request.text();
  if (text.length > maxBytes) throw new Error('payload_too_large');
  return text ? JSON.parse(text) : {};
}

function cleanStr(v, max) {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}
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
async function hashPassword(password, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256);
  return hex(salt.buffer) + ':' + hex(bits);
}
async function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const candidate = await hashPassword(password, stored.split(':')[0]);
  // so sánh hằng-thời-gian đơn giản
  let diff = candidate.length ^ stored.length;
  for (let i = 0; i < Math.min(candidate.length, stored.length); i++) {
    diff |= candidate.charCodeAt(i) ^ stored.charCodeAt(i);
  }
  return diff === 0;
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
  if (!token) return false;
  const row = await env.DB.prepare(
    "SELECT token_hash FROM admin_sessions WHERE token_hash = ? AND expires_at > datetime('now')"
  ).bind(await sha256(token)).first();
  return !!row;
}
async function createSession(env) {
  const token = randomToken();
  await env.DB.prepare(
    "INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, datetime('now', '+7 days'))"
  ).bind(await sha256(token)).run();
  return 'admin_session=' + token + '; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800';
}

async function handleActivate(request, env) {
  if (!(await rateLimit(env, 'activate:' + clientIp(request), 10, 3600))) return err('Thử quá nhiều lần, vui lòng chờ.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const code = cleanStr(body.code, 100);
  const password = typeof body.password === 'string' ? body.password : '';
  if (password.length < 8) return err('Mật khẩu admin cần tối thiểu 8 ký tự.');
  const existing = await getSetting(env, 'admin_password_hash');
  if (existing) return err('Admin đã được kích hoạt. Hãy đăng nhập.', 409);
  const activationHash = await getSetting(env, 'admin_activation_hash');
  if (!activationHash) return err('Chưa có mã kích hoạt. Liên hệ người dựng web.', 409);
  if ((await sha256(code)) !== activationHash) return err('Mã kích hoạt không đúng.', 403);
  await setSetting(env, 'admin_password_hash', await hashPassword(password));
  await env.DB.prepare("DELETE FROM settings WHERE key = 'admin_activation_hash'").run();
  return json({ ok: true }, 200, { 'Set-Cookie': await createSession(env) });
}

async function handleLogin(request, env) {
  if (!(await rateLimit(env, 'login:' + clientIp(request), 10, 3600))) return err('Thử quá nhiều lần, vui lòng chờ.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const stored = await getSetting(env, 'admin_password_hash');
  if (!stored) return err('Admin chưa kích hoạt. Dùng mã kích hoạt một lần trước.', 409);
  const password = typeof body.password === 'string' ? body.password : '';
  if (!(await verifyPassword(password, stored))) return err('Mật khẩu không đúng.', 403);
  return json({ ok: true }, 200, { 'Set-Cookie': await createSession(env) });
}

// ---------- public API ----------
function publicProduct(r) {
  return {
    id: r.id, name: r.name, category: r.category, price: r.price,
    stock: r.stock, description: r.description, is_sample: !!r.is_sample,
    image_url: r.image_key ? '/img/' + r.image_key : null,
  };
}

async function handleProducts(url, env) {
  const category = url.searchParams.get('category') || '';
  const q = cleanStr(url.searchParams.get('q') || '', 100);
  let sql = 'SELECT * FROM products WHERE active = 1';
  const binds = [];
  if (category && CAT_IDS.has(category)) { sql += ' AND category = ?'; binds.push(category); }
  if (q) { sql += ' AND (name LIKE ? OR description LIKE ?)'; binds.push('%' + q + '%', '%' + q + '%'); }
  sql += ' ORDER BY sort ASC, id ASC LIMIT 500';
  const { results } = await env.DB.prepare(sql).bind(...binds).all();
  return json({ ok: true, products: results.map(publicProduct) });
}

async function handleCreateOrder(request, env) {
  if (!(await rateLimit(env, 'order:' + clientIp(request), 20, 3600))) return err('Đặt hàng quá nhiều lần, vui lòng chờ một lúc.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const name = cleanStr(body.name, 100);
  const phone = cleanStr(body.phone, 20).replace(/[\s.]/g, '');
  const address = cleanStr(body.address, 300);
  const note = cleanStr(body.note, 500);
  if (name.length < 2) return err('Vui lòng nhập họ tên.');
  if (!/^0\d{9}$/.test(phone)) return err('Số điện thoại không hợp lệ (10 số, bắt đầu bằng 0).');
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
  }

  // Server tự lấy giá + tồn kho từ DB, không tin giá client gửi
  const lines = [];
  let total = 0;
  for (const [id, qty] of wanted) {
    const p = await env.DB.prepare('SELECT * FROM products WHERE id = ? AND active = 1').bind(id).first();
    if (!p) return err('Có sản phẩm không còn bán. Vui lòng tải lại trang.');
    if (p.price === null || p.price === undefined) return err('"' + p.name + '" chưa có giá, chưa đặt được.');
    if (p.stock < qty) return err('"' + p.name + '" chỉ còn ' + p.stock + ' sản phẩm.');
    lines.push({ p, qty });
    total += p.price * qty;
  }

  // Trừ tồn kho có điều kiện; lỗi giữa chừng thì hoàn lại
  const deducted = [];
  for (const { p, qty } of lines) {
    const res = await env.DB.prepare('UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?')
      .bind(qty, p.id, qty).run();
    if (!res.meta || res.meta.changes !== 1) {
      for (const d of deducted) {
        await env.DB.prepare('UPDATE products SET stock = stock + ? WHERE id = ?').bind(d.qty, d.p.id).run();
      }
      return err('"' + p.name + '" vừa hết hàng. Vui lòng thử lại.');
    }
    deducted.push({ p, qty });
  }

  const code = 'DH' + Date.now().toString(36).toUpperCase() + randomToken(3).toUpperCase();
  const orderRes = await env.DB.prepare(
    'INSERT INTO orders (code, customer_name, phone, address, note, total) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(code, name, phone, address, note, total).run();
  const orderId = orderRes.meta.last_row_id;
  for (const { p, qty } of lines) {
    await env.DB.prepare('INSERT INTO order_items (order_id, product_id, name, price, qty) VALUES (?, ?, ?, ?, ?)')
      .bind(orderId, p.id, p.name, p.price, qty).run();
  }
  return json({ ok: true, code, total });
}

// ---------- admin API ----------
function validateProduct(body) {
  const name = cleanStr(body.name, 200);
  const category = cleanStr(body.category, 50);
  const description = cleanStr(body.description, 2000);
  const price = body.price === null || body.price === '' || body.price === undefined ? null : toInt(body.price);
  const stock = body.stock === undefined ? 0 : toInt(body.stock);
  const sort = body.sort === undefined ? 0 : toInt(body.sort);
  if (name.length < 2) return { error: 'Tên sản phẩm quá ngắn.' };
  if (!CAT_IDS.has(category)) return { error: 'Danh mục không hợp lệ.' };
  if (price !== null && (!Number.isInteger(price) || price < 0 || price > 1000000000)) return { error: 'Giá không hợp lệ.' };
  if (!Number.isInteger(stock) || stock < 0 || stock > 1000000) return { error: 'Tồn kho không hợp lệ.' };
  if (!Number.isInteger(sort)) return { error: 'Thứ tự không hợp lệ.' };
  const imageKey = body.image_key ? cleanStr(body.image_key, 200) : null;
  if (imageKey && !/^products\/[A-Za-z0-9._-]+$/.test(imageKey)) return { error: 'Ảnh không hợp lệ.' };
  return { name, category, description, price, stock, sort, imageKey,
           isSample: body.is_sample ? 1 : 0, active: body.active === false ? 0 : 1 };
}

async function handleAdmin(request, env, url) {
  const path = url.pathname;
  const method = request.method;

  if (path === '/api/admin/activate' && method === 'POST') return handleActivate(request, env);
  if (path === '/api/admin/login' && method === 'POST') return handleLogin(request, env);

  if (!(await isAdmin(request, env))) return err('Chưa đăng nhập admin.', 401);

  if (path === '/api/admin/me' && method === 'GET') {
    return json({ ok: true, shop_name: (await getSetting(env, 'shop_name')) || 'Cửa hàng phụ kiện' });
  }
  if (path === '/api/admin/logout' && method === 'POST') {
    const token = parseCookies(request)['admin_session'];
    if (token) await env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').bind(await sha256(token)).run();
    return json({ ok: true }, 200, { 'Set-Cookie': 'admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0' });
  }
  if (path === '/api/admin/password' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const stored = await getSetting(env, 'admin_password_hash');
    if (!(await verifyPassword(typeof body.current === 'string' ? body.current : '', stored))) return err('Mật khẩu hiện tại không đúng.', 403);
    if (typeof body.next !== 'string' || body.next.length < 8) return err('Mật khẩu mới cần tối thiểu 8 ký tự.');
    await setSetting(env, 'admin_password_hash', await hashPassword(body.next));
    return json({ ok: true });
  }
  if (path === '/api/admin/settings' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const shopName = cleanStr(body.shop_name, 100);
    if (shopName.length < 2) return err('Tên shop quá ngắn.');
    await setSetting(env, 'shop_name', shopName);
    return json({ ok: true, shop_name: shopName });
  }

  if (path === '/api/admin/products' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM products ORDER BY sort ASC, id ASC').all();
    return json({ ok: true, products: results.map((r) => ({ ...publicProduct(r), image_key: r.image_key, active: !!r.active, sort: r.sort })) });
  }
  if (path === '/api/admin/products' && method === 'POST') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const v = validateProduct(body);
    if (v.error) return err(v.error);
    const res = await env.DB.prepare(
      'INSERT INTO products (name, category, price, stock, description, image_key, is_sample, active, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(v.name, v.category, v.price, v.stock, v.description, v.imageKey, v.isSample, v.active, v.sort).run();
    return json({ ok: true, id: res.meta.last_row_id });
  }
  const productMatch = path.match(/^\/api\/admin\/products\/(\d+)$/);
  if (productMatch && method === 'PUT') {
    const body = await readJson(request).catch(() => null);
    if (!body) return err('Dữ liệu không hợp lệ.');
    const v = validateProduct(body);
    if (v.error) return err(v.error);
    const res = await env.DB.prepare(
      "UPDATE products SET name=?, category=?, price=?, stock=?, description=?, image_key=?, is_sample=?, active=?, sort=?, updated_at=datetime('now') WHERE id=?"
    ).bind(v.name, v.category, v.price, v.stock, v.description, v.imageKey, v.isSample, v.active, v.sort, Number(productMatch[1])).run();
    if (!res.meta || res.meta.changes !== 1) return err('Không tìm thấy sản phẩm.', 404);
    return json({ ok: true });
  }
  if (productMatch && method === 'DELETE') {
    const res = await env.DB.prepare('DELETE FROM products WHERE id = ?').bind(Number(productMatch[1])).run();
    if (!res.meta || res.meta.changes !== 1) return err('Không tìm thấy sản phẩm.', 404);
    return json({ ok: true });
  }

  if (path === '/api/admin/upload' && method === 'POST') {
    const form = await request.formData().catch(() => null);
    const file = form && form.get('file');
    if (!file || typeof file === 'string') return err('Chưa chọn ảnh.');
    const types = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif' };
    if (!types[file.type]) return err('Chỉ nhận ảnh JPG/PNG/WebP/GIF.');
    if (file.size > 5 * 1024 * 1024) return err('Ảnh tối đa 5MB.');
    const key = 'products/' + randomToken(12) + '.' + types[file.type];
    await env.IMAGES.put(key, await file.arrayBuffer(), { httpMetadata: { contentType: file.type } });
    return json({ ok: true, image_key: key, image_url: '/img/' + key });
  }

  if (path === '/api/admin/orders' && method === 'GET') {
    const { results: orders } = await env.DB.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 200').all();
    const { results: items } = await env.DB.prepare('SELECT * FROM order_items ORDER BY id ASC').all();
    const byOrder = {};
    for (const it of items) (byOrder[it.order_id] = byOrder[it.order_id] || []).push(it);
    return json({ ok: true, orders: orders.map((o) => ({ ...o, items: byOrder[o.id] || [] })) });
  }
  const orderMatch = path.match(/^\/api\/admin\/orders\/(\d+)$/);
  if (orderMatch && method === 'PATCH') {
    const body = await readJson(request).catch(() => null);
    if (!body || !ORDER_STATUSES.includes(body.status)) return err('Trạng thái không hợp lệ.');
    const res = await env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?')
      .bind(body.status, Number(orderMatch[1])).run();
    if (!res.meta || res.meta.changes !== 1) return err('Không tìm thấy đơn.', 404);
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
<title>Cửa hàng phụ kiện</title>
<meta name="description" content="Phụ kiện thuốc lá: bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn. Chỉ dành cho người đủ 18 tuổi.">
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
.chips{display:flex;gap:8px;overflow-x:auto;padding:4px 0 12px;-webkit-overflow-scrolling:touch}
.chip{white-space:nowrap;border:1px solid var(--line);background:var(--card);border-radius:999px;padding:9px 14px;min-height:40px}
.chip.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px}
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
@media(max-width:560px){.grid{grid-template-columns:repeat(2,1fr)}.hero h1{font-size:20px}}
</style>
</head>
<body>
<div class="warn">⚠ Cảnh báo: Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.</div>
<header><div class="hwrap">
  <div class="logo" id="shopName">Cửa hàng phụ kiện</div>
  <div class="search"><input id="search" type="search" placeholder="Tìm bật lửa, gạt tàn, hộp đựng…" aria-label="Tìm sản phẩm"></div>
  <button class="cartbtn" id="cartBtn">Giỏ hàng (<span id="cartCount">0</span>)</button>
</div></header>

<main id="shopView">
  <section class="hero">
    <h1>Phụ kiện thuốc lá</h1>
    <p>Bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn và phụ kiện bảo quản — giá hiện rõ, đặt hàng ngay trên web.</p>
  </section>
  <nav class="chips" id="chips" aria-label="Danh mục"></nav>
  <div class="msg err" id="catWarn"></div>
  <section class="grid" id="grid"></section>
  <p id="empty" class="hidden">Không tìm thấy sản phẩm phù hợp.</p>
</main>

<main id="adminView" class="hidden">
  <h1>Quản trị cửa hàng</h1>
  <div id="adminAuth">
    <form id="loginForm">
      <h2>Đăng nhập admin</h2>
      <label>Mật khẩu</label><input type="password" id="loginPass" autocomplete="current-password">
      <div class="msg" id="loginMsg"></div>
      <button class="submit" type="submit">Đăng nhập</button>
    </form>
    <form id="activateForm" style="margin-top:28px">
      <h2>Kích hoạt admin lần đầu</h2>
      <p class="small">Nhập mã kích hoạt một lần được cấp riêng và đặt mật khẩu admin của bạn.</p>
      <label>Mã kích hoạt</label><input id="actCode" autocomplete="off">
      <label>Mật khẩu mới (tối thiểu 8 ký tự)</label><input type="password" id="actPass" autocomplete="new-password">
      <div class="msg" id="actMsg"></div>
      <button class="submit" type="submit">Kích hoạt</button>
    </form>
  </div>
  <div id="adminMain" class="hidden">
    <div class="adminbar">
      <button data-tab="products" class="on">Sản phẩm</button>
      <button data-tab="orders">Đơn hàng</button>
      <button data-tab="settings">Cài đặt</button>
      <button id="logoutBtn">Đăng xuất</button>
    </div>
    <section id="tab-products">
      <form id="productForm">
        <h2 id="pfTitle">Thêm sản phẩm</h2>
        <input type="hidden" id="pfId"><input type="hidden" id="pfImageKey">
        <label>Tên sản phẩm</label><input id="pfName" required>
        <label>Danh mục</label><select id="pfCategory"></select>
        <label>Giá (VNĐ, để trống = chưa bán)</label><input id="pfPrice" type="number" min="0" step="1000">
        <label>Tồn kho</label><input id="pfStock" type="number" min="0" value="0">
        <label>Mô tả</label><textarea id="pfDesc" rows="3"></textarea>
        <label>Ảnh sản phẩm</label><input id="pfImage" type="file" accept="image/jpeg,image/png,image/webp,image/gif">
        <label>Thứ tự hiển thị</label><input id="pfSort" type="number" value="0">
        <label class="check"><input type="checkbox" id="pfSample"> <span>Là sản phẩm mẫu</span></label>
        <label class="check"><input type="checkbox" id="pfActive" checked> <span>Đang hiển thị bán</span></label>
        <div class="msg" id="pfMsg"></div>
        <button class="submit" type="submit">Lưu sản phẩm</button>
        <button type="button" id="pfReset" style="width:100%;padding:11px;margin-top:8px;border-radius:10px;border:1px solid var(--line);background:#fff">Hủy sửa / thêm mới</button>
      </form>
      <h2>Danh sách sản phẩm</h2>
      <div style="overflow-x:auto"><table><thead><tr><th>Tên</th><th>Danh mục</th><th>Giá</th><th>Tồn</th><th></th></tr></thead><tbody id="adminProducts"></tbody></table></div>
    </section>
    <section id="tab-orders" class="hidden">
      <h2>Đơn hàng</h2>
      <div style="overflow-x:auto"><table><thead><tr><th>Mã đơn</th><th>Khách</th><th>Sản phẩm</th><th>Tổng</th><th>Trạng thái</th></tr></thead><tbody id="adminOrders"></tbody></table></div>
    </section>
    <section id="tab-settings" class="hidden">
      <form id="settingsForm"><h2>Tên cửa hàng</h2>
        <label>Tên shop hiển thị trên web</label><input id="setShopName">
        <div class="msg" id="setMsg"></div>
        <button class="submit" type="submit">Lưu</button>
      </form>
      <form id="passwordForm" style="margin-top:28px"><h2>Đổi mật khẩu admin</h2>
        <label>Mật khẩu hiện tại</label><input type="password" id="pwCurrent" autocomplete="current-password">
        <label>Mật khẩu mới</label><input type="password" id="pwNext" autocomplete="new-password">
        <div class="msg" id="pwMsg"></div>
        <button class="submit" type="submit">Đổi mật khẩu</button>
      </form>
    </section>
  </div>
</main>

<footer>
  <p><strong>Cảnh báo sức khỏe:</strong> Thuốc lá có hại cho sức khỏe, gây nghiện và nhiều bệnh nghiêm trọng. Sản phẩm thuốc lá chỉ bán cho người đủ 18 tuổi; khi nhận hàng có thể cần xuất trình giấy tờ chứng minh tuổi. Web không bán thuốc lá điện tử, thuốc lá nung nóng hay shisha.</p>
  <p><a href="/admin">Quản trị</a></p>
</footer>

<div class="overlay" id="ageGate">
  <div class="gate" role="dialog" aria-modal="true" aria-labelledby="ageTitle">
    <div class="big">18+</div>
    <h2 id="ageTitle">Xác nhận độ tuổi</h2>
    <p>Trang này bán phụ kiện và sản phẩm thuốc lá. Thuốc lá có hại cho sức khỏe và chỉ dành cho người đủ 18 tuổi.</p>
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
      <label>Họ tên</label><input id="oName" autocomplete="name" required>
      <label>Số điện thoại</label><input id="oPhone" autocomplete="tel" inputmode="tel" placeholder="09xxxxxxxx" required>
      <label>Địa chỉ giao hàng</label><textarea id="oAddress" rows="2" autocomplete="street-address" required></textarea>
      <label>Ghi chú (không bắt buộc)</label><textarea id="oNote" rows="2"></textarea>
      <label class="check"><input type="checkbox" id="oAge"> <span>Tôi xác nhận đã đủ 18 tuổi và hiểu cảnh báo sức khỏe về thuốc lá.</span></label>
      <div class="msg" id="orderMsg"></div>
      <button class="submit" type="submit" id="orderSubmit">Đặt hàng</button>
    </form>
  </aside>
</div>

<script>
"use strict";
var CATS = __CATEGORIES_JSON__;
var state = { products: [], category: "all", q: "", cart: {} };
try { state.cart = JSON.parse(localStorage.getItem("cart") || "{}") || {}; } catch (e) { state.cart = {}; }

function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function money(n){return Number(n||0).toLocaleString("vi-VN") + "₫";}
function catName(id){for(var i=0;i<CATS.length;i++)if(CATS[i].id===id)return CATS[i].name;return id;}
function saveCart(){try{localStorage.setItem("cart",JSON.stringify(state.cart));}catch(e){}}
function cartQty(){var n=0;for(var k in state.cart)n+=state.cart[k];return n;}
function productById(id){for(var i=0;i<state.products.length;i++)if(state.products[i].id===id)return state.products[i];return null;}

function renderChips(){
  var html = '<button class="chip' + (state.category==="all"?" on":"") + '" data-cat="all">Tất cả phụ kiện</button>';
  CATS.forEach(function(c){
    html += '<button class="chip' + (state.category===c.id?" on":"") + '" data-cat="' + c.id + '">' + esc(c.name) + '</button>';
  });
  document.getElementById("chips").innerHTML = html;
  var warn = document.getElementById("catWarn");
  if (state.category === "thuoc-la") {
    warn.textContent = "⚠ Cảnh báo: Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.";
    warn.style.display = "block";
  } else { warn.style.display = "none"; }
}

function renderGrid(){
  var list = state.products.filter(function(p){
    if (state.category === "all") return p.category !== "thuoc-la";
    return p.category === state.category;
  });
  document.getElementById("empty").classList.toggle("hidden", list.length > 0);
  document.getElementById("grid").innerHTML = list.map(function(p){
    var canBuy = p.price !== null && p.price !== undefined && p.stock > 0;
    var thumb = p.image_url
      ? '<img src="' + esc(p.image_url) + '" alt="' + esc(p.name) + '" loading="lazy">'
      : esc(catName(p.category).charAt(0));
    var price = (p.price === null || p.price === undefined)
      ? '<div class="noprice">Chưa có giá — chưa bán</div>'
      : '<div class="price">' + money(p.price) + '</div>';
    return '<article class="card"><div class="thumb">' + thumb + '</div><div class="cbody">'
      + '<div class="cname">' + esc(p.name) + (p.is_sample ? ' <span class="badge">Mẫu</span>' : '') + '</div>'
      + '<div class="cdesc">' + esc(p.description) + '</div>' + price
      + '<div class="stock">' + (p.stock > 0 ? "Còn " + p.stock + " sản phẩm" : "Hết hàng") + ' · ' + esc(catName(p.category)) + '</div>'
      + '<button class="add" data-add="' + p.id + '"' + (canBuy ? "" : " disabled") + '>'
      + (canBuy ? "Thêm vào giỏ" : "Chưa đặt được") + '</button></div></article>';
  }).join("");
}

function renderCart(){
  document.getElementById("cartCount").textContent = cartQty();
  var total = 0, html = "";
  Object.keys(state.cart).forEach(function(k){
    var p = productById(Number(k)); if (!p) return;
    var qty = state.cart[k]; total += (p.price || 0) * qty;
    html += '<div class="line"><div class="grow"><strong>' + esc(p.name) + '</strong><br>'
      + '<span class="small">' + money(p.price) + '</span></div>'
      + '<div class="qty"><button data-dec="' + p.id + '" aria-label="Giảm">−</button><span>' + qty + '</span>'
      + '<button data-inc="' + p.id + '" aria-label="Tăng">+</button></div>'
      + '<strong>' + money((p.price || 0) * qty) + '</strong></div>';
  });
  document.getElementById("cartLines").innerHTML = html || '<p>Giỏ hàng đang trống.</p>';
  document.getElementById("cartTotal").textContent = money(total);
  saveCart();
}

function loadProducts(){
  var params = new URLSearchParams();
  if (state.q) params.set("q", state.q);
  fetch("/api/products?" + params.toString()).then(function(r){return r.json();}).then(function(d){
    if (d.ok) { state.products = d.products; renderGrid(); renderCart(); }
  }).catch(function(){});
}
function loadShop(){
  fetch("/api/shop").then(function(r){return r.json();}).then(function(d){
    if (d.ok && d.shop_name) {
      document.getElementById("shopName").textContent = d.shop_name;
      document.title = d.shop_name;
      var s = document.getElementById("setShopName"); if (s) s.value = d.shop_name;
    }
  }).catch(function(){});
}

// age gate
(function(){
  var gate = document.getElementById("ageGate");
  var ok = false;
  try { ok = localStorage.getItem("age_ok") === "1"; } catch(e){}
  if (ok) gate.style.display = "none";
  document.getElementById("ageYes").addEventListener("click", function(){
    try { localStorage.setItem("age_ok", "1"); } catch(e){}
    gate.style.display = "none";
  });
  document.getElementById("ageNo").addEventListener("click", function(){
    document.getElementById("ageBlocked").classList.remove("hidden");
    document.getElementById("ageYes").disabled = true;
  });
})();

document.getElementById("chips").addEventListener("click", function(e){
  var b = e.target.closest("[data-cat]"); if (!b) return;
  state.category = b.getAttribute("data-cat"); renderChips(); renderGrid();
});
var searchTimer = null;
document.getElementById("search").addEventListener("input", function(e){
  clearTimeout(searchTimer);
  searchTimer = setTimeout(function(){ state.q = e.target.value.trim(); loadProducts(); }, 250);
});
document.getElementById("grid").addEventListener("click", function(e){
  var b = e.target.closest("[data-add]"); if (!b || b.disabled) return;
  var id = b.getAttribute("data-add");
  state.cart[id] = (state.cart[id] || 0) + 1; renderCart();
  b.textContent = "Đã thêm ✓";
  setTimeout(function(){ b.textContent = "Thêm vào giỏ"; }, 900);
});

var drawer = document.getElementById("cartDrawer");
function openCart(){ drawer.classList.add("open"); drawer.setAttribute("aria-hidden","false"); renderCart(); }
function closeCart(){ drawer.classList.remove("open"); drawer.setAttribute("aria-hidden","true"); }
document.getElementById("cartBtn").addEventListener("click", openCart);
document.getElementById("cartClose").addEventListener("click", closeCart);
document.getElementById("cartScrim").addEventListener("click", closeCart);
document.getElementById("cartLines").addEventListener("click", function(e){
  var inc = e.target.closest("[data-inc]"), dec = e.target.closest("[data-dec]");
  if (inc) { var i = inc.getAttribute("data-inc"); state.cart[i] = (state.cart[i] || 0) + 1; }
  if (dec) { var d = dec.getAttribute("data-dec"); state.cart[d] = (state.cart[d] || 0) - 1; if (state.cart[d] <= 0) delete state.cart[d]; }
  renderCart();
});

function showMsg(id, text, ok){
  var el = document.getElementById(id);
  el.textContent = text; el.className = "msg " + (ok ? "ok" : "err");
}
document.getElementById("orderForm").addEventListener("submit", function(e){
  e.preventDefault();
  var items = Object.keys(state.cart).map(function(k){ return { id: Number(k), qty: state.cart[k] }; });
  if (!items.length) { showMsg("orderMsg", "Giỏ hàng đang trống.", false); return; }
  if (!document.getElementById("oAge").checked) { showMsg("orderMsg", "Bạn cần xác nhận đã đủ 18 tuổi.", false); return; }
  var btn = document.getElementById("orderSubmit"); btn.disabled = true;
  fetch("/api/orders", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: document.getElementById("oName").value,
      phone: document.getElementById("oPhone").value,
      address: document.getElementById("oAddress").value,
      note: document.getElementById("oNote").value,
      age_confirmed: true, items: items
    })
  }).then(function(r){ return r.json(); }).then(function(d){
    btn.disabled = false;
    if (d.ok) {
      state.cart = {}; renderCart(); loadProducts();
      showMsg("orderMsg", "Đặt hàng thành công! Mã đơn: " + d.code + " · Tổng: " + money(d.total) + ". Shop sẽ liên hệ xác nhận.", true);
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
  fetch("/api/admin/me").then(function(r){ return r.json(); }).then(function(d){
    if (d.ok) {
      document.getElementById("adminAuth").classList.add("hidden");
      document.getElementById("adminMain").classList.remove("hidden");
      loadAdminProducts(); loadAdminOrders();
    }
  }).catch(function(){});
}
document.getElementById("loginForm").addEventListener("submit", function(e){
  e.preventDefault();
  fetch("/api/admin/login", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ password: document.getElementById("loginPass").value }) })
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
  fetch("/api/admin/logout", { method:"POST" }).then(function(){ location.reload(); });
});
document.querySelector(".adminbar").addEventListener("click", function(e){
  var b = e.target.closest("[data-tab]"); if (!b) return;
  document.querySelectorAll(".adminbar [data-tab]").forEach(function(x){ x.classList.toggle("on", x === b); });
  ["products","orders","settings"].forEach(function(t){
    document.getElementById("tab-" + t).classList.toggle("hidden", t !== b.getAttribute("data-tab"));
  });
});

var adminProducts = [];
function loadAdminProducts(){
  fetch("/api/admin/products").then(function(r){return r.json();}).then(function(d){
    if (!d.ok) return;
    adminProducts = d.products;
    document.getElementById("adminProducts").innerHTML = d.products.map(function(p){
      return "<tr><td><strong>" + esc(p.name) + "</strong>" + (p.is_sample ? ' <span class="badge">Mẫu</span>' : "")
        + (p.active ? "" : ' <span class="small">(đang ẩn)</span>') + "</td><td>" + esc(catName(p.category))
        + "</td><td>" + (p.price === null ? "—" : money(p.price)) + "</td><td>" + p.stock + "</td>"
        + '<td><button data-edit="' + p.id + '">Sửa</button> <button data-del="' + p.id + '">Xóa</button></td></tr>';
    }).join("");
  });
}
document.getElementById("adminProducts").addEventListener("click", function(e){
  var ed = e.target.closest("[data-edit]"), del = e.target.closest("[data-del]");
  if (ed) {
    var p = adminProducts.filter(function(x){ return x.id === Number(ed.getAttribute("data-edit")); })[0];
    if (!p) return;
    document.getElementById("pfId").value = p.id;
    document.getElementById("pfImageKey").value = p.image_key || "";
    document.getElementById("pfName").value = p.name;
    document.getElementById("pfCategory").value = p.category;
    document.getElementById("pfPrice").value = p.price === null ? "" : p.price;
    document.getElementById("pfStock").value = p.stock;
    document.getElementById("pfDesc").value = p.description;
    document.getElementById("pfSort").value = p.sort;
    document.getElementById("pfSample").checked = !!p.is_sample;
    document.getElementById("pfActive").checked = !!p.active;
    document.getElementById("pfTitle").textContent = "Sửa sản phẩm #" + p.id;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  if (del && confirm("Xóa sản phẩm này?")) {
    fetch("/api/admin/products/" + del.getAttribute("data-del"), { method:"DELETE" })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) { loadAdminProducts(); loadProducts(); } else alert(d.error || "Xóa thất bại.");
      });
  }
});
function resetProductForm(){
  document.getElementById("productForm").reset();
  document.getElementById("pfId").value = ""; document.getElementById("pfImageKey").value = "";
  document.getElementById("pfActive").checked = true;
  document.getElementById("pfTitle").textContent = "Thêm sản phẩm";
}
document.getElementById("pfReset").addEventListener("click", resetProductForm);
document.getElementById("productForm").addEventListener("submit", function(e){
  e.preventDefault();
  var fileInput = document.getElementById("pfImage");
  var save = function(imageKey){
    var id = document.getElementById("pfId").value;
    var priceRaw = document.getElementById("pfPrice").value;
    fetch(id ? "/api/admin/products/" + id : "/api/admin/products", {
      method: id ? "PUT" : "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({
        name: document.getElementById("pfName").value,
        category: document.getElementById("pfCategory").value,
        price: priceRaw === "" ? null : Number(priceRaw),
        stock: Number(document.getElementById("pfStock").value || 0),
        description: document.getElementById("pfDesc").value,
        image_key: imageKey || null,
        sort: Number(document.getElementById("pfSort").value || 0),
        is_sample: document.getElementById("pfSample").checked,
        active: document.getElementById("pfActive").checked
      })
    }).then(function(r){return r.json();}).then(function(d){
      if (d.ok) { showMsg("pfMsg", "Đã lưu sản phẩm.", true); resetProductForm(); loadAdminProducts(); loadProducts(); }
      else showMsg("pfMsg", d.error || "Lưu thất bại.", false);
    });
  };
  if (fileInput.files && fileInput.files[0]) {
    var fd = new FormData(); fd.append("file", fileInput.files[0]);
    fetch("/api/admin/upload", { method:"POST", body: fd })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) save(d.image_key); else showMsg("pfMsg", d.error || "Tải ảnh thất bại.", false);
      });
  } else { save(document.getElementById("pfImageKey").value || null); }
});

var STATUS_LABEL = { moi:"Mới", dang_giao:"Đang giao", hoan_thanh:"Hoàn thành", huy:"Đã hủy" };
function loadAdminOrders(){
  fetch("/api/admin/orders").then(function(r){return r.json();}).then(function(d){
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
document.getElementById("adminOrders").addEventListener("change", function(e){
  var sel = e.target.closest("[data-order]"); if (!sel) return;
  fetch("/api/admin/orders/" + sel.getAttribute("data-order"), {
    method:"PATCH", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ status: sel.value })
  }).then(function(r){return r.json();}).then(function(d){
    if (!d.ok) alert(d.error || "Cập nhật thất bại.");
  });
});
document.getElementById("settingsForm").addEventListener("submit", function(e){
  e.preventDefault();
  fetch("/api/admin/settings", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ shop_name: document.getElementById("setShopName").value }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) { showMsg("setMsg", "Đã lưu tên shop.", true); loadShop(); }
      else showMsg("setMsg", d.error || "Lưu thất bại.", false);
    });
});
document.getElementById("passwordForm").addEventListener("submit", function(e){
  e.preventDefault();
  fetch("/api/admin/password", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ current: document.getElementById("pwCurrent").value,
      next: document.getElementById("pwNext").value }) })
    .then(function(r){return r.json();}).then(function(d){
      if (d.ok) showMsg("pwMsg", "Đã đổi mật khẩu.", true);
      else showMsg("pwMsg", d.error || "Đổi mật khẩu thất bại.", false);
    });
});

renderChips(); loadShop(); loadProducts();
</script>
</body>
</html>`;

function htmlPage() {
  const body = PAGE.replace('__CATEGORIES_JSON__', JSON.stringify(CATEGORIES));
  return new Response(body, {
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS },
  });
}

// ---------- router ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (path === '/' || path === '/admin') {
        if (request.method !== 'GET') return err('Method không hỗ trợ.', 405);
        return htmlPage();
      }
      if (path === '/api/shop' && request.method === 'GET') {
        return json({
          ok: true,
          shop_name: (await getSetting(env, 'shop_name')) || 'Cửa hàng phụ kiện',
          categories: CATEGORIES,
          health_warning: HEALTH_WARNING,
        });
      }
      if (path === '/api/products' && request.method === 'GET') return handleProducts(url, env);
      if (path === '/api/orders' && request.method === 'POST') return handleCreateOrder(request, env);
      if (path.startsWith('/api/admin/')) return handleAdmin(request, env, url);
      if (path.startsWith('/img/') && request.method === 'GET') {
        const key = decodeURIComponent(path.slice(5));
        if (!/^products\/[A-Za-z0-9._-]+$/.test(key)) return err('Không tìm thấy ảnh.', 404);
        const obj = await env.IMAGES.get(key);
        if (!obj) return err('Không tìm thấy ảnh.', 404);
        return new Response(obj.body, {
          headers: {
            'Content-Type': (obj.httpMetadata && obj.httpMetadata.contentType) || 'application/octet-stream',
            'Cache-Control': 'public, max-age=86400',
            'X-Content-Type-Options': 'nosniff',
          },
        });
      }
      if (path === '/robots.txt') {
        return new Response('User-agent: *\nDisallow: /admin\nDisallow: /api/\n', {
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }
      return err('Không tìm thấy.', 404);
    } catch (e) {
      console.error(e);
      return err('Lỗi máy chủ, vui lòng thử lại sau.', 500);
    }
  },
};
