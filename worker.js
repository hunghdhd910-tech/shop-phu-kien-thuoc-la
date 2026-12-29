// Shop phụ kiện thuốc lá — Cloudflare Worker (D1 + R2)
// Web bán lẻ: phụ kiện là chính, thuốc lá là danh mục phụ (18+, cảnh báo sức khỏe).
// Giá hiện trực tiếp trên web, đặt hàng trực tiếp trên web (không Zalo).

const CATEGORIES = [
  { id: 'bat-lua', name: 'Bật lửa', desc: 'Bật lửa gas, bật lửa xăng đá và các loại bật lửa tiện dụng, giá hiện rõ trên web.' },
  { id: 'gat-tan', name: 'Gạt tàn', desc: 'Gạt tàn gốm, kim loại và gạt tàn để bàn gọn gàng, dễ vệ sinh.' },
  { id: 'hop-dung', name: 'Hộp đựng thuốc lá', desc: 'Hộp đựng thuốc lá kim loại, da và các mẫu hộp bảo quản tiện mang theo.' },
  { id: 'tau', name: 'Ống điếu / tẩu', desc: 'Ống điếu, tẩu gỗ và phụ kiện đi kèm cho người đủ 18 tuổi.' },
  { id: 'giay-cuon', name: 'Giấy cuốn', desc: 'Giấy cuốn, đầu lọc và khay cuốn các loại.' },
  { id: 've-sinh', name: 'Vệ sinh / bảo quản', desc: 'Bộ vệ sinh tẩu, hộp bảo quản độ ẩm và dụng cụ bảo quản phụ kiện.' },
  { id: 'phu-kien-khac', name: 'Phụ kiện khác', desc: 'Các phụ kiện khác: khay cuốn, dụng cụ tiện ích và đồ bảo quản.' },
  { id: 'thuoc-la', name: 'Thuốc lá', desc: '' },
];
const ACCESSORY_CATS = CATEGORIES.filter((c) => c.id !== 'thuoc-la');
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
    id: r.id, name: r.name, category: r.category, category_name: catOf(r.category).name,
    price: r.price, stock: r.stock, description: r.description, is_sample: !!r.is_sample,
    image_url: r.image_key ? '/img/' + r.image_key : null,
    url: productPath(r), created_at: r.created_at, updated_at: r.updated_at,
  };
}
const SORTS = {
  'mac-dinh': 'sort ASC, id ASC',
  'gia-tang': '(price IS NULL) ASC, price ASC, id ASC',
  'gia-giam': '(price IS NULL) ASC, price DESC, id ASC',
  'moi-nhat': 'id DESC',
};

async function handleProducts(url, env) {
  const category = url.searchParams.get('category') || '';
  const q = cleanStr(url.searchParams.get('q') || '', 100);
  const sort = SORTS[url.searchParams.get('sort')] ? url.searchParams.get('sort') : 'mac-dinh';
  let sql = 'SELECT * FROM products WHERE active = 1';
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

async function handleProductDetail(env, id) {
  const p = await env.DB.prepare('SELECT * FROM products WHERE id = ? AND active = 1').bind(id).first();
  if (!p) return err('Không tìm thấy sản phẩm.', 404);
  const { results: related } = await env.DB.prepare(
    'SELECT * FROM products WHERE active = 1 AND category = ? AND id != ? ORDER BY sort ASC, id ASC LIMIT 8'
  ).bind(p.category, p.id).all();
  return json({ ok: true, product: publicProduct(p), related: related.map(publicProduct) }, 200,
    { 'Cache-Control': 'public, max-age=60' });
}

async function handleSuggest(url, env) {
  const q = cleanStr(url.searchParams.get('q') || '', 100);
  if (q.length < 2) return json({ ok: true, suggestions: [] });
  const like = '%' + q.replace(/[%_\\]/g, '\\$&') + '%';
  const { results } = await env.DB.prepare(
    "SELECT * FROM products WHERE active = 1 AND is_sample = 0 AND category != 'thuoc-la' AND name LIKE ? ESCAPE '\\' ORDER BY sort ASC, id ASC LIMIT 8"
  ).bind(like).all();
  return json({ ok: true, suggestions: results.map((r) => ({ id: r.id, name: r.name, price: r.price, url: productPath(r) })) });
}

async function handleOrderLookup(request, env) {
  if (!(await rateLimit(env, 'lookup:' + clientIp(request), 20, 3600))) return err('Tra cứu quá nhiều lần, vui lòng chờ một lúc.', 429);
  const body = await readJson(request).catch(() => null);
  if (!body) return err('Dữ liệu không hợp lệ.');
  const code = cleanStr(body.code, 40).toUpperCase();
  const phone = cleanStr(body.phone, 20).replace(/[\s.]/g, '');
  if (!code || !/^0\d{9}$/.test(phone)) return err('Vui lòng nhập đúng mã đơn và số điện thoại đã đặt hàng.');
  const order = await env.DB.prepare('SELECT * FROM orders WHERE code = ? AND phone = ?').bind(code, phone).first();
  if (!order) return err('Không tìm thấy đơn với mã và số điện thoại này. Kiểm tra lại thông tin nhé.', 404);
  const { results: items } = await env.DB.prepare('SELECT name, price, qty FROM order_items WHERE order_id = ? ORDER BY id ASC').bind(order.id).all();
  return json({ ok: true, order: { code: order.code, status: order.status, total: order.total, created_at: order.created_at, items } });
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
    if (p.is_sample) return err('"' + p.name + '" là sản phẩm mẫu — sắp khai trương, chưa đặt hàng được.');
    if (p.price === null || p.price === undefined) return err('"' + p.name + '" chưa có giá, chưa đặt được.');
    if (p.stock < qty) return err('"' + p.name + '" chỉ còn ' + p.stock + ' sản phẩm.');
    lines.push({ p, qty });
    total += p.price * qty;
  }

  // Trừ tồn kho có điều kiện; lỗi giữa chừng thì hoàn lại
  const deducted = [];
  for (const { p, qty } of lines) {
    const res = await env.DB.prepare('UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ? AND is_sample = 0 AND active = 1')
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

async function shopInfo(env) {
  const { results } = await env.DB.prepare(
    "SELECT key, value FROM settings WHERE key IN ('shop_name','shop_phone','shop_address','shop_hours')"
  ).all();
  const m = {};
  for (const r of results) m[r.key] = r.value;
  return {
    shop_name: m.shop_name || 'Cửa hàng phụ kiện',
    shop_phone: m.shop_phone || '',
    shop_address: m.shop_address || '',
    shop_hours: m.shop_hours || '',
  };
}
function csvCell(v) {
  const t = String(v == null ? '' : v);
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
    return json({ ok: true, ...(await shopInfo(env)) });
  }
  if (path === '/api/admin/stats' && method === 'GET') {
    const one = async (sql) => (await env.DB.prepare(sql).first()) || {};
    const products = await one('SELECT COUNT(*) AS n, SUM(CASE WHEN active=1 THEN 1 ELSE 0 END) AS active_n, SUM(CASE WHEN stock<=0 THEN 1 ELSE 0 END) AS out_n FROM products');
    const orders = await one("SELECT COUNT(*) AS n, SUM(CASE WHEN status='moi' THEN 1 ELSE 0 END) AS new_n, SUM(CASE WHEN status='hoan_thanh' THEN total ELSE 0 END) AS revenue_done, SUM(CASE WHEN status IN ('moi','dang_giao') THEN total ELSE 0 END) AS revenue_pending FROM orders");
    return json({ ok: true, stats: {
      products: products.n || 0, products_active: products.active_n || 0, products_out_of_stock: products.out_n || 0,
      orders: orders.n || 0, orders_new: orders.new_n || 0,
      revenue_done: orders.revenue_done || 0, revenue_pending: orders.revenue_pending || 0,
    } });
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
    await setSetting(env, 'shop_phone', cleanStr(body.shop_phone, 30));
    await setSetting(env, 'shop_address', cleanStr(body.shop_address, 300));
    await setSetting(env, 'shop_hours', cleanStr(body.shop_hours, 100));
    return json({ ok: true, ...(await shopInfo(env)) });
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

  const dupMatch = path.match(/^\/api\/admin\/products\/(\d+)\/duplicate$/);
  if (dupMatch && method === 'POST') {
    const src = await env.DB.prepare('SELECT * FROM products WHERE id = ?').bind(Number(dupMatch[1])).first();
    if (!src) return err('Không tìm thấy sản phẩm.', 404);
    const res = await env.DB.prepare(
      'INSERT INTO products (name, category, price, stock, description, image_key, is_sample, active, sort) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)'
    ).bind((src.name + ' (bản sao)').slice(0, 200), src.category, src.price, src.stock, src.description, src.image_key, src.is_sample, src.sort).run();
    return json({ ok: true, id: res.meta.last_row_id });
  }
  if (path === '/api/admin/export/products.csv' && method === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM products ORDER BY sort ASC, id ASC').all();
    return csvResponse('san-pham.csv', [
      ['id', 'ten', 'danh_muc', 'gia_vnd', 'ton_kho', 'mo_ta', 'mau', 'dang_ban', 'url'],
      ...results.map((r) => [r.id, r.name, catOf(r.category).name, r.price == null ? '' : r.price, r.stock, r.description, r.is_sample ? 'Mẫu' : '', r.active ? 'Có' : 'Ẩn', productPath(r)]),
    ]);
  }
  if (path === '/api/admin/export/orders.csv' && method === 'GET') {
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
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:4px 0 14px}
.toolbar select{padding:10px;border:1px solid var(--line);border-radius:10px;background:#fff;min-height:44px;font:inherit}
.toolbar .check{margin:0}
.chip{text-decoration:none;color:var(--ink);display:inline-flex;align-items:center}
.card .thumb{position:relative}
.fav{position:absolute;top:8px;right:8px;width:38px;height:38px;border-radius:50%;border:1px solid var(--line);background:#fff;font-size:17px;line-height:1}
.fav.on{color:#c21807;border-color:#e8b4ac;background:#fff3f1}
.cname a{color:var(--ink);text-decoration:none}
.cardbtns{display:flex;gap:8px}.cardbtns .add{flex:1}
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
.preview{max-width:220px;border-radius:10px;border:1px solid var(--line);margin-top:8px}
.remove{border:0;background:none;color:var(--danger);font-weight:700;padding:6px}
@media(max-width:560px){.grid{grid-template-columns:repeat(2,1fr)}.hero h1{font-size:20px}}
</style>
</head>
<body>
<div class="warn">⚠ Cảnh báo: Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.</div>
<header><div class="hwrap">
  <a class="logo" id="shopName" href="/" style="color:var(--ink);text-decoration:none">__SHOP_NAME__</a>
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
  <section class="intro" aria-label="Giới thiệu phụ kiện">
    <h2>Phụ kiện thuốc lá chính hãng, giá rõ ràng</h2>
    <p>Shop tập trung vào <strong>phụ kiện</strong>: <a href="/danh-muc/bat-lua">bật lửa</a>,
    <a href="/danh-muc/gat-tan">gạt tàn</a>, <a href="/danh-muc/hop-dung">hộp đựng thuốc lá</a>,
    <a href="/danh-muc/tau">ống điếu / tẩu</a>, <a href="/danh-muc/giay-cuon">giấy cuốn</a> và
    <a href="/danh-muc/ve-sinh">dụng cụ vệ sinh, bảo quản</a>. Giá từng sản phẩm hiện trực tiếp trên web,
    bạn thêm vào giỏ và đặt hàng ngay tại đây; sau khi đặt, dùng mã đơn để
    <a href="/tra-cuu-don">tra cứu trạng thái đơn hàng</a>.</p>
    <p>Trang chỉ dành cho người đủ 18 tuổi. Thuốc lá có hại cho sức khỏe; shop không bán thuốc lá điện tử,
    thuốc lá nung nóng hay shisha. Xem thêm <a href="/huong-dan-mua-hang">hướng dẫn mua hàng</a>,
    <a href="/giao-hang-doi-tra">giao hàng &amp; đổi trả</a> và <a href="/faq">câu hỏi thường gặp</a>.</p>
  </section>
  __SSR_LINKS__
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
    <div class="statgrid" id="adminStats" aria-label="Thống kê nhanh"></div>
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
        <img id="pfPreview" class="preview hidden" alt="Xem trước ảnh sản phẩm">
        <label>Thứ tự hiển thị</label><input id="pfSort" type="number" value="0">
        <label class="check"><input type="checkbox" id="pfSample"> <span>Là sản phẩm mẫu</span></label>
        <label class="check"><input type="checkbox" id="pfActive" checked> <span>Đang hiển thị bán</span></label>
        <div class="msg" id="pfMsg"></div>
        <button class="submit" type="submit">Lưu sản phẩm</button>
        <button type="button" id="pfReset" style="width:100%;padding:11px;margin-top:8px;border-radius:10px;border:1px solid var(--line);background:#fff">Hủy sửa / thêm mới</button>
      </form>
      <h2>Danh sách sản phẩm</h2>
      <p><a href="/api/admin/export/products.csv" download>⬇ Xuất CSV sản phẩm</a></p>
      <div style="overflow-x:auto"><table><thead><tr><th>Tên</th><th>Danh mục</th><th>Giá</th><th>Tồn</th><th></th></tr></thead><tbody id="adminProducts"></tbody></table></div>
    </section>
    <section id="tab-orders" class="hidden">
      <h2>Đơn hàng</h2>
      <div class="toolbar">
        <select id="orderStatusFilter" aria-label="Lọc đơn theo trạng thái">
          <option value="">Tất cả trạng thái</option>
          <option value="moi">Mới</option><option value="dang_giao">Đang giao</option>
          <option value="hoan_thanh">Hoàn thành</option><option value="huy">Đã hủy</option>
        </select>
        <input id="orderSearch" type="search" placeholder="Tìm mã đơn / SĐT / tên khách" aria-label="Tìm đơn hàng"
          style="flex:1;min-width:180px;padding:10px;border:1px solid var(--line);border-radius:10px">
        <a href="/api/admin/export/orders.csv" download style="font-weight:700">⬇ Xuất CSV đơn</a>
      </div>
      <div style="overflow-x:auto"><table><thead><tr><th>Mã đơn</th><th>Khách</th><th>Sản phẩm</th><th>Tổng</th><th>Trạng thái</th></tr></thead><tbody id="adminOrders"></tbody></table></div>
    </section>
    <section id="tab-settings" class="hidden">
      <form id="settingsForm"><h2>Tên cửa hàng</h2>
        <label>Tên shop hiển thị trên web</label><input id="setShopName">
        <label>Số điện thoại liên hệ (để trống nếu chưa có)</label><input id="setShopPhone" inputmode="tel">
        <label>Địa chỉ shop (để trống nếu chưa có)</label><input id="setShopAddress">
        <label>Giờ mở cửa (vd: 8h–22h hằng ngày)</label><input id="setShopHours">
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
  <nav class="footlinks" aria-label="Thông tin shop">
    <a href="/huong-dan-mua-hang">Hướng dẫn mua hàng</a>
    <a href="/giao-hang-doi-tra">Giao hàng &amp; đổi trả</a>
    <a href="/faq">Câu hỏi thường gặp</a>
    <a href="/tra-cuu-don">Tra cứu đơn hàng</a>
    <a href="/dieu-khoan">Điều khoản</a>
    <a href="/bao-mat">Bảo mật</a>
    <a href="/admin">Quản trị</a>
  </nav>
  <p id="shopInfoLine">__SHOP_INFO_LINE__</p>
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

<div class="drawer" id="detailDrawer" aria-hidden="true">
  <div class="scrim" id="detailScrim"></div>
  <aside class="panel" role="dialog" aria-modal="true" aria-labelledby="detailName">
    <button class="close" id="detailClose" aria-label="Đóng chi tiết sản phẩm">✕</button>
    <div id="detailBody"></div>
  </aside>
</div>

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
function cartQty(){var n=0;for(var k in state.cart)n+=state.cart[k];return n;}
function productById(id){for(var i=0;i<state.products.length;i++)if(state.products[i].id===id)return state.products[i];return null;}

function renderChips(){
  var html = '<a class="chip' + (state.category==="all"?" on":"") + '" href="/" data-cat="all">Tất cả phụ kiện</a>';
  CATS.forEach(function(c){
    html += '<a class="chip' + (state.category===c.id?" on":"") + '" href="/danh-muc/' + c.id + '" data-cat="' + c.id + '">' + esc(c.name) + '</a>';
  });
  document.getElementById("chips").innerHTML = html;
  var cat = CATS.filter(function(c){ return c.id === state.category; })[0];
  document.getElementById("heroTitle").textContent = cat ? cat.name : "Phụ kiện thuốc lá";
  document.getElementById("gridTitle").textContent = cat ? cat.name : "Tất cả phụ kiện";
  var warn = document.getElementById("catWarn");
  if (state.category === "thuoc-la") {
    warn.textContent = "⚠ Cảnh báo: Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.";
    warn.style.display = "block";
  } else { warn.style.display = "none"; }
}

function cardHtml(p){
  var canBuy = !p.is_sample && p.price !== null && p.price !== undefined && p.stock > 0;
  var thumb = p.image_url
    ? '<img src="' + esc(p.image_url) + '" alt="' + esc(p.name) + '" loading="lazy" width="400" height="300">'
    : esc(catName(p.category).charAt(0));
  var price = p.is_sample
    ? '<div class="samplenote">Sản phẩm mẫu — sắp khai trương</div>'
    : (p.price === null || p.price === undefined)
    ? '<div class="noprice">Chưa có giá — chưa bán</div>'
    : '<div class="price">' + money(p.price) + '</div>';
  var fav = !!state.favs[p.id];
  return '<article class="card"><div class="thumb">' + thumb
    + '<button class="fav' + (fav ? " on" : "") + '" data-fav="' + p.id + '" aria-label="'
    + (fav ? "Bỏ yêu thích " : "Yêu thích ") + esc(p.name) + '" aria-pressed="' + fav + '">' + (fav ? "♥" : "♡") + '</button></div>'
    + '<div class="cbody"><h3 class="cname" style="margin:0;font-size:15px"><a href="' + esc(p.url) + '" data-detail="' + p.id + '">'
    + esc(p.name) + '</a>' + (p.is_sample ? ' <span class="badge">Sản phẩm mẫu — sắp khai trương</span>' : '') + '</h3>'
    + '<div class="cdesc">' + esc(p.description) + '</div>' + price
    + '<div class="stock">' + (p.is_sample ? "Chưa mở bán" : (p.stock > 0 ? "Còn " + p.stock + " sản phẩm" : "Hết hàng")) + ' · '
    + '<a href="/danh-muc/' + p.category + '">' + esc(catName(p.category)) + '</a></div>'
    + '<div class="cardbtns"><button class="detailbtn" data-detail="' + p.id + '">Chi tiết</button>'
    + '<button class="add" data-add="' + p.id + '"' + (canBuy ? "" : " disabled") + '>'
    + (p.is_sample ? "Sản phẩm mẫu — sắp khai trương" : (canBuy ? "Thêm vào giỏ" : "Chưa đặt được")) + '</button></div></div></article>';
}
function renderRecent(){
  var list = state.recent.map(productById).filter(Boolean)
    .filter(function(p){ return p.category !== "thuoc-la"; }).slice(0, 4);
  document.getElementById("recentWrap").classList.toggle("hidden", list.length === 0);
  document.getElementById("recentGrid").innerHTML = list.map(cardHtml).join("");
}
function renderGrid(){
  var list = state.products.filter(function(p){
    if (state.favOnly && !state.favs[p.id]) return false;
    if (state.category === "all") return p.category !== "thuoc-la";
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
    state.cartNotice = "Đã loại khỏi giỏ sản phẩm mẫu (sắp khai trương, chưa đặt được): " + removed.join(", ") + ".";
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
function loadShop(){
  fetch("/api/shop").then(function(r){return r.json();}).then(function(d){
    if (d.ok && d.shop_name) {
      document.getElementById("shopName").textContent = d.shop_name;
      var s = document.getElementById("setShopName"); if (s) s.value = d.shop_name;
      var sp = document.getElementById("setShopPhone"); if (sp) sp.value = d.shop_phone || "";
      var sa = document.getElementById("setShopAddress"); if (sa) sa.value = d.shop_address || "";
      var sh = document.getElementById("setShopHours"); if (sh) sh.value = d.shop_hours || "";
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
          ? '<img src="' + esc(p.image_url) + '" alt="' + esc(p.name) + '" width="600" height="450">'
          : esc(catName(p.category).charAt(0))) + '</div>'
      + '<h2 id="detailName" style="margin:0 0 8px">' + esc(p.name)
      + (p.is_sample ? ' <span class="badge">Sản phẩm mẫu — sắp khai trương</span>' : '') + '</h2>'
      + (p.category === "thuoc-la" ? '<p class="small">⚠ Cảnh báo: Thuốc lá có hại cho sức khỏe. Chỉ bán cho người đủ 18 tuổi.</p>' : '')
      + '<p style="line-height:1.6">' + esc(p.description || "Chưa có mô tả chi tiết.") + '</p>'
      + (p.is_sample
          ? '<div class="samplenote">Sản phẩm mẫu — sắp khai trương, chưa mở bán. Giá và tồn kho hiển thị khi shop cập nhật hàng thật.</div>'
          : ((p.price !== null && p.price !== undefined)
          ? '<div class="price" style="font-size:22px">' + money(p.price) + '</div>'
          : '<div class="noprice">Chưa có giá — chưa bán</div>'))
      + '<p class="stock">' + (p.is_sample ? "Chưa mở bán" : (p.stock > 0 ? "Còn " + p.stock + " sản phẩm" : "Hết hàng")) + '</p>'
      + '<div class="qty" style="margin:12px 0"><span style="font-weight:600;margin-right:4px">Số lượng</span>'
      + '<button id="dqDec" aria-label="Giảm số lượng">−</button><span id="dqVal">1</span>'
      + '<button id="dqInc" aria-label="Tăng số lượng">+</button></div>'
      + '<button class="submit" id="detailAdd"' + (canBuy ? "" : " disabled") + '>'
      + (p.is_sample ? "Sản phẩm mẫu — sắp khai trương" : (canBuy ? "Thêm vào giỏ" : "Chưa đặt được")) + '</button>'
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
    showMsg("orderMsg", "Đã loại khỏi giỏ sản phẩm mẫu (sắp khai trương, chưa đặt được): "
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
      var el = document.getElementById("orderMsg");
      el.className = "msg ok";
      el.innerHTML = "Đặt hàng thành công!<br><strong>Mã đơn: " + esc(d.code) + "</strong> · Tổng: "
        + money(d.total) + "<br>" + esc(summary)
        + '<br>Shop sẽ liên hệ xác nhận. Bạn tra cứu trạng thái tại <a href="/tra-cuu-don">Tra cứu đơn hàng</a> bằng mã đơn + số điện thoại.';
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
      loadAdminProducts(); loadAdminOrders(); loadAdminStats();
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
function loadAdminProducts(){
  fetch("/api/admin/products").then(function(r){return r.json();}).then(function(d){
    if (!d.ok) return;
    adminProducts = d.products;
    document.getElementById("adminProducts").innerHTML = d.products.map(function(p){
      return "<tr><td><strong>" + esc(p.name) + "</strong>" + (p.is_sample ? ' <span class="badge">Mẫu</span>' : "")
        + (p.active ? "" : ' <span class="small">(đang ẩn)</span>') + "</td><td>" + esc(catName(p.category))
        + "</td><td>" + (p.price === null ? "—" : money(p.price)) + "</td><td>" + p.stock + "</td>"
        + '<td><button data-edit="' + p.id + '">Sửa</button> <button data-dup="' + p.id + '">Nhân bản</button> '
        + '<button data-del="' + p.id + '">Xóa</button></td></tr>';
    }).join("");
  });
}
document.getElementById("adminProducts").addEventListener("click", function(e){
  var ed = e.target.closest("[data-edit]"), del = e.target.closest("[data-del]"),
      dup = e.target.closest("[data-dup]");
  if (dup) {
    fetch("/api/admin/products/" + dup.getAttribute("data-dup") + "/duplicate", { method:"POST" })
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
    document.getElementById("pfStock").value = p.stock;
    document.getElementById("pfDesc").value = p.description;
    document.getElementById("pfSort").value = p.sort;
    document.getElementById("pfSample").checked = !!p.is_sample;
    document.getElementById("pfActive").checked = !!p.active;
    document.getElementById("pfTitle").textContent = "Sửa sản phẩm #" + p.id;
    var pv = document.getElementById("pfPreview");
    if (p.image_url) { pv.src = p.image_url; pv.classList.remove("hidden"); }
    else { pv.removeAttribute("src"); pv.classList.add("hidden"); }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  if (del && confirm("Xóa sản phẩm này?")) {
    fetch("/api/admin/products/" + del.getAttribute("data-del"), { method:"DELETE" })
      .then(function(r){return r.json();}).then(function(d){
        if (d.ok) { loadAdminProducts(); loadProducts(); } else alert(d.error || "Xóa thất bại.");
      });
  }
});
document.getElementById("pfImage").addEventListener("change", function(e){
  var f = e.target.files && e.target.files[0];
  var pv = document.getElementById("pfPreview");
  if (f) { pv.src = URL.createObjectURL(f); pv.classList.remove("hidden"); }
});
function resetProductForm(){
  document.getElementById("productForm").reset();
  document.getElementById("pfPreview").classList.add("hidden");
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
      if (d.ok) { showMsg("pfMsg", "Đã lưu sản phẩm.", true); resetProductForm(); loadAdminProducts(); loadAdminStats(); loadProducts(); }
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
  fetch("/api/admin/orders/" + sel.getAttribute("data-order"), {
    method:"PATCH", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({ status: sel.value })
  }).then(function(r){return r.json();}).then(function(d){
    if (!d.ok) alert(d.error || "Cập nhật thất bại."); else loadAdminStats();
  });
});
document.getElementById("settingsForm").addEventListener("submit", function(e){
  e.preventDefault();
  fetch("/api/admin/settings", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({
      shop_name: document.getElementById("setShopName").value,
      shop_phone: document.getElementById("setShopPhone").value,
      shop_address: document.getElementById("setShopAddress").value,
      shop_hours: document.getElementById("setShopHours").value
    }) })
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

document.getElementById("sortSel").value = state.sort;
document.getElementById("inStock").checked = state.inStock;
renderChips(); loadShop(); loadProducts();
if (INITIAL.product_id) openDetail(INITIAL.product_id);
</script>
</body>
</html>`;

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
  if (info.shop_hours) parts.push('Giờ mở cửa: ' + info.shop_hours);
  return parts.length ? parts.join(' · ')
    : 'Thông tin liên hệ của shop (địa chỉ, điện thoại, giờ mở cửa) sẽ được cập nhật tại đây.';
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
  const isTobacco = category === 'thuoc-la';
  const isSample = !!(product && product.is_sample);
  let prelaunchBanner = '';
  let title, desc, canonical, jsonld = [], heroTitle, heroDesc, ssrLinks = '';
  let cache = 'public, max-age=300, s-maxage=600, stale-while-revalidate=86400';
  let image = null;

  if (opts.admin) {
    title = 'Quản trị — ' + shop;
    desc = 'Trang quản trị cửa hàng.';
    canonical = origin + '/admin';
    heroTitle = 'Phụ kiện thuốc lá';
    heroDesc = 'Bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn và phụ kiện bảo quản — giá hiện rõ, đặt hàng ngay trên web.';
    cache = 'no-store';
  } else if (product) {
    canonical = origin + productPath(product);
    heroTitle = catOf(product.category).name;
    heroDesc = isTobacco
      ? HEALTH_WARNING
      : (catOf(product.category).desc || 'Phụ kiện thuốc lá, giá hiện rõ trên web.');
    if (isTobacco) {
      title = product.name + ' | ' + shop;
      desc = HEALTH_WARNING;
      cache = 'no-store';
    } else if (isSample) {
      title = product.name + ' | ' + shop;
      desc = 'Sản phẩm mẫu — sắp khai trương, chưa mở bán. Chỉ dành cho người đủ 18 tuổi.';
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
    if (isTobacco) {
      title = cat.name + ' | ' + shop;
      desc = HEALTH_WARNING;
      heroDesc = HEALTH_WARNING;
      cache = 'no-store';
    } else {
      title = cat.name + ' — giá tốt, đặt hàng online | ' + shop;
      desc = cat.desc + ' Chỉ dành cho người đủ 18 tuổi.';
      heroDesc = cat.desc;
      const { results } = await env.DB.prepare(
        'SELECT * FROM products WHERE active = 1 AND is_sample = 0 AND category = ? ORDER BY sort ASC, id ASC LIMIT 50'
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
    title = shop + ' — Phụ kiện thuốc lá: bật lửa, gạt tàn, hộp đựng, tẩu';
    desc = 'Shop phụ kiện thuốc lá: bật lửa, gạt tàn, hộp đựng, ống điếu/tẩu, giấy cuốn, vệ sinh & bảo quản. '
      + 'Giá hiện trực tiếp trên web, đặt hàng online, tra cứu đơn bằng mã. Chỉ dành cho người đủ 18 tuổi.';
    canonical = origin + '/';
    heroTitle = 'Phụ kiện thuốc lá';
    heroDesc = 'Bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn và phụ kiện bảo quản — giá hiện rõ, đặt hàng ngay trên web.';
    const { results } = await env.DB.prepare(
      "SELECT * FROM products WHERE active = 1 AND is_sample = 0 AND category != 'thuoc-la' ORDER BY sort ASC, id ASC LIMIT 50"
    ).all();
    const realRow = await env.DB.prepare(
      'SELECT COUNT(*) AS n FROM products WHERE active = 1 AND is_sample = 0 AND price IS NOT NULL AND stock > 0'
    ).first();
    if (!realRow || !realRow.n) {
      prelaunchBanner = '<div class="prelaunch" role="note">Sắp khai trương — đang xem trước. '
        + 'Sản phẩm ghi “Mẫu” chỉ để xem giao diện, chưa mở bán và không đặt hàng được. '
        + 'Shop sẽ cập nhật hàng thật, giá thật và ảnh thật khi khai trương.</div>';
    }
    jsonld = [
      { '@context': 'https://schema.org', '@type': 'WebSite', name: shop, url: origin + '/',
        inLanguage: 'vi-VN' },
      { '@context': 'https://schema.org', '@type': 'Organization', name: shop, url: origin + '/',
        ...(info.shop_phone ? { telephone: info.shop_phone } : {}),
        ...(info.shop_address ? { address: info.shop_address } : {}) },
      { '@context': 'https://schema.org', '@type': 'ItemList', name: 'Phụ kiện thuốc lá',
        itemListElement: results.map((r, i) => ({
          '@type': 'ListItem', position: i + 1, name: r.name, url: origin + productPath(r),
        })) },
    ];
    ssrLinks = '<noscript><h2>Danh mục phụ kiện</h2><ul>'
      + ACCESSORY_CATS.map((c) => '<li><a href="' + categoryPath(c.id) + '">' + escHtml(c.name) + '</a></li>').join('')
      + '</ul><h2>Sản phẩm phụ kiện</h2><ul>'
      + results.map((r) => '<li><a href="' + productPath(r) + '">' + escHtml(r.name) + '</a>'
        + (r.price != null ? ' — ' + fmtMoney(r.price) : '') + '</li>').join('')
      + '</ul></noscript>';
  }

  const body = fillTemplate({
    __SEO_HEAD__: seoHead({
      title, desc, canonical, shopName: shop, image,
      ogType: product && !isTobacco && !isSample ? 'product' : 'website',
      noindex: !!opts.admin || isTobacco || isSample, jsonld,
    }),
    __CATEGORIES_JSON__: JSON.stringify(CATEGORIES).replace(/</g, '\\u003c'),
    __INITIAL_JSON__: JSON.stringify({
      category: opts.admin ? 'all' : category,
      product_id: product ? product.id : null,
    }).replace(/</g, '\\u003c'),
    __SHOP_NAME__: escHtml(shop),
    __HERO_TITLE__: escHtml(heroTitle),
    __HERO_DESC__: escHtml(heroDesc),
    __SSR_LINKS__: ssrLinks,
    __PRELAUNCH_BANNER__: prelaunchBanner,
    __SHOP_INFO_LINE__: escHtml(shopInfoLine(info)),
  });
  const headers = {
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': cache, ...SECURITY_HEADERS,
  };
  if (opts.admin || isTobacco || isSample) headers['X-Robots-Tag'] = 'noindex, nofollow';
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
      + '<li><strong>Xác nhận &amp; giao hàng:</strong> shop liên hệ qua số điện thoại bạn đã nhập để xác nhận đơn, phí giao và thời gian giao trước khi gửi.</li></ol>'
      + '<p>Trang chỉ dành cho người đủ 18 tuổi. ' + escHtml(HEALTH_WARNING) + '</p>'
      + '<p>' + escHtml(shopInfoLine(info)) + '</p>',
  },
  'giao-hang-doi-tra': {
    title: 'Giao hàng & đổi trả',
    desc: 'Thông tin giao hàng, kiểm tra hàng khi nhận và điều kiện đổi trả phụ kiện.',
    body: (info) => '<h2>Giao hàng</h2>'
      + '<p>Sau khi bạn đặt hàng trên web, shop liên hệ qua số điện thoại đã nhập để xác nhận đơn, '
      + 'phí giao hàng và thời gian giao cụ thể trước khi gửi. Phí giao (nếu có) được thông báo rõ khi xác nhận, '
      + 'không tính sẵn trong tổng tiền trên web.</p>'
      + '<p>Khi nhận hàng, vui lòng kiểm tra đúng sản phẩm, số lượng và tình trạng bên ngoài. '
      + 'Với sản phẩm thuốc lá (nếu có), người nhận cần đủ 18 tuổi và có thể được yêu cầu xuất trình giấy tờ chứng minh tuổi.</p>'
      + '<h2>Đổi trả</h2>'
      + '<p>Nếu sản phẩm giao sai mẫu, thiếu số lượng hoặc hư hỏng do vận chuyển/lỗi sản xuất, '
      + 'hãy liên hệ shop ngay khi nhận hàng kèm mã đơn để được hướng dẫn đổi sản phẩm tương đương hoặc xử lý phù hợp. '
      + 'Sản phẩm đã qua sử dụng, hư hỏng do người dùng hoặc không còn nguyên trạng có thể không được đổi trả.</p>'
      + '<p><em>Chính sách chi tiết (khu vực giao, thời gian, phí) sẽ được shop cập nhật tại đây khi có thông tin chính thức.</em></p>'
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
      + '<h2>Shop có bán thuốc lá điện tử không?</h2>'
      + '<p>Không. Shop không bán thuốc lá điện tử, thuốc lá nung nóng hay shisha. '
      + 'Trọng tâm của shop là phụ kiện: bật lửa, gạt tàn, hộp đựng, tẩu, giấy cuốn và đồ bảo quản.</p>'
      + '<h2>Sản phẩm ghi "Mẫu" là gì?</h2>'
      + '<p>Đó là sản phẩm mẫu để xem giao diện trong lúc shop sắp khai trương: chưa mở bán, không đặt hàng được. '
      + 'Shop sẽ cập nhật danh sách hàng thật, giá thật và ảnh thật khi khai trương.</p>'
      + '<h2>Liên hệ shop bằng cách nào?</h2><p>' + escHtml(shopInfoLine(info)) + '</p>',
  },
  'dieu-khoan': {
    title: 'Điều khoản sử dụng',
    desc: 'Điều khoản đặt hàng, độ tuổi, giá và trách nhiệm khi sử dụng web.',
    body: (info) => '<p>Khi sử dụng web và đặt hàng, bạn xác nhận đã đủ 18 tuổi và thông tin họ tên, '
      + 'số điện thoại, địa chỉ giao hàng bạn cung cấp là chính xác.</p>'
      + '<p>Giá và tồn kho hiển thị trên web có thể thay đổi; đơn hàng chỉ được xác nhận sau khi shop liên hệ lại với bạn. '
      + 'Shop có quyền từ chối hoặc hủy đơn nếu thông tin không xác thực được, sản phẩm hết hàng hoặc người nhận chưa đủ 18 tuổi đối với sản phẩm thuốc lá.</p>'
      + '<p>' + escHtml(HEALTH_WARNING) + ' Web không bán thuốc lá điện tử, thuốc lá nung nóng hay shisha, '
      + 'không khuyến mại đối với sản phẩm thuốc lá.</p>'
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

function simplePage(env, url, { title, desc, canonical, noindex, jsonld, content, shopName }) {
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
    + '.msg.ok{background:#e6f4ea;color:#1e7d32;display:block}</style>\n</head>\n<body>\n'
    + '<div class="warn">⚠ ' + escHtml(HEALTH_WARNING) + '</div>'
    + '<header><div><a class="logo" href="/">' + escHtml(shopName) + '</a></div></header>'
    + '<main>' + content + '</main>'
    + '<footer><p><strong>Cảnh báo sức khỏe:</strong> Thuốc lá có hại cho sức khỏe, gây nghiện và nhiều bệnh nghiêm trọng. '
    + 'Chỉ bán cho người đủ 18 tuổi. Web không bán thuốc lá điện tử, thuốc lá nung nóng hay shisha.</p>'
    + '<nav class="footlinks"><a href="/">Trang chủ</a><a href="/huong-dan-mua-hang">Hướng dẫn mua hàng</a>'
    + '<a href="/giao-hang-doi-tra">Giao hàng &amp; đổi trả</a><a href="/faq">Câu hỏi thường gặp</a>'
    + '<a href="/tra-cuu-don">Tra cứu đơn hàng</a><a href="/dieu-khoan">Điều khoản</a><a href="/bao-mat">Bảo mật</a></nav></footer>'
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
    shopName: info.shop_name,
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
    + 'var LABEL={moi:"Mới — shop đang xác nhận",dang_giao:"Đang giao",hoan_thanh:"Hoàn thành",huy:"Đã hủy"};'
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
    shopName: info.shop_name, content,
  });
}

async function sitemap(env, url) {
  const origin = url.origin;
  const { results } = await env.DB.prepare(
    "SELECT id, name, updated_at FROM products WHERE active = 1 AND is_sample = 0 AND category != 'thuoc-la' ORDER BY sort ASC, id ASC LIMIT 1000"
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
      'X-Content-Type-Options': 'nosniff',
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
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const isGet = request.method === 'GET' || request.method === 'HEAD';
    try {
      if (path === '/' && isGet) return shopPage(env, url);
      if (path === '/admin' && isGet) return shopPage(env, url, { admin: true });
      const catMatch = path.match(/^\/danh-muc\/([a-z-]+)$/);
      if (catMatch && isGet) {
        if (!CAT_IDS.has(catMatch[1])) return notFoundPage(url);
        return shopPage(env, url, { category: catMatch[1] });
      }
      const prodMatch = path.match(/^\/p\/(\d+)(?:-[a-z0-9-]*)?$/);
      if (prodMatch && isGet) {
        const product = await env.DB.prepare('SELECT * FROM products WHERE id = ? AND active = 1')
          .bind(Number(prodMatch[1])).first();
        if (!product) return notFoundPage(url);
        const canonical = productPath(product);
        if (path !== canonical) {
          return Response.redirect(url.origin + canonical, 301);
        }
        return shopPage(env, url, { product });
      }
      if (INFO_PAGES[path.slice(1)] && isGet) return infoPage(env, url, path.slice(1));
      if (path === '/tra-cuu-don' && isGet) return lookupPage(env, url);
      if (path === '/sitemap.xml' && isGet) return sitemap(env, url);
      if (path === '/robots.txt' && isGet) {
        return new Response(
          'User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nDisallow: /tra-cuu-don\n'
          + 'Disallow: /danh-muc/thuoc-la\n\nSitemap: ' + url.origin + '/sitemap.xml\n',
          { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=3600' } });
      }
      if (path === '/api/shop' && request.method === 'GET') {
        return json({
          ok: true, ...(await shopInfo(env)),
          categories: CATEGORIES, health_warning: HEALTH_WARNING,
        }, 200, { 'Cache-Control': 'public, max-age=60' });
      }
      if (path === '/api/products' && request.method === 'GET') return handleProducts(url, env);
      const apiProd = path.match(/^\/api\/products\/(\d+)$/);
      if (apiProd && request.method === 'GET') return handleProductDetail(env, Number(apiProd[1]));
      if (path === '/api/suggest' && request.method === 'GET') return handleSuggest(url, env);
      if (path === '/api/orders/lookup' && request.method === 'POST') return handleOrderLookup(request, env);
      if (path === '/api/orders' && request.method === 'POST') return handleCreateOrder(request, env);
      if (path.startsWith('/api/admin/')) return handleAdmin(request, env, url);
      if (path.startsWith('/img/') && isGet) {
        const key = decodeURIComponent(path.slice(5));
        if (!/^products\/[A-Za-z0-9._-]+$/.test(key)) return err('Không tìm thấy ảnh.', 404);
        const obj = await env.IMAGES.get(key);
        if (!obj) return err('Không tìm thấy ảnh.', 404);
        return new Response(obj.body, {
          headers: {
            'Content-Type': (obj.httpMetadata && obj.httpMetadata.contentType) || 'application/octet-stream',
            'Cache-Control': 'public, max-age=31536000, immutable',
            'X-Content-Type-Options': 'nosniff',
          },
        });
      }
      if (path.startsWith('/api/')) return err('Không tìm thấy.', 404);
      return notFoundPage(url);
    } catch (e) {
      console.error(e);
      return err('Lỗi máy chủ, vui lòng thử lại sau.', 500);
    }
  },
};
