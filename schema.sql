-- Shop phụ kiện và thảo mộc — Cloudflare D1 schema
-- Áp dụng: POST /accounts/{id}/d1/database/{db}/query với từng câu lệnh,
-- hoặc: wrangler d1 execute shop-phu-kien-db --remote --file=schema.sql

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  price INTEGER,               -- VNĐ; NULL = chưa có giá, không đặt được
  compare_price INTEGER,       -- giá gốc VNĐ (gạch ngang), NULL = không có
  stock INTEGER NOT NULL DEFAULT 0,  -- nháp để 0, không đặt được
  description TEXT NOT NULL DEFAULT '',
  variants TEXT NOT NULL DEFAULT '',  -- màu/loại dạng text
  fuel_status TEXT NOT NULL DEFAULT '',  -- bật lửa: co-gas|chua-gas|co-xang|chua-xang
  segment TEXT NOT NULL DEFAULT '',      -- '' | de-thuong | co-dien-trung-nien
  source_url TEXT NOT NULL DEFAULT '',   -- link nguồn, CHỈ admin thấy
  source_id TEXT NOT NULL DEFAULT '',    -- ID nguồn, CHỈ admin thấy
  cost_cny REAL,                         -- giá nhập, CHỈ admin thấy
  rating REAL,                           -- đánh giá nguồn, CHỈ admin thấy
  sold_1688 INTEGER,                     -- đã bán ở nguồn (NULL = không rõ), CHỈ admin thấy
  import_note TEXT NOT NULL DEFAULT '',  -- ghi chú nhập/bỏ qua, CHỈ admin thấy
  image_key TEXT,              -- ảnh bìa, key trong R2 bucket shop-phu-kien-images
  images TEXT NOT NULL DEFAULT '[]',  -- JSON mảng key ảnh, phần tử đầu là bìa
  is_sample INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'selling',  -- draft | selling | hidden
  sort INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL UNIQUE,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  total INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'moi',  -- moi | dang_giao | hoan_thanh | huy
  idempotency_key TEXT UNIQUE,         -- chống đặt trùng/double-submit
  stock_restored INTEGER NOT NULL DEFAULT 0,  -- đã hoàn tồn khi hủy (chống hoàn 2 lần)
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS order_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id INTEGER NOT NULL REFERENCES orders(id),
  product_id INTEGER,
  name TEXT NOT NULL,
  price INTEGER NOT NULL,
  qty INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL
);

INSERT OR IGNORE INTO settings (key, value) VALUES ('shop_name', 'Cửa hàng phụ kiện');
INSERT OR IGNORE INTO settings (key, value) VALUES ('shop_zalo', '0794348386');

-- 14 sản phẩm mẫu (is_sample=1, nhãn public "Sắp bán"): chỉ xem trước giao diện,
-- không đặt hàng được (UI + API), không vào sitemap, trang chi tiết noindex,
-- không lộ giá/tồn/mô tả nội bộ ra public; mục thảo mộc mẫu không giá/không tồn kho.
INSERT OR IGNORE INTO products (id, name, category, price, stock, description, is_sample, sort) VALUES
  (1,  'Bật lửa gas',                 'bat-lua',      45000,  50, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 1),
  (2,  'Bật lửa xăng đá',             'bat-lua',      180000, 30, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 2),
  (3,  'Gạt tàn gốm',                 'gat-tan',      90000,  40, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 3),
  (4,  'Gạt tàn kim loại',            'gat-tan',      120000, 25, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 4),
  (5,  'Hộp đựng kim loại',  'hop-dung',     150000, 35, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 5),
  (6,  'Hộp đựng da',        'hop-dung',     220000, 20, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 6),
  (7,  'Tẩu gỗ',                      'tau',          350000, 10, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 7),
  (8,  'Ống điếu',                    'tau',          280000, 12, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 8),
  (9,  'Giấy cuốn (tệp)',             'giay-cuon',    25000,  100,'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 9),
  (10, 'Đầu lọc (hộp)',               'giay-cuon',    30000,  80, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 10),
  (11, 'Bộ vệ sinh tẩu',              've-sinh',      60000,  45, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 11),
  (12, 'Khay cuốn',                   'phu-kien-khac',110000, 18, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 12),
  (13, 'Hộp bảo quản độ ẩm',          've-sinh',      260000, 8,  'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 13),
  (14, 'Thảo mộc',                        'thao-moc',     NULL,   0,  'Sản phẩm mẫu nội bộ — sửa trong Quản trị.', 1, 99);

-- Index hỗ trợ lọc/tìm kiếm/tra cứu đơn
CREATE INDEX IF NOT EXISTS idx_products_active_cat ON products(active, category, sort);
CREATE INDEX IF NOT EXISTS idx_products_name ON products(name);
CREATE INDEX IF NOT EXISTS idx_products_segment ON products(segment, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_products_source_url ON products(source_url) WHERE source_url <> '';
CREATE INDEX IF NOT EXISTS idx_orders_code_phone ON orders(code, phone);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, id);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC);
