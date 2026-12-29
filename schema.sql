-- Shop phụ kiện thuốc lá — Cloudflare D1 schema
-- Áp dụng: POST /accounts/{id}/d1/database/{db}/query với từng câu lệnh,
-- hoặc: wrangler d1 execute shop-phu-kien-db --remote --file=schema.sql

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  price INTEGER,               -- VNĐ; NULL = chưa có giá, không đặt được
  stock INTEGER NOT NULL DEFAULT 0,
  description TEXT NOT NULL DEFAULT '',
  image_key TEXT,              -- key trong R2 bucket shop-phu-kien-images
  is_sample INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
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

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL
);

INSERT OR IGNORE INTO settings (key, value) VALUES ('shop_name', 'Cửa hàng phụ kiện');

-- 14 sản phẩm mẫu (ghi rõ "Mẫu", is_sample=1): chỉ xem trước giao diện,
-- không đặt hàng được (UI + API), không vào sitemap, trang chi tiết noindex;
-- mục thuốc lá mẫu không giá/không tồn kho.
INSERT OR IGNORE INTO products (id, name, category, price, stock, description, is_sample, sort) VALUES
  (1,  'Bật lửa gas mẫu',                 'bat-lua',      45000,  50, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 1),
  (2,  'Bật lửa xăng đá mẫu',             'bat-lua',      180000, 30, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 2),
  (3,  'Gạt tàn gốm mẫu',                 'gat-tan',      90000,  40, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 3),
  (4,  'Gạt tàn kim loại mẫu',            'gat-tan',      120000, 25, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 4),
  (5,  'Hộp đựng thuốc lá kim loại mẫu',  'hop-dung',     150000, 35, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 5),
  (6,  'Hộp đựng thuốc lá da mẫu',        'hop-dung',     220000, 20, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 6),
  (7,  'Tẩu gỗ mẫu',                      'tau',          350000, 10, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 7),
  (8,  'Ống điếu mẫu',                    'tau',          280000, 12, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 8),
  (9,  'Giấy cuốn mẫu (tệp)',             'giay-cuon',    25000,  100,'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 9),
  (10, 'Đầu lọc mẫu (hộp)',               'giay-cuon',    30000,  80, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 10),
  (11, 'Bộ vệ sinh tẩu mẫu',              've-sinh',      60000,  45, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 11),
  (12, 'Khay cuốn mẫu',                   'phu-kien-khac',110000, 18, 'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 12),
  (13, 'Hộp bảo quản độ ẩm mẫu',          've-sinh',      260000, 8,  'Sản phẩm mẫu — sửa tên, giá và ảnh trong Quản trị.', 1, 13),
  (14, 'Thuốc lá (mẫu — chưa bán)',       'thuoc-la',     NULL,   0,  'Mục mẫu: chưa có giá và tồn kho, không đặt được. Chỉ bán cho người đủ 18 tuổi theo quy định pháp luật.', 1, 99);

-- Index hỗ trợ lọc/tìm kiếm/tra cứu đơn
CREATE INDEX IF NOT EXISTS idx_products_active_cat ON products(active, category, sort);
CREATE INDEX IF NOT EXISTS idx_products_name ON products(name);
CREATE INDEX IF NOT EXISTS idx_orders_code_phone ON orders(code, phone);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, id);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);
