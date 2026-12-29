-- Bảo mật như BookAff + đổi danh mục Thuốc lá thành Thảo mộc (29/12/2026)
-- An toàn: không xóa sản phẩm/đơn/admin hiện tại.
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC);
ALTER TABLE orders ADD COLUMN idempotency_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_idempotency ON orders(idempotency_key);
INSERT OR IGNORE INTO settings (key, value) VALUES ('shop_zalo', '0794348386');
-- Đổi sản phẩm mẫu thuốc lá thành thảo mộc, bỏ chữ "mẫu" khỏi tên mẫu public
UPDATE products SET category = 'thao-moc', name = 'Thảo mộc', price = NULL, stock = 0,
  description = 'Sản phẩm mẫu nội bộ — sửa trong Quản trị.', is_sample = 1
  WHERE category = 'thuoc-la';
UPDATE products SET name = REPLACE(name, 'Hộp đựng thuốc lá', 'Hộp đựng') WHERE is_sample = 1;
UPDATE products SET name = TRIM(REPLACE(name, ' mẫu', '')) WHERE is_sample = 1 AND name LIKE '% mẫu';
UPDATE products SET name = REPLACE(name, ' mẫu (', ' (') WHERE is_sample = 1;
-- Phiên admin cũ: rút hạn tối đa còn 24 giờ kể từ migration
UPDATE admin_sessions SET expires_at = datetime('now', '+1 day')
  WHERE expires_at > datetime('now', '+1 day');
DELETE FROM admin_sessions WHERE expires_at <= datetime('now');
