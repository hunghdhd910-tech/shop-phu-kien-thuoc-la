-- Thêm cột dữ liệu nguồn (admin-only) + chế độ demo. Chỉ ADD COLUMN, không DROP/DELETE/rebuild.
ALTER TABLE products ADD COLUMN source_id TEXT NOT NULL DEFAULT '';
ALTER TABLE products ADD COLUMN cost_cny REAL;
ALTER TABLE products ADD COLUMN rating REAL;
ALTER TABLE products ADD COLUMN sold_1688 INTEGER;
ALTER TABLE products ADD COLUMN import_note TEXT NOT NULL DEFAULT '';
INSERT OR IGNORE INTO settings (key, value) VALUES ('demo_mode', '1');
