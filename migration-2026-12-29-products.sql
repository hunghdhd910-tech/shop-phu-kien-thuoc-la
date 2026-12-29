-- Spec 8-12: đa ảnh, giá gốc, variants, trạng thái, hủy đơn hoàn tồn (29/12/2026)
ALTER TABLE products ADD COLUMN compare_price INTEGER;
ALTER TABLE products ADD COLUMN variants TEXT NOT NULL DEFAULT '';
ALTER TABLE products ADD COLUMN images TEXT NOT NULL DEFAULT '[]';
ALTER TABLE products ADD COLUMN status TEXT NOT NULL DEFAULT 'selling';
ALTER TABLE orders ADD COLUMN stock_restored INTEGER NOT NULL DEFAULT 0;
UPDATE products SET status = CASE WHEN active = 1 THEN 'selling' ELSE 'hidden' END;
UPDATE products SET images = json_array(image_key) WHERE image_key IS NOT NULL AND images = '[]';
