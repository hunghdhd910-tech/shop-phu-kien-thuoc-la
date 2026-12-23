-- Migration 2026-12-24: index cho SEO/tìm kiếm/tra cứu đơn (không xóa dữ liệu)
CREATE INDEX IF NOT EXISTS idx_products_active_cat ON products(active, category, sort);
CREATE INDEX IF NOT EXISTS idx_products_name ON products(name);
CREATE INDEX IF NOT EXISTS idx_orders_code_phone ON orders(code, phone);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, id);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);
