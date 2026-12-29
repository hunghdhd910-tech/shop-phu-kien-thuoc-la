-- Nội dung mẫu settings + tình trạng gas/xăng bật lửa (29/12/2026)
ALTER TABLE products ADD COLUMN fuel_status TEXT NOT NULL DEFAULT '';
