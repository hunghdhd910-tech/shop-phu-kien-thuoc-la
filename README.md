# Shop phụ kiện thuốc lá

Web bán lẻ tiếng Việt, ưu tiên điện thoại, **chủ yếu bán phụ kiện thuốc lá**
(bật lửa, gạt tàn, hộp đựng, ống điếu/tẩu, giấy cuốn, vệ sinh/bảo quản).
Thuốc lá chỉ là danh mục phụ ở cuối. Giá hiển thị trực tiếp trên web,
giỏ hàng + đặt hàng trực tiếp trên web (không qua Zalo).

Chạy trên Cloudflare giống BookAff:

| Thành phần | Tên |
|---|---|
| Worker | `shop-phu-kien` |
| D1 (SQLite) | `shop-phu-kien-db` |
| R2 (ảnh sản phẩm) | `shop-phu-kien-images` |
| Source local | `workspace/shop-phu-kien-cloudflare/` |

## File

- `worker.js` — toàn bộ web (giao diện + API) trong một file Worker.
- `schema.sql` — bảng `products`, `orders`, `order_items`, `settings`,
  `admin_sessions`, `rate_limits`, index lọc/tìm kiếm/tra cứu đơn
  + 14 sản phẩm ghi rõ "Mẫu" (chỉ xem trước giao diện: không đặt hàng
  được ở cả giao diện lẫn API, không vào sitemap, trang chi tiết
  `noindex` và không có JSON-LD Product/Offer; mục thuốc lá mẫu
  không giá/không tồn kho).
- `wrangler.toml` — binding `DB` (D1) và `IMAGES` (R2).

## Tính năng

### SEO (chỉ tối ưu cho phụ kiện, không quảng bá thuốc lá)

- Title/meta description/canonical/OG/Twitter server-rendered cho trang chủ,
  từng danh mục phụ kiện (`/danh-muc/{id}`) và từng sản phẩm
  (`/p/{id}-{slug}`, URL cũ `/p/{id}` tự chuyển 301 về URL chuẩn).
- `/sitemap.xml`: trang chủ, danh mục + sản phẩm **phụ kiện thật** đang bán,
  trang thông tin — không đưa thuốc lá và không đưa sản phẩm mẫu vào sitemap.
  Trang chi tiết sản phẩm mẫu: `noindex` (meta + `X-Robots-Tag`), không
  JSON-LD Product/Offer, không hiện giá mẫu; sản phẩm mẫu cũng bị loại khỏi
  ItemList/noscript ở trang chủ và trang danh mục.
  `/robots.txt`: chặn `/admin`, `/api/`, `/tra-cuu-don`, danh mục thuốc lá.
- JSON-LD: `WebSite`/`Organization`/`ItemList` (trang chủ),
  `CollectionPage` + `BreadcrumbList` (danh mục),
  `Product` + `Offer` giá VND/tình trạng hàng + `BreadcrumbList` (sản phẩm phụ kiện).
- Danh mục/sản phẩm thuốc lá: `noindex`, không OG, không JSON-LD quảng bá,
  giữ cảnh báo sức khỏe.
- Semantic HTML, alt ảnh, lazy-load ảnh, liên kết nội bộ danh mục ↔ sản phẩm,
  cache header cho trang/API/ảnh (ảnh R2 `immutable` 1 năm).

### Bán hàng

- Sản phẩm mẫu (`is_sample`): nút thêm giỏ/đặt hàng bị khóa với nhãn
  "Sản phẩm mẫu — sắp khai trương", giỏ cũ chứa hàng mẫu tự bị loại kèm
  thông báo, API đặt hàng từ chối sản phẩm mẫu kể cả khi gọi thẳng.
  Khi shop chưa có sản phẩm thật nào đang bán (không mẫu, có giá, còn
  tồn kho), trang chủ hiện banner "Sắp khai trương — đang xem trước";
  banner tự ẩn khi có ít nhất 1 sản phẩm thật đang bán.
- Chi tiết sản phẩm (trang riêng + hộp chi tiết): mô tả, tồn kho, chọn số
  lượng, thêm giỏ, sản phẩm liên quan, chia sẻ/copy link, yêu thích.
- Sắp xếp giá tăng/giảm/mới nhất, lọc còn hàng, tìm kiếm có gợi ý,
  trạng thái lọc giữ trên URL; yêu thích + đã xem gần đây (localStorage).
- Giỏ hàng lưu khi tải lại trang, sửa số lượng/xóa từng món/xóa toàn bộ,
  tạm tính; checkout validate SĐT Việt Nam, báo lỗi tiếng Việt;
  đặt xong hiện mã đơn + tóm tắt.
- Tra cứu đơn tại `/tra-cuu-don` bằng mã đơn + SĐT (rate-limit,
  không lộ địa chỉ/thông tin khách).
- Trang thông tin: `/huong-dan-mua-hang`, `/giao-hang-doi-tra`, `/faq`,
  `/dieu-khoan`, `/bao-mat` — thông tin liên hệ shop sửa trong
  Quản trị → Cài đặt (điện thoại/địa chỉ/giờ mở cửa), chưa nhập thì hiện
  placeholder, không bịa thông tin.
- Admin: thống kê nhanh (sản phẩm, đơn mới, doanh thu hoàn thành/đang chờ),
  tìm/lọc đơn theo trạng thái, xuất CSV đơn/sản phẩm, nhân bản sản phẩm,
  xem trước ảnh khi upload.

### Nền tảng

- Cổng xác minh **18+** trước khi xem/mua; cảnh báo sức khỏe thuốc lá ở
  đầu trang, danh mục thuốc lá, giỏ hàng và chân trang.
- Tìm kiếm + lọc theo danh mục; trang chủ ("Tất cả phụ kiện") không hiện
  danh mục thuốc lá.
- Giỏ hàng (số lượng, tổng tiền), đặt hàng bằng form họ tên/SĐT/địa chỉ/
  ghi chú + xác nhận đủ 18 tuổi. Server tự tính tổng tiền từ giá trong DB
  (không tin giá client gửi), kiểm tra và trừ tồn kho phía server.
- Quản trị tại `/admin` (chỉ chủ shop): thêm/sửa/xóa sản phẩm
  (tên, giá, tồn kho, danh mục, ảnh upload lên R2), xem đơn và đổi trạng
  thái đơn, đổi tên shop, đổi mật khẩu.
- Bảo mật: escape XSS phía giao diện, prepared statements, cookie admin
  `httpOnly; Secure; SameSite=Strict`, mật khẩu hash PBKDF2, rate-limit
  đặt hàng/đăng nhập/kích hoạt, security headers (CSP, nosniff, DENY frame).

## Kích hoạt admin lần đầu

Admin **không** có mật khẩu mặc định và mã kích hoạt thật **không** nằm
trong repo này. Khi dựng web, người dựng tạo một mã kích hoạt một lần,
chỉ lưu **hash SHA-256** của mã vào bảng `settings`
(khóa `admin_activation_hash`) trong D1, rồi gửi mã riêng cho chủ shop.

Chủ shop vào `/admin` → mục "Kích hoạt admin lần đầu" → nhập mã kích hoạt
+ đặt mật khẩu admin (tối thiểu 8 ký tự). Kích hoạt xong mã bị xóa khỏi DB
và không dùng lại được. Nếu mất mã trước khi kích hoạt, người dựng web tạo
mã mới và ghi đè hash trong D1.

## Deploy

Cách đã dùng (giống BookAff, qua Cloudflare API bằng connector của Muse):
tạo D1 `shop-phu-kien-db` + R2 `shop-phu-kien-images`, áp `schema.sql`
vào D1, upload `worker.js` làm Worker `shop-phu-kien` với binding
`DB`/`IMAGES`, bật subdomain `workers.dev`.

Nếu dùng Wrangler trên máy cá nhân:

```bash
wrangler d1 execute shop-phu-kien-db --remote --file=schema.sql
wrangler deploy
```

Sau deploy, ghi hash mã kích hoạt admin vào D1 (không commit mã thật):

```sql
INSERT INTO settings (key, value) VALUES ('admin_activation_hash', '<sha256-của-mã>')
ON CONFLICT(key) DO UPDATE SET value = excluded.value;
```

## Lưu ý pháp lý (Việt Nam)

- Chỉ bán thuốc lá cho người **đủ 18 tuổi**; nên kiểm tra giấy tờ khi giao.
- **Quảng cáo, khuyến mại thuốc lá bị cấm** — web không chạy sale/giảm giá
  cho thuốc lá, không nội dung hướng tới người dưới 18 tuổi.
- **Không bán thuốc lá điện tử, thuốc lá nung nóng, shisha** (bị cấm).
- Luật sửa đổi Luật Phòng, chống tác hại của thuốc lá (thông qua
  21/11/2026) **cấm bán thuốc lá trên môi trường điện tử từ 1/7/2027**
  (trừ giao dịch giữa các bên kinh doanh thuốc lá hợp pháp) và hạn chế
  trưng bày thuốc lá trên môi trường điện tử. Cần rà soát lại danh mục
  thuốc lá trên web trước mốc này; phụ kiện là trọng tâm của shop.
- Kinh doanh thuốc lá bán lẻ cần giấy phép theo quy định hiện hành —
  chủ shop tự đảm bảo điều kiện kinh doanh của mình.

## Việc còn thiếu

- Tên shop thật + điện thoại/địa chỉ/giờ mở cửa (đang tạm "Cửa hàng phụ kiện",
  sửa trong Quản trị → Cài đặt; thông tin này hiện ở chân trang/trang thông tin
  và JSON-LD Organization).
- Kích hoạt admin lần đầu (chủ shop đặt mật khẩu qua mã kích hoạt một lần).
- Danh sách sản phẩm thật + giá + ảnh thay cho 14 sản phẩm "Mẫu"
  (sửa trong Quản trị → Sản phẩm).
