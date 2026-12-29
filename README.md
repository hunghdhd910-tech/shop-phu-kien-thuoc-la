# Shop phụ kiện và thảo mộc

Web bán lẻ tiếng Việt, ưu tiên điện thoại, **chủ yếu bán phụ kiện**
(bật lửa, gạt tàn, hộp đựng, ống điếu/tẩu, giấy cuốn, vệ sinh/bảo quản)
và danh mục **thảo mộc**. Shop **không bán thuốc lá**, thuốc lá điện tử,
thuốc lá nung nóng, shisha hay nicotine. Giá hiển thị trực tiếp trên web,
khách đặt hàng trên web nhận mã đơn, shop gọi điện xác nhận phí giao và
thời gian giao. Zalo CSKH (nút nổi + mã QR tự tạo trong Worker) chỉ để hỗ trợ.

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
  `admin_sessions`, `rate_limits`, `audit_logs`, index lọc/tìm kiếm/tra cứu đơn
  + 14 sản phẩm mẫu (nhãn public "Sắp bán": không đặt hàng được ở cả
  giao diện lẫn API, không vào sitemap, trang chi tiết `noindex`, không có
  JSON-LD Product/Offer, không lộ giá/tồn/mô tả nội bộ; mục thảo mộc mẫu
  không giá/không tồn kho).
- `migration-2026-12-29-security.sql` — audit log, idempotency key cho đơn,
  Zalo mặc định, đổi mẫu thuốc lá thành thảo mộc.
- `deploy.py` — deploy qua Cloudflare API (chunk qua D1 như BookAff).
- `wrangler.toml` — binding `DB` (D1) và `IMAGES` (R2).

## Tính năng

### SEO (phụ kiện + thảo mộc, không quảng bá thuốc lá)

- Title/meta description/canonical/OG/Twitter server-rendered cho trang chủ,
  từng danh mục phụ kiện (`/danh-muc/{id}`) và từng sản phẩm
  (`/p/{id}-{slug}`, URL cũ `/p/{id}` tự chuyển 301 về URL chuẩn).
- `/sitemap.xml`: trang chủ, danh mục, trang thông tin và sản phẩm **thật
  đang bán** (không mẫu, có giá, còn tồn kho, gồm thảo mộc thật) —
  không đưa sản phẩm mẫu vào sitemap.
  Trang chi tiết sản phẩm mẫu: `noindex` (meta + `X-Robots-Tag`), không
  JSON-LD Product/Offer, không hiện giá mẫu; sản phẩm mẫu cũng bị loại khỏi
  ItemList/noscript ở trang chủ và trang danh mục.
  `/robots.txt`: chặn `/admin`, `/api/`, `/tra-cuu-don`, danh mục thuốc lá.
- JSON-LD: `WebSite`/`Organization`/`ItemList` (trang chủ),
  `CollectionPage` + `BreadcrumbList` (danh mục),
  `Product` + `Offer` giá VND/tình trạng hàng + `BreadcrumbList` (sản phẩm phụ kiện).
- Sản phẩm mẫu (kể cả thảo mộc mẫu): `noindex`, không OG/JSON-LD Offer.
  H1 trang sản phẩm là tên sản phẩm. Không tuyên bố y tế/lợi ích sức khỏe
  cho thảo mộc.
- Semantic HTML, alt ảnh, lazy-load ảnh, liên kết nội bộ danh mục ↔ sản phẩm,
  cache header cho trang/API/ảnh (ảnh R2 `immutable` 1 năm).

### Bán hàng

- Sản phẩm mẫu (`is_sample`): một nhãn duy nhất "Sắp bán", nút đặt hàng bị
  khóa, giỏ cũ chứa hàng mẫu tự bị loại kèm thông báo, API đặt hàng từ
  chối sản phẩm mẫu kể cả khi gọi thẳng, mô tả nội bộ không hiện public.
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
- Admin: thống kê nhanh, tìm/lọc đơn theo trạng thái, xuất CSV đơn/sản phẩm,
  nhân bản sản phẩm, xem trước ảnh khi upload, nhật ký quản trị, tải sao lưu JSON.
- Cài đặt shop trong Admin: tên shop, logo, điện thoại, **Zalo CSKH**
  (mặc định 0794348386, nút nổi + QR + chân trang tự cập nhật theo số),
  địa chỉ, giờ mở cửa, phí giao, thời gian giao, hạn đổi trả, cách thanh
  toán, Turnstile site key. Chưa nhập thì web hiện trạng thái chưa cấu hình/
  "shop xác nhận khi gọi điện", không bịa phí/thời gian/chính sách.
- Trang thông tin/tra cứu đơn có ô tìm kiếm + giỏ hàng như trang chủ;
  trang `/admin` không có popup 18+/giỏ/tìm kiếm và ẩn form kích hoạt
  sau khi admin đã kích hoạt.

### Nền tảng

- Popup xác nhận **18+** lần đầu vào (lưu lựa chọn trên trình duyệt, không
  chặn SEO bot đọc meta/sitemap phụ kiện); cảnh báo sức khỏe ở đầu trang,
  giỏ hàng và chân trang.
- Tìm kiếm + lọc theo danh mục; trang chủ ("Tất cả phụ kiện") không hiện
  danh mục thảo mộc (thảo mộc có trang danh mục riêng).
- Giỏ hàng (số lượng, tổng tiền), đặt hàng bằng form họ tên/SĐT/địa chỉ/
  ghi chú + xác nhận đủ 18 tuổi. Server tự tính tổng tiền từ giá trong DB
  (không tin giá client gửi), kiểm tra và trừ tồn kho phía server.
- Quản trị tại `/admin` (chỉ chủ shop): thêm/sửa/xóa sản phẩm
  (tên, giá, tồn kho, danh mục, ảnh upload lên R2), xem đơn và đổi trạng
  thái đơn, đổi tên shop, đổi mật khẩu.
### Bảo mật (rà soát như BookAff, theo giáo trình Cloudflare của Quang)

- **Admin auth/session**: mật khẩu PBKDF2-SHA256 100.000 vòng + salt riêng
  (giới hạn tối đa của Workers; Argon2/bcrypt không có sẵn), định dạng hash
  có ghi số vòng, hash cũ tự nâng cấp khi đăng nhập đúng, so sánh
  constant-time. Cookie phiên `HttpOnly; Secure; SameSite=Strict`, hạn 24 giờ,
  đổi mật khẩu thu hồi mọi phiên cũ và cấp phiên mới. Đăng nhập/kích hoạt
  sai 5 lần thì khóa tạm (15 phút/1 giờ theo IP), đúng thì reset bộ đếm.
  2FA TOTP tùy chọn trong Admin → Cài đặt (chưa bật cho tới khi chủ shop
  tự bật; đăng nhập khi đã bật cần mã 6 số).
- **CSRF/CORS**: API thay đổi dữ liệu chỉ nhận cùng Origin + chặn
  `Sec-Fetch-Site` cross-site; thao tác admin thêm double-submit CSRF token
  (kể cả link xuất CSV/sao lưu). Không bật CORS cho miền khác.
- **API public**: server tự tính giá/tổng/tồn kho từ DB, trừ tồn có điều
  kiện, chống đặt trùng bằng idempotency key + khóa nút gửi, validate
  SĐT Việt Nam/địa chỉ/số lượng, rate-limit đặt hàng theo IP + SĐT,
  tra cứu đơn cần mã đơn + SĐT, không lộ địa chỉ/SĐT khách, mã đơn có
  phần ngẫu nhiên dài. JSON public dùng whitelist trường.
- **Upload ảnh R2**: chỉ admin, kiểm tra magic bytes thật (chặn SVG/script
  giả ảnh), tối đa 5MB, giới hạn kích thước ảnh, tên file ngẫu nhiên,
  xóa EXIF/XMP (JPEG/PNG/WebP), rate-limit 40 ảnh/ngày; phục vụ ảnh với
  Content-Type cố định theo loại thật + nosniff + CSP sandbox.
- **Headers**: CSP (object-src/worker-src none, frame-ancestors none; còn
  `unsafe-inline` cho script/style nội tuyến của Worker một file — bỏ được
  khi tách JS/CSS thành file riêng), HSTS, nosniff, Referrer-Policy,
  Permissions-Policy, X-Frame-Options DENY, COOP/CORP same-origin.
- **SQL/XSS/CSV**: prepared statements toàn bộ, sort/filter whitelist,
  escape mọi dữ liệu khi render, JSON-LD thoát `<`, xuất CSV chống
  formula injection (ô bắt đầu `= + - @` được vô hiệu hóa).
- **Audit log** `audit_logs`: đăng nhập đúng/sai, kích hoạt, đổi mật khẩu,
  CRUD/nhân bản sản phẩm, đổi trạng thái đơn, cài đặt, upload, xuất dữ
  liệu, 2FA — chỉ admin xem (Admin → Nhật ký), không ghi mật khẩu/token.
- **Backup**: Worker tự sao lưu D1 hằng tuần (thứ Hai 03:00 UTC) vào R2
  prefix `backups/` (không phục vụ public, giữ 8 bản, không gồm mật khẩu/
  phiên); Admin → Cài đặt tải sao lưu JSON thủ công. Khôi phục: dùng
  `wrangler d1 execute shop-phu-kien-db --remote --file=<file.sql>` từ bản
  export SQL, hoặc nhập lại từ JSON sao lưu; nên thử khôi phục định kỳ.
  D1 Time Travel của Cloudflare cũng khôi phục được theo thời điểm.
- **Turnstile chống bot**: code sẵn, mặc định TẮT. Bật bằng cách đặt
  secret `TURNSTILE_SECRET_KEY` cho Worker (qua Cloudflare dashboard/
  Wrangler secret, không commit) + nhập site key trong Admin → Cài đặt;
  khi đó đăng nhập admin và đặt hàng đều phải qua xác minh.
- **Secrets**: không mật khẩu/mã kích hoạt/token trong repo; `.gitignore`
  chặn `.env*`, `*.pem`, `*.key`, file backup. Lỗi 500 trả thông báo
  chung, không lộ SQL/stack.
- Còn thiếu/cần chủ shop: bật Turnstile (cần tạo widget lấy keys), bật 2FA
  admin, tách JS/CSS để bỏ CSP `unsafe-inline`, staging riêng, resize ảnh
  phía server, xóa metadata GIF.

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
- Shop không bán thuốc lá; nếu bán thảo mộc cần tự đảm bảo nguồn gốc,
  nhãn mác và điều kiện kinh doanh theo quy định hiện hành, không quảng cáo
  công dụng y tế khi chưa được phép.

## Việc còn thiếu

- Tên shop thật, logo, điện thoại, địa chỉ, giờ mở cửa, phí giao, thời gian
  giao, hạn đổi trả, cách thanh toán (nhập trong Quản trị → Cài đặt;
  Zalo CSKH mặc định 0794348386 đã có sẵn nút + QR).
- Danh sách sản phẩm thật + giá + ảnh thay cho 14 sản phẩm mẫu "Sắp bán"
  (sửa trong Quản trị → Sản phẩm).
- Tùy chọn: bật 2FA admin và Turnstile chống bot (xem phần Bảo mật).

## Quản trị sản phẩm & đơn hàng (spec 8–12)

- Sản phẩm: thêm/sửa/ẩn/xóa/nhân bản trong Admin, tải **nhiều ảnh** từ điện
  thoại (trình duyệt tự nén tối đa 1600px trước upload, server kiểm tra
  magic bytes + xóa EXIF), chọn ảnh bìa, nhập tên/danh mục/giá/**giá gốc**/
  tồn kho/mô tả/**màu-loại (variants text)**. Trạng thái **Nháp / Đang bán /
  Ẩn** + nút **Xem trước** (chỉ admin). Đang bán bắt buộc có tên, danh mục,
  giá và ảnh (báo lỗi rõ); Nháp được thiếu. Hết tồn kho tự hiện "Hết hàng",
  không đặt được. Sản phẩm Đang bán thật (có giá, còn tồn) tự hiện trên web,
  có link `/p/{id}-{slug}` và tự vào sitemap; nháp/ẩn/hết hàng/mẫu không vào.
- Nút **Ẩn toàn bộ hàng mẫu** trong Admin → Sản phẩm (ẩn/hiện lại, không xóa
  dữ liệu). Banner "Sắp khai trương" tự tắt khi có sản phẩm thật đang bán.
- Đơn hàng: trạng thái Mới → Đã xác nhận → Đang giao → Hoàn tất / Hủy.
  Hủy đơn tự hoàn tồn kho đúng một lần; mở lại đơn đã hủy trừ tồn lại,
  không đủ tồn thì không mở được.
- **Báo đơn mới**: cấu hình trong Admin → Cài đặt (Telegram bot token +
  chat ID, email nhận). Token chỉ lưu phía server, không hiện lại, không
  vào public API/backup/repo. Chưa cấu hình thì admin ghi rõ "chưa bật
  thông báo". Telegram gửi trực tiếp qua Bot API khi có đơn; email gửi qua
  Resend khi Worker có secret `RESEND_API_KEY` + `EMAIL_FROM`. Lỗi gửi
  thông báo không làm hỏng việc đặt hàng.
- Sao lưu/xuất file: CSV sản phẩm, CSV đơn hàng, JSON sao lưu shop
  (Admin → Cài đặt), đều chỉ admin tải và không chứa mật khẩu/hash/token.

## Nội dung mẫu trong admin (29/12/2026)

- Cài đặt shop có placeholder/gợi ý đầy đủ: tên shop, logo, điện thoại/Zalo
  (mặc định 0794348386), địa chỉ, giờ làm việc (từ–đến, các ngày), khu vực giao,
  thời gian giao nội thành/tỉnh khác, phí giao, ngưỡng miễn phí giao (tùy chọn),
  cách thanh toán COD/chuyển khoản (chuyển khoản chỉ sau khi shop xác nhận đơn),
  hạn đổi trả, Zalo nhận đổi trả (trống = Zalo CSKH), phí gửi đổi hàng lỗi do
  shop/khách chịu. Trang /giao-hang-doi-tra tự dựng từ các trường này; trường
  chưa nhập thì ẩn câu tương ứng hoặc ghi shop xác nhận khi gọi điện, không hiện
  dấu [ ] và không bịa số.
- Form sản phẩm có gợi ý: tên = [Loại] + [chất liệu/kiểu] + [điểm chính]
  (vd "Gạt tàn gốm có nắp, đường kính 12 cm"); mô tả mẫu các dòng Chất liệu /
  Kích thước, trọng lượng / Màu-loại / Trong hộp gồm / Lưu ý sử dụng; gợi ý ảnh
  1 bìa nền sáng, 2 góc khác, 1 cận chất liệu, 1 thấy kích thước, ảnh vuông.
- Bật lửa có trường "đã có sẵn gas/xăng chưa" (co-gas/chua-gas/co-xang/chua-xang);
  trang chi tiết hiện tình trạng và lưu ý hàng dễ cháy có thể bị đơn vị vận
  chuyển từ chối/hạn chế tuyến; trang giao hàng cũng ghi lưu ý này.

## Update 29/12/2026 (đợt 2): tách admin, og/favicon, phân khúc, 29 nháp 1688

- Trang public không còn chứa markup/JS khối Quản trị (chỉ 1 H1); `/admin`
  tách hẳn, chỉ H1 "Quản trị cửa hàng", đăng nhập/mật khẩu admin giữ nguyên.
- Thêm `og:image` 1200×630 tự vẽ (`/og-image.png`, nhúng trong Worker) và
  favicon (`/favicon.png`, `/favicon.ico`) cho mọi trang; sản phẩm thật có
  ảnh riêng thì og:image dùng ảnh sản phẩm.
- Trang chủ có ô danh mục kèm hình minh họa SVG tự vẽ và khối "Sắp ra mắt"
  giới thiệu 2 phân khúc; không bịa giá/ngày ra mắt.
- Phân khúc sản phẩm: `de-thuong` (Dễ thương) và `co-dien-trung-nien`
  (Cổ điển trung niên). Khách lọc ở thanh công cụ/`?segment=...`, admin sửa
  trong form sản phẩm. Sản phẩm mẫu cũ để trống phân khúc.
- `source_url`: link nguồn dạng `https://detail.1688.com/offer/ID.html`,
  CHỈ hiện trong admin (bảng sản phẩm, form, CSV admin, backup admin);
  không vào public API/HTML/sitemap. Nhân bản sản phẩm không copy link nguồn
  (tránh trùng unique index).
- Thêm 29 sản phẩm NHÁP (13 gạt tàn Dễ thương, 10 gạt tàn + 6 hộp đựng
  Cổ điển trung niên) từ danh sách 1688 Quang gửi: giá/tồn kho/ảnh để trống
  (`stock = 0`), mô tả trống, không bịa chất
  liệu/kích thước. Deploy không DROP/DELETE/rebuild bảng nào, giữ nguyên bảng products. Seed bằng INSERT OR IGNORE theo link nguồn nên
  deploy lại không tạo trùng và không hồi sinh sản phẩm admin đã xóa.
- Sản phẩm test id=15 chỉ chuyển trạng thái Ẩn (không xóa), gỡ khỏi web
  public + sitemap; đơn hàng/cài đặt/mật khẩu admin giữ nguyên.
- Điện thoại 360/390px: header tìm kiếm xuống hàng riêng, chữ input 16px,
  nút bấm tối thiểu 44–48px, chip danh mục tự xuống dòng, lưới 2 cột,
  giỏ/form/admin không tràn ngang, nút Zalo nổi không che nút đặt hàng
  (drawer giỏ hàng nằm trên nút Zalo, trang có khoảng đệm đáy trên mobile).


## Nhập 189 sản phẩm 1688 (29/12/2026)

- Dữ liệu gốc TSV đợt 1: `data/import-189-2026-12-29.tsv`, bản đã chuẩn bị: `data/import-189-prepared.json`.
- `import_189_prepare.py`: parse TSV, lọc thương hiệu không rõ chính hãng (để Nháp), đặt tên VN ngắn, tải ảnh nén WebP.
- `deploy_import189.py`: migration ADD COLUMN (`source_id`, `cost_cny`, `rating`, `sold_1688`, `import_note` — chỉ admin thấy), upsert theo `source_url`, upload Worker. Không DROP/DELETE/rebuild.
- Kết quả: 153 sản phẩm Đang bán công khai, 36 Nháp do thương hiệu, 0 lỗi ảnh. Giá đã gồm phí ship 20.000đ.
- Chế độ demo mặc định BẬT: banner "Bản demo, chưa nhận đơn", khóa đặt hàng UI + API; công tắc trong Admin → Cài đặt. Nhập tồn kho thật trước khi tắt demo.
- Danh sách mặc định xếp theo lượt bán 1688, rồi sao, đúng thứ tự dòng; nút Xem thêm 24 sản phẩm/lần, ảnh lazy-load.

### Đợt nhập tiếp theo (đợt 2...)

1. Lưu TSV mới vào `data/` (9 cột Tab như đợt 1: ID 1688, D/C, danh mục, giá bán, giá nhập CNY, sao, đã bán, tên gốc, tên file ảnh).
2. Chạy `python3 import_189_prepare.py data/<file-dot-moi>.tsv` — script parse theo file đầu vào, lọc thương hiệu/vape (Nháp), đặt tên/mô tả VN, tải ảnh nén WebP vào `data/images189/`, xuất `data/import-189-prepared.json`.
3. Nhập vào D1/R2 idempotent theo ID 1688 (`source_url`): ID đã có thì cập nhật, không tạo trùng, không DROP/DELETE. Ảnh WebP upload R2 khóa `products/import189-<ID>.webp`.
4. Sản phẩm thương hiệu bị bỏ qua/ẩn vẫn giữ trong DB (Nháp/Ẩn + lý do ở `import_note`, chỉ admin thấy) và trong Excel đối chiếu.
