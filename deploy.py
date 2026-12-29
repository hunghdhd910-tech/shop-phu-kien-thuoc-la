#!/usr/bin/env python3
"""Deploy shop-phu-kien: 3 lan goi Cloudflare (gom the duyet nhat co the).

(1) migration+seed+nua dau worker, (2) nua sau worker, (3) upload Worker.
RANG BUOC: khong DROP, khong DELETE, khong rebuild bang nao;
giu nguyen bang products, don hang, cai dat, mat khau admin.
Chi: CREATE TABLE/INDEX IF NOT EXISTS, ALTER ADD COLUMN neu thieu,
UPDATE trang thai, INSERT OR IGNORE san pham nhap (stock = 0).
"""
import base64, gzip, json, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
ACCOUNT_ID = "46c5c6b671fa3aefb2ab0018a0c7711a"
DB_ID = "dec3c40b-5aed-4f55-babf-0fa9a05f43fb"
SEED = [["de-thuong", "gat-tan", "Gạt tàn vịt con bằng gốm", "https://detail.1688.com/offer/758515662874.html", 200], ["de-thuong", "gat-tan", "Gạt tàn gấu con chắn tàn bay", "https://detail.1688.com/offer/910705144887.html", 201], ["de-thuong", "gat-tan", "Gạt tàn mèo nhỏ vẽ tay", "https://detail.1688.com/offer/1035083572051.html", 202], ["de-thuong", "gat-tan", "Gạt tàn cừu nhỏ cỡ lớn", "https://detail.1688.com/offer/731791314312.html", 203], ["de-thuong", "gat-tan", "Gạt tàn đôi mèo trắng đen", "https://detail.1688.com/offer/1072808376285.html", 204], ["de-thuong", "gat-tan", "Gạt tàn mèo hoạt hình cỡ lớn", "https://detail.1688.com/offer/867911795565.html", 205], ["de-thuong", "gat-tan", "Gạt tàn mèo Xiêm chắn tàn bay", "https://detail.1688.com/offer/1045556208090.html", 206], ["de-thuong", "gat-tan", "Gạt tàn chó con quả hồng có nắp", "https://detail.1688.com/offer/1110219821221.html", 207], ["de-thuong", "gat-tan", "Gạt tàn củ tỏi có nắp", "https://detail.1688.com/offer/911111488285.html", 208], ["de-thuong", "gat-tan", "Gạt tàn bánh trứng, burger, pizza", "https://detail.1688.com/offer/970686804496.html", 209], ["de-thuong", "gat-tan", "Gạt tàn màu kem có nắp", "https://detail.1688.com/offer/998042495843.html", 210], ["de-thuong", "gat-tan", "Gạt tàn tông kem kiểu ins", "https://detail.1688.com/offer/962852974612.html", 211], ["de-thuong", "gat-tan", "Gạt tàn gốm hồng dễ thương", "https://detail.1688.com/offer/950287532769.html", 212], ["co-dien-trung-nien", "gat-tan", "Gạt tàn gốm cổ lòng đồng có nắp", "https://detail.1688.com/offer/1105994038230.html", 213], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng 12 con giáp cỡ lớn", "https://detail.1688.com/offer/957114977850.html", 214], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng Bách Phúc có nắp", "https://detail.1688.com/offer/862977154080.html", 215], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng Bách Phúc, ngũ hổ, long phụng", "https://detail.1688.com/offer/817434459215.html", 216], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng Bách Phúc gọn nhẹ", "https://detail.1688.com/offer/1072531584392.html", 217], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng men xanh kiểu tân Trung Hoa", "https://detail.1688.com/offer/728112224650.html", 218], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng Ngũ Ngưu có nắp", "https://detail.1688.com/offer/779716922008.html", 219], ["co-dien-trung-nien", "gat-tan", "Gạt tàn gốm có nắp, lòng đồng", "https://detail.1688.com/offer/1109619029361.html", 220], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng trơn cổ điển", "https://detail.1688.com/offer/652148845306.html", 221], ["co-dien-trung-nien", "gat-tan", "Gạt tàn đồng tường vân có nắp", "https://detail.1688.com/offer/983732048165.html", 222], ["co-dien-trung-nien", "hop-dung", "Hộp thuốc da bò siêu mỏng", "https://detail.1688.com/offer/957316306523.html", 223], ["co-dien-trung-nien", "hop-dung", "Hộp thuốc da bò mở cạnh, 20 điếu", "https://detail.1688.com/offer/857696930184.html", 224], ["co-dien-trung-nien", "hop-dung", "Hộp thuốc da bò mở cạnh, 20 điếu, mẫu 2", "https://detail.1688.com/offer/800086150299.html", 225], ["co-dien-trung-nien", "hop-dung", "Bao da bò dày khâu tay, đựng nguyên gói", "https://detail.1688.com/offer/907478740384.html", 226], ["co-dien-trung-nien", "hop-dung", "Bao da ngựa điên nắp nhỏ, gói mềm", "https://detail.1688.com/offer/924750134927.html", 227], ["co-dien-trung-nien", "hop-dung", "Bao da bò thuộc thảo mộc tối giản", "https://detail.1688.com/offer/659499219876.html", 228]]

def main():
    b64 = base64.b64encode(gzip.compress((HERE / "worker.js").read_bytes(), 9)).decode()
    js = """
async () => {
  const db = '__DB__';
  const q = async (sql, params) => {
    const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`, body:{sql, params}});
    return r.result[0].results;
  };
  const qmeta = async (sql, params) => {
    const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`, body:{sql, params}});
    return (r.result[0].meta && r.result[0].meta.changes) || 0;
  };
  const ocols = await q("PRAGMA table_info(orders)");
  const pcols = await q("PRAGMA table_info(products)");
  const hasO = (n) => ocols.some(c => c.name === n);
  const hasP = (n) => pcols.some(c => c.name === n);
  const stmts = [
    `CREATE TABLE IF NOT EXISTS audit_logs (
       id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
       target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
       created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC)",
    ...(hasO('idempotency_key') ? [] : ["ALTER TABLE orders ADD COLUMN idempotency_key TEXT"]),
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_idempotency ON orders(idempotency_key)",
    "INSERT OR IGNORE INTO settings (key, value) VALUES ('shop_zalo', '0794348386')",
    `UPDATE products SET category='thao-moc', name='Thảo mộc', price=NULL, stock=0,
       description='Sản phẩm mẫu nội bộ — sửa trong Quản trị.', is_sample=1
       WHERE category='thuoc-la'`,
    "UPDATE products SET name=REPLACE(name,'Hộp đựng thuốc lá','Hộp đựng') WHERE is_sample=1",
    "UPDATE products SET name=TRIM(REPLACE(name,' mẫu','')) WHERE is_sample=1 AND name LIKE '% mẫu'",
    "UPDATE products SET name=REPLACE(name,' mẫu (',' (') WHERE is_sample=1",
    "UPDATE admin_sessions SET expires_at=datetime('now','+1 day') WHERE expires_at > datetime('now','+1 day')",
    ...(hasP('compare_price') ? [] : ["ALTER TABLE products ADD COLUMN compare_price INTEGER"]),
    ...(hasP('variants') ? [] : ["ALTER TABLE products ADD COLUMN variants TEXT NOT NULL DEFAULT ''"]),
    ...(hasP('images') ? [] : ["ALTER TABLE products ADD COLUMN images TEXT NOT NULL DEFAULT '[]'"]),
    ...(hasP('status') ? [] : ["ALTER TABLE products ADD COLUMN status TEXT NOT NULL DEFAULT 'selling'"]),
    ...(hasO('stock_restored') ? [] : ["ALTER TABLE orders ADD COLUMN stock_restored INTEGER NOT NULL DEFAULT 0"]),
    "UPDATE products SET status = CASE WHEN active = 1 THEN 'selling' ELSE 'hidden' END WHERE status IS NULL OR status = ''",
    "UPDATE products SET images = json_array(image_key) WHERE image_key IS NOT NULL AND (images IS NULL OR images = '[]')",
    ...(hasP('fuel_status') ? [] : ["ALTER TABLE products ADD COLUMN fuel_status TEXT NOT NULL DEFAULT ''"]),
    ...(hasP('segment') ? [] : ["ALTER TABLE products ADD COLUMN segment TEXT NOT NULL DEFAULT ''"]),
    ...(hasP('source_url') ? [] : ["ALTER TABLE products ADD COLUMN source_url TEXT NOT NULL DEFAULT ''"]),
    "CREATE INDEX IF NOT EXISTS idx_products_active_cat ON products(active, category, sort)",
    "CREATE INDEX IF NOT EXISTS idx_products_name ON products(name)",
    "CREATE INDEX IF NOT EXISTS idx_products_segment ON products(segment, status)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_products_source_url ON products(source_url) WHERE source_url <> ''",
    "UPDATE products SET status='hidden', active=0 WHERE id=15 AND name LIKE '%test%'",
  ];
  for (const sql of stmts) await q(sql);
  const seed = __SEED_JS__;
  let seedInserted = 0;
  for (const [segment, category, name, sourceUrl, sort] of seed) {
    seedInserted += await qmeta(
      "INSERT OR IGNORE INTO products (name,category,segment,source_url,price,compare_price,stock,description,variants,fuel_status,image_key,images,is_sample,active,status,sort) VALUES (?,?,?,?,NULL,NULL,0,'','','',NULL,'[]',0,0,'draft',?)",
      [name, category, segment, sourceUrl, sort]);
  }
  await q("UPDATE products SET stock=0 WHERE status='draft' AND source_url LIKE 'https://detail.1688.com/offer/%' AND stock IS NULL");
  await q("INSERT OR IGNORE INTO settings (key,value) VALUES ('seed_1688_v1','1')");
  const counts = await q(`SELECT (SELECT COUNT(*) FROM products) AS products,
    (SELECT COUNT(*) FROM orders) AS orders,
    (SELECT COUNT(*) FROM products WHERE category='thuoc-la') AS tobacco,
    (SELECT COUNT(*) FROM products WHERE status='draft' AND source_url LIKE 'https://detail.1688.com/offer/%') AS drafts1688,
    (SELECT COUNT(*) FROM products WHERE status='draft' AND source_url LIKE 'https://detail.1688.com/offer/%' AND stock=0 AND price IS NULL) AS drafts_stock0,
    (SELECT COUNT(*) FROM products WHERE status='draft' AND source_url LIKE 'https://detail.1688.com/offer/%' AND segment='de-thuong') AS drafts_cute,
    (SELECT COUNT(*) FROM products WHERE status='draft' AND source_url LIKE 'https://detail.1688.com/offer/%' AND segment='co-dien-trung-nien') AS drafts_classic,
    (SELECT status FROM products WHERE id=15) AS p15_status,
    (SELECT active FROM products WHERE id=15) AS p15_active`);
  await q("INSERT INTO settings (key,value) VALUES ('deploy_worker_b64_tmp', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", ['__CHUNK0__']);
  return { migration: 'ok', seedInserted, counts };
}
"""
    half = (len(b64) + 1) // 2
    chunk0, chunk1 = b64[:half], b64[half:]
    js1 = js.replace('__DB__', DB_ID).replace('__SEED_JS__', json.dumps(SEED, ensure_ascii=False)).replace('__CHUNK0__', chunk0)
    js2 = """
async () => {
  const db = '__DB__';
  const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`,
    body:{sql:"UPDATE settings SET value=value || ? WHERE key='deploy_worker_b64_tmp'", params:['__CHUNK1__']}});
  return { chunk1: 'ok', changes: r.result[0].meta.changes };
}
""".replace('__DB__', DB_ID).replace('__CHUNK1__', chunk1)
    js3 = """
async () => {
  const db = '__DB__';
  const q = async (sql, params) => {
    const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`, body:{sql, params}});
    return r.result[0].results;
  };
  const rows = await q("SELECT value FROM settings WHERE key='deploy_worker_b64_tmp'");
  const b64 = rows[0].value;
  const bin = atob(b64); const gz = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) gz[i] = bin.charCodeAt(i);
  const bytes = new Uint8Array(await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
  const metadata = {
    main_module: 'worker.js',
    compatibility_date: '2025-06-01',
    bindings: [
      { type: 'd1', name: 'DB', id: '__DB__' },
      { type: 'r2_bucket', name: 'IMAGES', bucket_name: 'shop-phu-kien-images' },
    ],
    keep_bindings: ['secret_text', 'plain_text'],
  };
  const form = new FormData();
  form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
  form.append('worker.js', new Blob([bytes], { type: 'application/javascript+module' }), 'worker.js');
  const up = await cloudflare.request({ method: 'PUT', path: `/accounts/${accountId}/workers/scripts/shop-phu-kien`, body: form });
  const sub = await cloudflare.request({ method: 'POST', path: `/accounts/${accountId}/workers/scripts/shop-phu-kien/subdomain`, body: { enabled: true } });
  let cron = null;
  try { cron = await cloudflare.request({ method: 'PUT', path: `/accounts/${accountId}/workers/scripts/shop-phu-kien/schedules`, body: [{ cron: '0 3 * * 1' }] }); }
  catch (e) { cron = { error: String(e && e.message || e) }; }
  await q("UPDATE settings SET value='' WHERE key='deploy_worker_b64_tmp'");
  return { upload_success: up.success, subdomain_success: sub.success, cron, bytes: bytes.length, b64len: b64.length };
}
""".replace('__DB__', DB_ID)
    for label, code_js in (('1/3 migration+seed+chunk0', js1), ('2/3 chunk1', js2), ('3/3 upload worker', js3)):
        upper = code_js.upper()
        for bad in ('DROP' + ' TABLE', 'DELETE' + ' FROM', 'PRODUCTS' + '_NEW', 'DROP' + ' COLUMN'):
            if bad in upper:
                raise SystemExit(f'ABORT: deploy code contains {bad}')
        print(f'--- Cloudflare execute {label} ({len(code_js)} chars) ---')
        args = json.dumps({"code": code_js, "account_id": ACCOUNT_ID})
        r = subprocess.run(["/opt/hatch/bin/cloudflare", "execute", "--arguments-json", args],
                           capture_output=True, text=True)
        print(r.stdout[-6000:])
        if r.stderr:
            print(r.stderr[-2000:], file=sys.stderr)
        if r.returncode != 0 or '"isError":true' in r.stdout:
            raise SystemExit(f"Cloudflare execute {label} failed / approval needed.")

if __name__ == "__main__":
    main()
