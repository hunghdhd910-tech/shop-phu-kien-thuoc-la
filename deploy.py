#!/usr/bin/env python3
"""Deploy shop-phu-kien Worker via Cloudflare API (giống BookAff).

Áp migration 2026-12-29 (idempotent), upload worker.js qua chunk D1
(worker lớn hơn giới hạn argv), giữ binding DB/IMAGES, bật workers.dev
và cron backup hằng tuần.
"""
import base64
import gzip
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ACCOUNT_ID = "46c5c6b671fa3aefb2ab0018a0c7711a"
DB_ID = "dec3c40b-5aed-4f55-babf-0fa9a05f43fb"
CHUNK = 60000


def cf_execute(code: str):
    args = json.dumps({"code": code, "account_id": ACCOUNT_ID})
    r = subprocess.run(["/opt/hatch/bin/cloudflare", "execute", "--arguments-json", args],
                       capture_output=True, text=True)
    print(r.stdout[-4000:])
    if r.stderr:
        print(r.stderr[-2000:], file=sys.stderr)
    if r.returncode != 0 or "approval_expired" in (r.stdout + r.stderr) or '"isError":true' in r.stdout:
        raise SystemExit("Cloudflare execute failed / approval needed.")
    return r.stdout


def d1(code_body: str) -> str:
    return f"""
async () => {{
  const db = '{DB_ID}';
  const q = async (sql, params) => {{
    const r = await cloudflare.request({{method:'POST', path:`/accounts/${{accountId}}/d1/database/${{db}}/query`, body:{{sql, params}}}});
    return r.result[0].results;
  }};
  {code_body}
}}
"""


def main():
    # 1) Migration an toàn, chạy lại được
    cf_execute(d1("""
      const cols = await q("PRAGMA table_info(orders)");
      const hasIdem = cols.some(c => c.name === 'idempotency_key');
      const pcols = await q("PRAGMA table_info(products)");
      const hasCol = (n) => pcols.some(c => c.name === n);
      const ocols = cols;
      const hasStockRestored = ocols.some(c => c.name === 'stock_restored');
      const stmts = [
        `CREATE TABLE IF NOT EXISTS audit_logs (
           id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
           target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
           created_at TEXT NOT NULL DEFAULT (datetime('now')))`,
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC)",
        ...(hasIdem ? [] : ["ALTER TABLE orders ADD COLUMN idempotency_key TEXT"]),
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_idempotency ON orders(idempotency_key)",
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('shop_zalo', '0794348386')",
        `UPDATE products SET category='thao-moc', name='Thảo mộc', price=NULL, stock=0,
           description='Sản phẩm mẫu nội bộ — sửa trong Quản trị.', is_sample=1
           WHERE category='thuoc-la'`,
        "UPDATE products SET name=REPLACE(name,'Hộp đựng thuốc lá','Hộp đựng') WHERE is_sample=1",
        "UPDATE products SET name=TRIM(REPLACE(name,' mẫu','')) WHERE is_sample=1 AND name LIKE '% mẫu'",
        "UPDATE products SET name=REPLACE(name,' mẫu (',' (') WHERE is_sample=1",
        "UPDATE admin_sessions SET expires_at=datetime('now','+1 day') WHERE expires_at > datetime('now','+1 day')",
        "DELETE FROM admin_sessions WHERE expires_at <= datetime('now')",
        ...(hasCol('compare_price') ? [] : ["ALTER TABLE products ADD COLUMN compare_price INTEGER"]),
        ...(hasCol('variants') ? [] : ["ALTER TABLE products ADD COLUMN variants TEXT NOT NULL DEFAULT ''"]),
        ...(hasCol('images') ? [] : ["ALTER TABLE products ADD COLUMN images TEXT NOT NULL DEFAULT '[]'"]),
        ...(hasCol('status') ? [] : ["ALTER TABLE products ADD COLUMN status TEXT NOT NULL DEFAULT 'selling'"]),
        ...(hasStockRestored ? [] : ["ALTER TABLE orders ADD COLUMN stock_restored INTEGER NOT NULL DEFAULT 0"]),
        "UPDATE products SET status = CASE WHEN active = 1 THEN 'selling' ELSE 'hidden' END WHERE status IS NULL OR status = ''",
        "UPDATE products SET images = json_array(image_key) WHERE image_key IS NOT NULL AND (images IS NULL OR images = '[]')",
        ...(hasCol('fuel_status') ? [] : ["ALTER TABLE products ADD COLUMN fuel_status TEXT NOT NULL DEFAULT ''"]),
      ];
      for (const sql of stmts) await q(sql);
      const counts = await q("SELECT (SELECT COUNT(*) FROM products) AS products, (SELECT COUNT(*) FROM orders) AS orders, (SELECT COUNT(*) FROM products WHERE category='thuoc-la') AS tobacco, (SELECT COUNT(*) FROM products WHERE category='thao-moc') AS herbal");
      return { migration: 'ok', hasIdem, counts };
    """))

    # 2) Upload worker qua chunk
    b64 = base64.b64encode(gzip.compress((HERE / "worker.js").read_bytes(), 9)).decode()
    chunks = [b64[i:i + CHUNK] for i in range(0, len(b64), CHUNK)]
    print(f"worker gzip b64 {len(b64)} chars, {len(chunks)} chunks")
    cf_execute(d1("""
      await q("DROP TABLE IF EXISTS deploy_chunks");
      await q("CREATE TABLE deploy_chunks (idx INTEGER PRIMARY KEY, data TEXT)");
      return 'table ready';
    """))
    for i, chunk in enumerate(chunks):
        cf_execute(d1(f"await q('INSERT OR REPLACE INTO deploy_chunks (idx,data) VALUES (?,?)', [{i}, {json.dumps(chunk)}]); return 'chunk {i} ok';"))
    cf_execute(d1("""
      const rows = await q("SELECT data FROM deploy_chunks ORDER BY idx");
      const b64 = rows.map(r => r.data).join('');
      const bin = atob(b64); const gz = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) gz[i] = bin.charCodeAt(i);
      const bytes = new Uint8Array(await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
      const metadata = {
        main_module: 'worker.js',
        compatibility_date: '2025-06-01',
        bindings: [
          { type: 'd1', name: 'DB', id: 'dec3c40b-5aed-4f55-babf-0fa9a05f43fb' },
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
      await q("DROP TABLE IF EXISTS deploy_chunks");
      return { upload_success: up.success, subdomain_success: sub.success, cron, bytes: bytes.length };
    """))


if __name__ == "__main__":
    main()
