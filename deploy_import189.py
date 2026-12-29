#!/usr/bin/env python3
"""Deploy + nhap 189 san pham: migration ADD COLUMN, upload anh WebP len R2,
upsert D1 theo source_url (cap nhat 29 nhap cu neu trung), upload Worker.
RANG BUOC: khong DROP/DELETE/rebuild; giu don hang/cai dat/mat khau admin.
Chay tung stage: images-test | images | db | worker | all
"""
import base64, gzip, json, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
ACCOUNT_ID = "46c5c6b671fa3aefb2ab0018a0c7711a"
DB_ID = "dec3c40b-5aed-4f55-babf-0fa9a05f43fb"
BUCKET = "shop-phu-kien-images"
BATCH_CHARS = 1200000  # gioi han argument list

def run_execute(label, code_js):
    upper = code_js.upper()
    for bad in ("DROP" + " TABLE", "DELETE" + " FROM", "PRODUCTS" + "_NEW", "DROP" + " COLUMN"):
        if bad in upper:
            raise SystemExit(f"ABORT: {label} contains {bad}")
    print(f"--- Cloudflare execute {label} ({len(code_js)} chars) ---", flush=True)
    args = json.dumps({"code": code_js, "account_id": ACCOUNT_ID})
    r = subprocess.run(["/opt/hatch/bin/cloudflare", "execute", "--arguments-json", args],
                       capture_output=True, text=True)
    print(r.stdout[-5000:])
    if r.stderr:
        print(r.stderr[-2000:], file=sys.stderr)
    if r.returncode != 0 or '"isError":true' in r.stdout:
        raise SystemExit(f"Cloudflare execute {label} failed / approval needed.")
    return r.stdout

def rows():
    return json.loads((HERE / "data/import-189-prepared.json").read_text(encoding="utf-8"))["rows"]

def stage_images(only_first=False):
    items = []
    for r in rows():
        if r["status"] == "selling" and r["image_local"]:
            data = pathlib.Path(r["image_local"]).read_bytes()
            items.append([r["image_key"], base64.b64encode(data).decode()])
    if only_first:
        items = items[:1]
    prog_file = HERE / "data/images189-uploaded.json"
    done = set(json.loads(prog_file.read_text())) if prog_file.exists() and not only_first else set()
    items = [it for it in items if it[0] not in done]
    print(f"Images to upload: {len(items)} (already done {len(done)})")
    batches, cur, cur_len = [], [], 0
    for it in items:
        if cur and cur_len + len(it[1]) > BATCH_CHARS:
            batches.append(cur); cur, cur_len = [], 0
        cur.append(it); cur_len += len(it[1])
    if cur: batches.append(cur)
    print(f"Batches: {len(batches)}")
    uploaded_so_far = 0
    for batch in batches:
        i = uploaded_so_far
        js = """
async () => {
  const items = __ITEMS__;
  let ok = 0; const errors = [];
  for (const [key, b64] of items) {
    try {
      const bin = atob(b64); const bytes = new Uint8Array(bin.length);
      for (let j = 0; j < bin.length; j++) bytes[j] = bin.charCodeAt(j);
      const r = await cloudflare.request({ method: 'PUT',
        path: `/accounts/${accountId}/r2/buckets/__BUCKET__/objects/${key}`,
        body: bytes, headers: { 'Content-Type': 'image/webp' } });
      if (r && r.success === false) errors.push(key + ': ' + JSON.stringify(r.errors || r).slice(0, 200));
      else ok++;
    } catch (e) { errors.push(key + ': ' + String(e && e.message || e).slice(0, 200)); }
  }
  return { uploaded: ok, total: items.length, errors };
}
""".replace("__ITEMS__", json.dumps(batch)).replace("__BUCKET__", BUCKET)
        run_execute(f"R2 images {i + 1}-{i + len(batch)}/{len(items)}", js)
        uploaded_so_far += len(batch)
        if not only_first:
            done.update(k for k, _ in batch)
            prog_file.write_text(json.dumps(sorted(done)))


ZIP_URL = ""  # zip anh WebP tam thoi, da dung xong 29/12/2026

def stage_images_zip(start, end):
    js = """
async () => {
  const resp = await fetch('__ZIP_URL__');
  if (!resp.ok) return { error: 'fetch zip ' + resp.status };
  const buf = new Uint8Array(await resp.arrayBuffer());
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const dec = new TextDecoder();
  const entries = [];
  let off = 0;
  while (off + 30 <= buf.length && dv.getUint32(off, true) === 0x04034b50) {
    const method = dv.getUint16(off + 8, true);
    const compSize = dv.getUint32(off + 18, true);
    const nameLen = dv.getUint16(off + 26, true);
    const extraLen = dv.getUint16(off + 28, true);
    const name = dec.decode(buf.subarray(off + 30, off + 30 + nameLen));
    const dataStart = off + 30 + nameLen + extraLen;
    entries.push({ name, method, start: dataStart, size: compSize });
    off = dataStart + compSize;
  }
  const slice = entries.slice(__START__, __END__);
  let ok = 0; const errors = [];
  for (const e of slice) {
    try {
      if (e.method !== 0) { errors.push(e.name + ': method ' + e.method); continue; }
      const bytes = buf.subarray(e.start, e.start + e.size);
      const r = await cloudflare.request({ method: 'PUT',
        path: `/accounts/${accountId}/r2/buckets/__BUCKET__/objects/${e.name}`,
        body: bytes, headers: { 'Content-Type': 'image/webp' } });
      if (r && r.success === false) errors.push(e.name + ': ' + JSON.stringify(r.errors || r).slice(0, 200));
      else ok++;
    } catch (err) { errors.push(e.name + ': ' + String(err && err.message || err).slice(0, 200)); }
  }
  return { total_entries: entries.length, range: [__START__, __END__], uploaded: ok, errors };
}
""".replace("__ZIP_URL__", ZIP_URL).replace("__BUCKET__", BUCKET) \
   .replace("__START__", str(start)).replace("__END__", str(end))
    run_execute(f"R2 images from zip {start}-{end}", js)

def stage_db(part=0, parts=2):
    data = []
    for r in rows():
        note = r["skip_reason"] or "Nhập đợt 189 (29/12/2026). Giá đã gồm phí ship 20.000đ. Cần nhập tồn kho thật trước khi tắt demo."
        data.append([r["name"], r["category"], r["segment"], r["source_url"], r["source_id"],
                     r["price"], r["description"], r["image_key"],
                     json.dumps([r["image_key"]] if r["image_key"] else []),
                     1 if r["status"] == "selling" else 0, r["status"], r["sort"],
                     r["cost_cny"], r["rating"], r["sold_1688"], note])
    per = (len(data) + parts - 1) // parts
    data = data[part * per:(part + 1) * per]
    print(f"DB part {part + 1}/{parts}: {len(data)} rows")
    js = """
async () => {
  const db = '__DB__';
  const q = async (sql, params) => {
    const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`, body:{sql, params}});
    return r.result[0].results;
  };
  const before = await q(`SELECT (SELECT COUNT(*) FROM products) AS products,
    (SELECT COUNT(*) FROM orders) AS orders,
    (SELECT COUNT(*) FROM products WHERE status='draft') AS drafts`);
  const pcols = await q("PRAGMA table_info(products)");
  const hasP = (n) => pcols.some(c => c.name === n);
  const alters = [];
  if (!hasP('source_id')) alters.push("ALTER TABLE products ADD COLUMN source_id TEXT NOT NULL DEFAULT ''");
  if (!hasP('cost_cny')) alters.push("ALTER TABLE products ADD COLUMN cost_cny REAL");
  if (!hasP('rating')) alters.push("ALTER TABLE products ADD COLUMN rating REAL");
  if (!hasP('sold_1688')) alters.push("ALTER TABLE products ADD COLUMN sold_1688 INTEGER");
  if (!hasP('import_note')) alters.push("ALTER TABLE products ADD COLUMN import_note TEXT NOT NULL DEFAULT ''");
  for (const sql of alters) await q(sql);
  await q("INSERT OR IGNORE INTO settings (key, value) VALUES ('demo_mode', '1')");
  const existing = await q("SELECT source_url FROM products WHERE source_url LIKE 'https://detail.1688.com/offer/%'");
  const existingSet = new Set(existing.map(r => r.source_url));
  const data = __DATA__;
  let inserted = 0, updated = 0;
  const sql = `INSERT INTO products
    (name, category, segment, source_url, source_id, price, stock, description, image_key, images,
     is_sample, active, status, sort, cost_cny, rating, sold_1688, import_note)
    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(source_url) WHERE source_url <> '' DO UPDATE SET
      name=excluded.name, category=excluded.category, segment=excluded.segment,
      source_id=excluded.source_id, price=excluded.price, description=excluded.description,
      image_key=excluded.image_key, images=excluded.images, is_sample=0,
      active=excluded.active, status=excluded.status, sort=excluded.sort,
      cost_cny=excluded.cost_cny, rating=excluded.rating, sold_1688=excluded.sold_1688,
      import_note=excluded.import_note, updated_at=datetime('now')`;
  for (const row of data) {
    if (existingSet.has(row[3])) updated++; else inserted++;
    await q(sql, row);
  }
  const after = await q(`SELECT (SELECT COUNT(*) FROM products) AS products,
    (SELECT COUNT(*) FROM orders) AS orders,
    (SELECT COUNT(*) FROM products WHERE active=1 AND status='selling' AND is_sample=0) AS selling,
    (SELECT COUNT(*) FROM products WHERE status='draft') AS drafts,
    (SELECT COUNT(*) FROM products WHERE status='draft' AND import_note LIKE 'Thương hiệu%') AS brand_drafts,
    (SELECT status FROM products WHERE id=15) AS p15_status,
    (SELECT value FROM settings WHERE key='demo_mode') AS demo_mode`);
  return { before, alters, inserted, updated, after };
}
""".replace("__DB__", DB_ID).replace("__DATA__", json.dumps(data, ensure_ascii=False))
    run_execute(f"D1 migration + upsert 189 part {part + 1}/{parts}", js)

def stage_worker():
    b64 = base64.b64encode(gzip.compress((HERE / "worker.js").read_bytes(), 9)).decode()
    half = (len(b64) + 1) // 2
    chunk0, chunk1 = b64[:half], b64[half:]
    js1 = """
async () => {
  const db = '__DB__';
  const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`,
    body:{sql:"INSERT INTO settings (key,value) VALUES ('deploy_worker_b64_tmp', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params:['__CHUNK0__']}});
  return { chunk0: 'ok', changes: r.result[0].meta.changes };
}
""".replace("__DB__", DB_ID).replace("__CHUNK0__", chunk0)
    js2 = """
async () => {
  const db = '__DB__';
  const r = await cloudflare.request({method:'POST', path:`/accounts/${accountId}/d1/database/${db}/query`,
    body:{sql:"UPDATE settings SET value=value || ? WHERE key='deploy_worker_b64_tmp'", params:['__CHUNK1__']}});
  return { chunk1: 'ok', changes: r.result[0].meta.changes };
}
""".replace("__DB__", DB_ID).replace("__CHUNK1__", chunk1)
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
  return { upload_success: up.success, subdomain_success: sub.success, cron, bytes: bytes.length };
}
""".replace("__DB__", DB_ID)
    run_execute("worker chunk0", js1)
    run_execute("worker chunk1", js2)
    run_execute("upload worker", js3)

if __name__ == "__main__":
    stage = sys.argv[1] if len(sys.argv) > 1 else "all"
    if stage == "images-test":
        stage_images(only_first=True)
    elif stage == "images":
        stage_images()
    elif stage == "images-zip1":
        stage_images_zip(0, 80)
    elif stage == "images-zip2":
        stage_images_zip(80, 200)
    elif stage == "db":
        stage_db(0); stage_db(1)
    elif stage == "worker":
        stage_worker()
    elif stage == "all":
        stage_images(); stage_db(); stage_worker()
    else:
        raise SystemExit("stage: images-test|images|db|worker|all")
