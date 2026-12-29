#!/usr/bin/env python3
"""Chuan bi nhap 189 san pham 1688: parse TSV goc, loc thuong hieu/vape,
dat ten VN ngan, tai anh nen WebP, xuat JSON de deploy script nhap vao D1/R2.
Khong DROP/DELETE du lieu. Anh loi -> san pham de Nhap."""
import concurrent.futures, hashlib, io, json, pathlib, re, sys, time, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
TSV = HERE / "data" / "import-189-2026-12-29.tsv"
IMG_DIR = HERE / "data" / "images189"
OUT = HERE / "data" / "import-189-prepared.json"
IMG_BASE = "https://cbu01.alicdn.com/img/ibank/"

# Thuong hieu co dau hieu nhai/khong ro chinh hang trong ten goc -> bo qua, khong dang cong khai
BRANDS = [
    "TOKAI", "IMCO", "Aiku", "ZORRO", "JOBON", "Zhongbang", "SANDA", "Senda",
    "GIZEH", "zobo", "KUBOY", "Kubao", "Gvip", "GUIPAI", "Guipai", "Langsheng",
    "Baicheng", "Yajue", "Donghai", "Jianjie", "Futeng", "Whale Song", "Treehouse",
    "JIFEGN", "Yanleshi", "Jinding", "Hai Liu",
]
BRAND_RE = re.compile(r"(?i)(?<![A-Za-z])(" + "|".join(re.escape(b) for b in BRANDS) + r")(?![A-Za-z])")
VAPE_RE = re.compile(r"(?i)thuốc lá điện tử|vape|pod system|thuốc lá nung nóng|shisha|nicotine")

REMOVE_PHRASES = [
    r"\[.*?\]", r"【.*?】",
    r"(?i)bán buôn( trực tiếp)?( từ nhà máy| chính hãng)?", r"(?i)bán sỉ", r"(?i)buôn sỉ",
    r"(?i)xưởng( bán trực tiếp| bán buôn)?", r"(?i)nhà máy( bán hàng trực tiếp| bán buôn)?",
    r"(?i)nhà sản xuất( bán buôn)?", r"(?i)bán trực tiếp( từ nhà máy)?",
    r"(?i)được cung cấp trực tiếp từ nhà sản xuất:?", r"(?i)chính hãng",
    r"(?i)nổi tiếng trên mạng( năm \d{4})?", r"(?i)hot trên mạng", r"(?i)hot trend",
    r"(?i)giá trị cao,?", r"(?i)cao cấp,?", r"(?i)mới có giá trị cao,?",
    r"(?i)giá đặc biệt", r"(?i)mẫu mới bán chạy,?", r"(?i)sản phẩm hot:?",
    r"(?i)giao hàng một mảnh", r"(?i)giao hàng hộ", r"(?i)dropshipping đa nền tảng",
    r"(?i)in quảng cáo,?", r"(?i)khắc logo,?", r"(?i)đặt làm riêng,?",
    r"(?i)có thể tùy chỉnh logo,?", r"(?i)giá sỉ cho siêu thị,?",
    r"(?i)50 chiếc/hộp,?", r"(?i)cross-border|xuyên biên giới",
    r"(?i)phong cách instagram", r"(?i)kiểu ins\b", r"(?i)phong cách ins\b",
    r"(?i)instagram", r"(?i)\bins\b",
]

CAT_NAME = {"bat-lua": "Bật lửa", "gat-tan": "Gạt tàn", "hop-dung": "Hộp đựng thuốc lá",
            "tau": "Tẩu thuốc", "ve-sinh": "Dụng cụ vệ sinh, bảo quản",
            "phu-kien-khac": "Phụ kiện", "giay-cuon": "Giấy cuốn", "thao-moc": "Thảo mộc"}

def clean_text(s):
    s = s.strip()
    for pat in REMOVE_PHRASES:
        s = re.sub(pat, " ", s)
    s = BRAND_RE.sub(" ", s)
    s = re.sub(r"\s+", " ", s).strip(" ,.-–—:")
    s = re.sub(r"(,\s*){2,}", ", ", s)
    return s

def short_name(orig, category, segment):
    s = clean_text(orig)
    if len(s) < 8 or s.lower() in ("tìm tương tự",):
        s = CAT_NAME.get(category, "Phụ kiện") + (" dễ thương" if segment == "D" else " cổ điển")
    # Cat gon ~62 ky tu tai ranh gioi tu/dau phay
    if len(s) > 62:
        cut = s[:62]
        for sep in (",", " "):
            i = cut.rfind(sep)
            if i >= 34:
                cut = cut[:i]
                break
        s = cut.strip(" ,.-")
    s = re.sub(r"(?i)^(mới có|mới|mẫu mới|hàng mới)\s+", "", s)
    s = re.sub(r"(?i)\b(hoài cổ|cổ điển|dễ thương|chống gió|kim loại)\s+\1\b", r"\1", s)
    s = re.sub(r"(?i)\b(bật lửa|hộp đựng thuốc lá|gạt tàn)\s+\1\b", r"\1", s)
    # Bo cum lap lien tiep (vd "hoai co hoai co", "co dien co dien")
    words = s.split()
    out = []
    for w in words:
        if out and out[-1].lower() == w.lower():
            continue
        out.append(w)
    s = " ".join(out)
    return s[:1].upper() + s[1:]

SEG_NAME = {"D": "Dễ thương", "C": "Cổ điển trung niên"}

def description(orig, category="", segment="", name=""):
    """Mo ta tron cau tu ten goc: khong cat cut giua chu, khong lap lai ten,
    khong bia chat lieu/kich thuoc, khong chen cau phi ship (da co duoi gia)."""
    full = clean_text(orig)
    # Bo phan dau trung voi ten hien thi (ten la phan dau cua ten goc da lam sach)
    rest = full
    if name:
        key = name.rstrip(" ,.-").lower()
        if full.lower().startswith(key[:24]):
            # cat theo do dai ten neu khop, nguoc lai bo cum dau den dau phay dau tien
            rest = full[len(name):].strip(" ,.-") if full.lower().startswith(key) else full
            if rest == full and "," in full:
                rest = full.split(",", 1)[1].strip(" ,.-")
    clauses = [c.strip(" ,.-") for c in rest.split(",") if len(c.strip(" ,.-")) >= 4]
    # Bo menh de cuoi do dang (ten goc bi cat cut: tu cuoi 1-2 ky tu)
    cleaned = []
    for c in clauses:
        words = c.split()
        if words and len(words[-1]) <= 2 and not words[-1].isdigit():
            c = " ".join(words[:-1]).strip(" ,.-")
        if len(c) >= 8:
            cleaned.append(c)
    clauses = cleaned
    # Loai/trim cum lap lai ten hien thi
    out_clauses = []
    for c in clauses:
        if name and c.lower().startswith(name.lower()[:20]):
            c = c[len(name):].strip(" ,.-") if c.lower().startswith(name.lower()) else ""
        if len(c) >= 8 and c.lower() not in (name or "").lower():
            out_clauses.append(c)
    clauses = out_clauses
    cat = CAT_NAME.get(category, "Phụ kiện")
    seg = SEG_NAME.get(segment, "")
    parts = []
    if clauses:
        body = ", ".join(clauses[:4])
        body = body[:1].upper() + body[1:]
        if not body.endswith("."):
            body += "."
        parts.append(body)
    parts.append(f"{cat} thuộc phân khúc {seg}." if seg else f"{cat}.")
    return " ".join(parts)

def fetch_image(row):
    sid, fname = row["source_id"], row["image_file"]
    dest = IMG_DIR / (sid + ".webp")
    if dest.exists() and dest.stat().st_size > 1000:
        return sid, str(dest), None
    url = IMG_BASE + fname
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (shop-phu-kien import)"})
            with urllib.request.urlopen(req, timeout=25) as r:
                raw = r.read()
            if len(raw) < 500:
                raise ValueError(f"anh qua nho {len(raw)} bytes")
            from PIL import Image
            im = Image.open(io.BytesIO(raw))
            im.verify()
            im = Image.open(io.BytesIO(raw)).convert("RGB")
            im.thumbnail((900, 900))
            buf = io.BytesIO()
            im.save(buf, "WEBP", quality=82, method=4)
            dest.write_bytes(buf.getvalue())
            return sid, str(dest), None
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"
            time.sleep(1.5 * (attempt + 1))
    return sid, None, last

def main():
    tsv_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else TSV
    raw = tsv_path.read_bytes()
    print("TSV bytes", len(raw), "md5", hashlib.md5(raw).hexdigest())
    lines = [l for l in raw.decode("utf-8").split("\n") if l.strip()]
    print(f"TSV rows: {len(lines)}")
    rows = []
    seen = set()
    for i, line in enumerate(lines, 1):
        c = line.split("\t")
        assert len(c) == 9, f"Dong {i}: {len(c)} cot"
        sid, seg, cat, price, cost, rating, sold, orig, img = c
        assert sid.isdigit() and sid not in seen, f"Dong {i} ID loi/trung {sid}"
        seen.add(sid)
        assert seg in ("D", "C"), f"Dong {i} phan khuc {seg}"
        assert cat in CAT_NAME, f"Dong {i} danh muc {cat}"
        rows.append({
            "row": i, "source_id": sid,
            "segment": "de-thuong" if seg == "D" else "co-dien-trung-nien",
            "category": cat, "price": int(price), "cost_cny": float(cost),
            "rating": float(rating), "sold_1688": int(sold) if sold.strip() else None,
            "orig_name": orig, "image_file": img,
            "source_url": f"https://detail.1688.com/offer/{sid}.html",
            "name": short_name(orig, cat, seg), "description": description(orig, cat, seg, short_name(orig, cat, seg)),
            "sort": 1000 + i,
        })
    # Loc thuong hieu / vape
    for r in rows:
        m = BRAND_RE.search(r["orig_name"])
        v = VAPE_RE.search(r["orig_name"])
        if v:
            r["skip_reason"] = "Thuốc lá điện tử/vape/nicotine trong tên gốc"
        elif m:
            r["skip_reason"] = f"Thương hiệu '{m.group(1)}' trong tên gốc, không rõ chính hãng"
        else:
            r["skip_reason"] = ""
    publish = [r for r in rows if not r["skip_reason"]]
    skipped = [r for r in rows if r["skip_reason"]]
    print(f"Tong {len(rows)} | dang cong khai du kien {len(publish)} | bo qua thuong hieu/vape {len(skipped)}")
    for r in skipped:
        print("  SKIP", r["source_id"], r["skip_reason"], "|", r["orig_name"][:70])
    # Tai anh cho san pham dang
    IMG_DIR.mkdir(parents=True, exist_ok=True)
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        for sid, path, err in ex.map(fetch_image, publish):
            results[sid] = (path, err)
    img_fail = []
    for r in publish:
        path, err = results[r["source_id"]]
        if path:
            r["image_local"] = path
            r["image_key"] = f"products/import189-{r['source_id']}.webp"
            r["status"] = "selling"
        else:
            r["image_local"] = None
            r["image_key"] = None
            r["status"] = "draft"
            r["skip_reason"] = f"Ảnh tải lỗi: {err}"
            img_fail.append(r)
    for r in skipped:
        r["image_local"] = None
        r["image_key"] = None
        r["status"] = "draft"
    print(f"Anh OK {len(publish)-len(img_fail)} | anh loi -> Nhap {len(img_fail)}")
    for r in img_fail:
        print("  IMGFAIL", r["source_id"], r["skip_reason"])
    OUT.write_text(json.dumps({"rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    print("Wrote", OUT)
    print("Selling:", sum(1 for r in rows if r["status"] == "selling"),
          "| Draft:", sum(1 for r in rows if r["status"] == "draft"))

if __name__ == "__main__":
    main()
