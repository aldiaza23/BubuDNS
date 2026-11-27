#!/data/data/com.termux/files/usr/bin/bash
set -e

PROJECT="$HOME/BubuDNS_COMBINED_BUILD_20261126_145800"
MASTER="/storage/emulated/0/Documents/Bubu/Bubudns v2/bubudns_logo_master.png"
RES="$PROJECT/app/src/main/res"
MANIFEST="$PROJECT/app/src/main/AndroidManifest.xml"
BACKUP="$PROJECT/BUBUDNS_ICON_BACKUP_$(date +%Y%m%d_%H%M%S)"

cd "$PROJECT"

echo "=== BUBUDNS LOGO INTEGRATION ==="

[ -f "$MASTER" ] || {
    echo "ERROR: Logo master tidak ditemukan."
    exit 1
}

[ -f "$MANIFEST" ] || {
    echo "ERROR: AndroidManifest.xml tidak ditemukan."
    exit 1
}

python -c "from PIL import Image" 2>/dev/null || {
    echo "ERROR: Pillow belum tersedia. Jalankan: pkg install python-pillow"
    exit 1
}

mkdir -p "$BACKUP"
cp "$MANIFEST" "$BACKUP/AndroidManifest.xml"

python - "$MASTER" "$RES" "$MANIFEST" <<'PY'
import sys, os, re
from PIL import Image

master, res, manifest = sys.argv[1:4]

im = Image.open(master).convert("RGBA")

# Pastikan PNG memiliki transparansi.
if im.size[0] != im.size[1]:
    raise SystemExit("ERROR: Logo master bukan gambar persegi.")

# Buat ikon launcher berbagai densitas.
sizes = {
    "mipmap-mdpi": 48,
    "mipmap-hdpi": 72,
    "mipmap-xhdpi": 96,
    "mipmap-xxhdpi": 144,
    "mipmap-xxxhdpi": 192,
}

for folder, size in sizes.items():
    path = os.path.join(res, folder)
    os.makedirs(path, exist_ok=True)

    icon = im.resize((size, size), Image.Resampling.LANCZOS)
    icon.save(os.path.join(path, "ic_launcher.png"))
    icon.save(os.path.join(path, "ic_launcher_round.png"))

# Foreground adaptive icon dengan ruang aman.
canvas_size = 432
foreground = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
logo_size = 300
logo = im.resize((logo_size, logo_size), Image.Resampling.LANCZOS)
offset = (canvas_size - logo_size) // 2
foreground.alpha_composite(logo, (offset, offset))

drawable = os.path.join(res, "drawable-nodpi")
os.makedirs(drawable, exist_ok=True)
foreground.save(os.path.join(drawable, "bubudns_launcher_foreground.png"))

# Background adaptive icon.
values = os.path.join(res, "values")
os.makedirs(values, exist_ok=True)

colors = os.path.join(values, "bubudns_icon_colors.xml")
if not os.path.exists(colors):
    with open(colors, "w") as f:
        f.write('''<?xml version="1.0" encoding="utf-8"?>
<resources>
    <color name="bubudns_icon_background">#102B55</color>
</resources>
''')

# Adaptive icon Android 8+.
adaptive = os.path.join(res, "mipmap-anydpi-v26")
os.makedirs(adaptive, exist_ok=True)

xml = '''<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@color/bubudns_icon_background" />
    <foreground android:drawable="@drawable/bubudns_launcher_foreground" />
</adaptive-icon>
'''

for name in ("ic_launcher.xml", "ic_launcher_round.xml"):
    with open(os.path.join(adaptive, name), "w") as f:
        f.write(xml)

# Tambahkan ikon ke application manifest tanpa mengubah konfigurasi lain.
with open(manifest, "r") as f:
    content = f.read()

match = re.search(r'<application\b[^>]*>', content)
if not match:
    raise SystemExit("ERROR: Tag application tidak ditemukan.")

tag = match.group(0)

for attr in ("icon", "roundIcon"):
    if re.search(r'android:' + attr + r'\s*=', tag):
        raise SystemExit(
            "ERROR: android:" + attr +
            " sudah ada. Manifest tidak diubah; periksa manual."
        )

new_tag = tag[:-1] + '''
        android:icon="@mipmap/ic_launcher"
        android:roundIcon="@mipmap/ic_launcher_round">'''

content = content[:match.start()] + new_tag + content[match.end():]

with open(manifest, "w") as f:
    f.write(content)

print("Ikon launcher berhasil dibuat.")
print("Adaptive icon berhasil dibuat.")
print("Manifest berhasil diperbarui.")
print("Logo master tidak diubah.")
PY

echo
echo "=== VERIFIKASI ==="
grep -nE 'android:icon|android:roundIcon' "$MANIFEST"
find "$RES" -type f \( -name 'ic_launcher*' -o -name 'bubudns_launcher_foreground.png' \) | sort

echo
echo "Backup manifest: $BACKUP/AndroidManifest.xml"
echo "Integrasi logo selesai."
