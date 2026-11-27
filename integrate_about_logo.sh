#!/data/data/com.termux/files/usr/bin/bash
set -e

PROJECT="$HOME/BubuDNS_COMBINED_BUILD_20261126_145800"
MASTER="/storage/emulated/0/Documents/Bubu/Bubudns v2/bubudns_logo_master.png"
JAVA="$PROJECT/app/src/main/java/com/bubudns/app/MainActivity.java"
RES="$PROJECT/app/src/main/res/drawable-nodpi"

echo "=== BUBUDNS ABOUT LOGO INTEGRATION ==="

[ -f "$MASTER" ] || { echo "Logo master tidak ditemukan"; exit 1; }
[ -f "$JAVA" ] || { echo "MainActivity.java tidak ditemukan"; exit 1; }

if grep -q 'R.drawable.bubudns_logo_master' "$JAVA"; then
    echo "Logo About sudah terintegrasi. Tidak ada perubahan."
    exit 0
fi

mkdir -p "$RES"

BACKUP="$PROJECT/BUBUDNS_ABOUT_BACKUP_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$BACKUP"

cp "$JAVA" "$BACKUP/MainActivity.java"
cp "$MASTER" "$RES/bubudns_logo_master.png"

python - "$JAVA" <<'PY'
import sys

path = sys.argv[1]

with open(path, "r") as f:
    content = f.read()

old = '''        TextView logo = createBrandLogo(82);
        LinearLayout.LayoutParams logoParams =
                new LinearLayout.LayoutParams(dp(82), dp(82));
        logoParams.gravity = Gravity.CENTER_HORIZONTAL;
        logoParams.bottomMargin = dp(14);
        page.addView(logo, logoParams);'''

new = '''        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.bubudns_logo_master);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        logo.setAdjustViewBounds(true);
        logo.setContentDescription("Logo BubuDNS");

        LinearLayout.LayoutParams logoParams =
                new LinearLayout.LayoutParams(dp(82), dp(82));
        logoParams.gravity = Gravity.CENTER_HORIZONTAL;
        logoParams.bottomMargin = dp(14);
        page.addView(logo, logoParams);'''

if old not in content:
    raise SystemExit(
        "ERROR: Blok logo About tidak cocok. "
        "File Java tidak diubah."
    )

content = content.replace(old, new, 1)

with open(path, "w") as f:
    f.write(content)

print("Logo About berhasil diganti dengan PNG master.")
PY

echo
echo "=== VERIFIKASI ==="
grep -n -A10 'Logo BubuDNS' "$JAVA"
ls -lh "$RES/bubudns_logo_master.png"

echo
echo "Backup: $BACKUP"
echo "Integrasi logo About selesai."
