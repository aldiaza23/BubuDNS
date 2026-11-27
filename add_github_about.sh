#!/data/data/com.termux/files/usr/bin/bash
set -e

JAVA="app/src/main/java/com/bubudns/app/MainActivity.java"
BACKUP="BUBUDNS_GITHUB_BACKUP_$(date +%Y%m%d_%H%M%S)"

mkdir -p "$BACKUP"
cp "$JAVA" "$BACKUP/MainActivity.java"

python - "$JAVA" <<'PY'
import sys

path = sys.argv[1]

with open(path, "r") as f:
    source = f.read()

anchor = '''        addAboutLink(page, "Website",
                "https://aldiaza.blogspot.com/?m=1");'''

addition = anchor + '''
        addAboutLink(page, "GitHub",
                "https://github.com/aldiaza23/nganu");'''

if 'https://github.com/aldiaza23/nganu' in source:
    print("Tautan GitHub sudah tersedia. Tidak ada perubahan.")
elif anchor not in source:
    raise SystemExit("ERROR: Posisi penambahan GitHub tidak ditemukan.")
else:
    source = source.replace(anchor, addition, 1)
    with open(path, "w") as f:
        f.write(source)
    print("Tautan GitHub berhasil ditambahkan.")

PY

echo
echo "=== VERIFIKASI TAUTAN ==="
grep -n -A2 -B2 'github.com/aldiaza23/nganu' "$JAVA"

echo
echo "Backup: $BACKUP"
