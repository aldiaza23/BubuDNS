from pathlib import Path
import hashlib
import time

p = Path("app/src/main/java/com/freeram/app/DnsVpnService.java")
expected = "3ce152fb6fe42f6812719284c03640a443497ba5d9be07ec970296181c366b26"

original = p.read_bytes()

if hashlib.sha256(original).hexdigest() != expected:
    raise SystemExit("GAGAL: hash tidak cocok. File tidak diubah.")

s = original.decode("utf-8")

old = "    @Override\n    @Override\n    public void onDestroy() {"
new = "    @Override\n    public void onDestroy() {"

if s.count(old) != 1:
    raise SystemExit("GAGAL: pola anotasi ganda tidak ditemukan secara unik.")

backup = p.with_name(
    p.name + ".before_override_fix_" + time.strftime("%Y%m%d_%H%M%S") + ".bak"
)

if backup.exists():
    raise SystemExit("GAGAL: nama backup sudah ada.")

backup.write_bytes(original)
p.write_text(s.replace(old, new, 1), encoding="utf-8")

print("Perbaikan berhasil.")
print("Hash baru  :", hashlib.sha256(p.read_bytes()).hexdigest())
print("Hash backup:", hashlib.sha256(backup.read_bytes()).hexdigest())
print("Backup     :", backup.name)
