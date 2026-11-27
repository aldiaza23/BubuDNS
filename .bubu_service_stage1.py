from pathlib import Path
import hashlib
import os
import time

p = Path("app/src/main/java/com/freeram/app/DnsVpnService.java")
expected = "298882b92483ae2e1f104135a5d24459bceae693e12ede4fc100de54d521ca24"

if not p.is_file():
    raise SystemExit("GAGAL: file service tidak ditemukan.")

original = p.read_bytes()
if hashlib.sha256(original).hexdigest() != expected:
    raise SystemExit("GAGAL: hash tidak cocok. File tidak diubah.")

s = original.decode("utf-8")

imports = [
    "import java.util.concurrent.ExecutorService;",
    "import java.util.concurrent.Executors;",
    "import java.util.concurrent.Future;",
    "import java.util.concurrent.RejectedExecutionException;",
]

if any(x in s for x in imports):
    raise SystemExit("GAGAL: import executor sudah ada.")

class_marker = "public final class DnsVpnService extends VpnService {"
if s.count(class_marker) != 1:
    raise SystemExit("GAGAL: deklarasi class tidak cocok.")

positions = [
    s.rfind("\n" + line)
    for line in s.splitlines()
    if line.startswith("import ")
]
positions = [x for x in positions if x >= 0]

if not positions:
    raise SystemExit("GAGAL: lokasi import tidak ditemukan.")

last_end = s.find("\n", max(positions) + 1)
s = s[:last_end + 1] + "\n".join(imports) + "\n" + s[last_end + 1:]

marker = '    private volatile String currentMessage = "BubuDNS belum berjalan.";'
fields = """
    // Executor untuk pekerjaan berat di luar main thread.
    private ExecutorService startupExecutor;
    private Future<?> startupFuture;
    private Future<?> reloadFuture;
    private volatile boolean startupInProgress = false;
    private boolean reloadInProgress = false;
    private Runnable startupTimeoutRunnable;

    private static final long STARTUP_TIMEOUT_MS = 15000L;
"""

if s.count(marker) != 1:
    raise SystemExit("GAGAL: lokasi field tidak cocok.")

s = s.replace(marker, marker + "\n" + fields, 1)

start = "    @Override\n    public void onCreate() {"
end = "    @Override\n    public int onStartCommand("
if s.count(start) != 1 or s.count(end) != 1:
    raise SystemExit("GAGAL: batas onCreate tidak cocok.")

a = s.index(start)
b = s.index(end, a)

replacement = """    @Override
    public void onCreate() {
        super.onCreate();
        bubuLog = new BubuLog();
        createNotificationChannel();

        startupExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "BubuDNS-BackgroundLoader");
            thread.setPriority(Thread.NORM_PRIORITY);
            return thread;
        });
    }

"""

s = s[:a] + replacement + s[b:]

backup = p.with_name(
    p.name + ".before_executor_stage1_" + time.strftime("%Y%m%d_%H%M%S") + ".bak"
)
tmp = p.with_name(p.name + ".stage1.tmp")

if backup.exists() or tmp.exists():
    raise SystemExit("GAGAL: file backup atau sementara sudah ada.")

try:
    backup.write_bytes(original)
    tmp.write_text(s, encoding="utf-8")
    os.replace(tmp, p)
except Exception:
    if tmp.exists():
        tmp.unlink()
    if backup.exists() and hashlib.sha256(backup.read_bytes()).hexdigest() == expected:
        p.write_bytes(original)
    raise

print("BERHASIL: executor tahap persiapan ditambahkan.")
print("Hash baru   :", hashlib.sha256(p.read_bytes()).hexdigest())
print("Hash backup :", hashlib.sha256(backup.read_bytes()).hexdigest())
print("Backup      :", backup.name)
