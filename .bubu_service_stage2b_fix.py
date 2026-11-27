from pathlib import Path
import hashlib
import os
import time

p = Path("app/src/main/java/com/freeram/app/DnsVpnService.java")
expected = "d2b28882753fa5c9cf3a1d3b731efeef8d98eb8059951eb80a1b7d986b4ab9e0"

original = p.read_bytes()
if hashlib.sha256(original).hexdigest() != expected:
    raise SystemExit("GAGAL: hash tidak cocok. File tidak diubah.")

s = original.decode("utf-8")

def replace_method(src, signature, next_signature, replacement):
    if src.count(signature) != 1:
        raise RuntimeError("Metode tidak unik: " + signature)
    a = src.index(signature)
    b = src.find(next_signature, a + len(signature))
    if b < 0:
        raise RuntimeError("Metode berikutnya tidak ditemukan: " + next_signature)
    return src[:a] + replacement + "\n\n" + src[b:]

reload_method = r'''    private synchronized void reloadBlocklist() {
        DnsVpnWorker worker = dnsWorker;

        if (!isVpnRunning() || worker == null || !worker.isReady()) {
            Log.i(TAG, "Reload dilewati: VPN belum siap.");
            return;
        }

        if (reloadInProgress) {
            Log.i(TAG, "Reload blocklist sedang berlangsung.");
            return;
        }

        final BlocklistManager manager = blocklistManager;
        final FilterManager filters = filterManager;
        final long currentSession = sessionId;

        if (manager == null || filters == null) {
            Log.e(TAG, "Reload gagal: pengelola blocklist belum tersedia.");
            return;
        }

        if (startupExecutor == null || startupExecutor.isShutdown()) {
            Log.e(TAG, "Reload gagal: executor tidak tersedia.");
            return;
        }

        reloadInProgress = true;

        try {
            reloadFuture = startupExecutor.submit(() -> {
                try {
                    List<String> categories = discoverStoredCategories();

                    if (!manager.loadAll(categories)) {
                        throw new IOException("Gagal memuat ulang blocklist");
                    }

                    mainHandler.post(() -> {
                        synchronized (DnsVpnService.this) {
                            if (currentSession != sessionId || stopping
                                    || !running || blocklistManager != manager
                                    || filterManager != filters) {
                                reloadInProgress = false;
                                reloadFuture = null;
                                return;
                            }

                            try {
                                filters.refreshCategories();
                                Log.i(TAG, "Reload selesai. Kategori: "
                                        + categories.size());
                            } catch (RuntimeException error) {
                                Log.e(TAG, "Gagal memperbarui kategori: "
                                        + safeMessage(error), error);
                            } finally {
                                reloadInProgress = false;
                                reloadFuture = null;
                            }
                        }
                    });
                } catch (Exception error) {
                    String message = safeMessage(error);
                    mainHandler.post(() -> {
                        synchronized (DnsVpnService.this) {
                            if (currentSession == sessionId && !stopping) {
                                Log.e(TAG, "Reload gagal: " + message);
                            }
                            reloadInProgress = false;
                            reloadFuture = null;
                        }
                    });
                }
            });
        } catch (RejectedExecutionException error) {
            reloadInProgress = false;
            reloadFuture = null;
            Log.e(TAG, "Executor menolak reload.", error);
        }
    }'''

s = replace_method(
    s,
    "    private synchronized void reloadBlocklist() {",
    "    private void startForegroundCompat(",
    reload_method
)

stop_method = r'''    private synchronized void stopVpnInternal(boolean stopService) {
        sessionId++;
        stopping = true;
        running = false;
        startupInProgress = false;
        reloadInProgress = false;

        if (startupTimeoutRunnable != null) {
            mainHandler.removeCallbacks(startupTimeoutRunnable);
            startupTimeoutRunnable = null;
        }

        mainHandler.removeCallbacks(trafficNotificationTicker);

        Future<?> pendingStartup = startupFuture;
        startupFuture = null;
        if (pendingStartup != null) {
            pendingStartup.cancel(true);
        }

        Future<?> pendingReload = reloadFuture;
        reloadFuture = null;
        if (pendingReload != null) {
            pendingReload.cancel(true);
        }

        DnsVpnWorker worker = dnsWorker;
        dnsWorker = null;
        if (worker != null) {
            worker.stop();
        }

        ParcelFileDescriptor descriptor = vpnInterface;
        vpnInterface = null;
        if (descriptor != null) {
            try {
                descriptor.close();
            } catch (IOException error) {
                Log.w(TAG, "Gagal menutup interface TUN", error);
            }
        }

        interfaceEstablished = false;
        startupVirtualDnsAddress = null;
        blocklistManager = null;
        filterManager = null;

        if (foregroundStarted) {
            stopForeground(true);
            foregroundStarted = false;
        }

        if (stopService) {
            stopSelf();
        }

        Log.i(TAG, "DNS VPN dihentikan");
    }

    public boolean isVpnRunning() {
        DnsVpnWorker worker = dnsWorker;

        return running && !stopping && !startupInProgress
                && interfaceEstablished
                && worker != null
                && worker.isRunning()
                && worker.isReady();
    }'''

s = replace_method(
    s,
    "    private synchronized void stopVpnInternal(boolean stopService) {",
    "    private void createNotificationChannel()",
    stop_method
)

destroy_signature = "    public void onDestroy() {"
if s.count(destroy_signature) != 1:
    raise SystemExit("GAGAL: onDestroy tidak unik.")

a = s.index(destroy_signature)
b = s.rfind("\n}")
if b < a:
    raise SystemExit("GAGAL: batas akhir class tidak ditemukan.")

destroy_method = r'''    @Override
    public void onDestroy() {
        stopVpnInternal(false);

        if (startupExecutor != null) {
            startupExecutor.shutdownNow();
            startupExecutor = null;
        }

        if (!STATUS_ERROR.equals(currentStatus)) {
            publishStatus(STATUS_STOPPED,
                    "Layanan BubuDNS telah berhenti.");
        }

        if (bubuLog != null) {
            bubuLog.shutdown();
            bubuLog = null;
        }

        super.onDestroy();
    }'''

s = s[:a] + destroy_method + s[b:]

required = [
    "private synchronized void reloadBlocklist()",
    "pendingStartup.cancel(true)",
    "pendingReload.cancel(true)",
    "worker.isReady()",
    "startupExecutor.shutdownNow()",
    "private synchronized void stopVpnInternal(boolean stopService)",
    "private void createNotificationChannel()",
]

for item in required:
    if item not in s:
        raise SystemExit("GAGAL: pemeriksaan tidak ditemukan: " + item)

if s.count("public boolean isVpnRunning()") != 1:
    raise SystemExit("GAGAL: metode isVpnRunning ganda.")

if s.count("private synchronized void reloadBlocklist()") != 1:
    raise SystemExit("GAGAL: metode reloadBlocklist ganda.")

backup = p.with_name(
    p.name + ".before_async_finish_" + time.strftime("%Y%m%d_%H%M%S") + ".bak"
)
tmp = p.with_name(p.name + ".stage2b.tmp")

if backup.exists() or tmp.exists():
    raise SystemExit("GAGAL: backup atau file sementara sudah ada.")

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

print("BERHASIL: revisi lifecycle diterapkan.")
print("Hash baru  :", hashlib.sha256(p.read_bytes()).hexdigest())
print("Hash backup:", hashlib.sha256(backup.read_bytes()).hexdigest())
print("Backup     :", backup.name)
