from pathlib import Path
import hashlib
import os
import time

p = Path("app/src/main/java/com/freeram/app/DnsVpnService.java")
expected = "d2b28882753fa5c9cf3a1d3b731efeef8d98eb8059951eb80a1b7d986b4ab9e0"

original = p.read_bytes()
if hashlib.sha256(original).hexdigest() != expected:
    raise SystemExit("GAGAL: hash service tidak cocok. Tidak ada perubahan.")

s = original.decode("utf-8")

def replace_region(src, start, end, replacement):
    if src.count(start) != 1:
        raise RuntimeError("Penanda awal tidak unik: " + start[:70])
    a = src.index(start)
    b = src.find(end, a + len(start))
    if b < 0:
        raise RuntimeError("Penanda akhir tidak ditemukan: " + end[:70])
    return src[:a] + replacement + "\n" + src[b:]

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
            Log.e(TAG, "Reload gagal: background executor tidak tersedia.");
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
                                return;
                            }

                            try {
                                filters.refreshCategories();
                                Log.i(TAG,
                                        "Reload blocklist selesai. Kategori: "
                                                + categories.size());
                            } catch (RuntimeException error) {
                                Log.e(TAG,
                                        "Gagal memperbarui kategori filter: "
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
                                Log.e(TAG,
                                        "Kesalahan reload blocklist: " + message);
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
            Log.e(TAG, "Executor menolak reload blocklist.", error);
        }
    }
'''

s = replace_region(
    s,
    "    private synchronized void reloadBlocklist() {",
    "    // ========================================================\n"
    "    // FOREGROUND SERVICE + IZIN NOTIFIKASI",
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
    }
'''

s = replace_region(
    s,
    "    private synchronized void stopVpnInternal(boolean stopService) {",
    "    // ========================================================\n"
    "    // NOTIFIKASI",
    stop_method
)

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
    }
'''

s = replace_region(
    s,
    "    @Override\n    public void onDestroy() {",
    "\n}",
    destroy_method
)

checks = [
    "private synchronized void reloadBlocklist()",
    "startupExecutor.submit(() ->",
    "pendingStartup.cancel(true)",
    "pendingReload.cancel(true)",
    "worker.isReady()",
    "startupExecutor.shutdownNow()",
    "private synchronized void stopVpnInternal(boolean stopService)",
]

for item in checks:
    if item not in s:
        raise SystemExit("GAGAL: pemeriksaan tidak ditemukan: " + item)

if s.count("private synchronized void reloadBlocklist()") != 1:
    raise SystemExit("GAGAL: duplikasi reloadBlocklist.")

if s.count("public boolean isVpnRunning()") != 1:
    raise SystemExit("GAGAL: duplikasi isVpnRunning.")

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

print("BERHASIL: reload, stop, dan lifecycle diperbarui.")
print("Hash baru  :", hashlib.sha256(p.read_bytes()).hexdigest())
print("Hash backup:", hashlib.sha256(backup.read_bytes()).hexdigest())
print("Backup     :", backup.name)
