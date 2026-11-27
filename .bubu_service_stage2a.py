from pathlib import Path
import hashlib
import os
import time

p = Path("app/src/main/java/com/freeram/app/DnsVpnService.java")
expected = "13ca316c3a712c608c3b1c50579d36f4f6686374e38eb3ce5c1eff47ade89dac"

original = p.read_bytes()
if hashlib.sha256(original).hexdigest() != expected:
    raise SystemExit("GAGAL: hash tidak cocok. Tidak ada perubahan.")

s = original.decode("utf-8")

def replace_region(src, start, end, replacement):
    if src.count(start) != 1:
        raise RuntimeError("Penanda awal tidak unik: " + start[:70])
    a = src.index(start)
    b = src.find(end, a + len(start))
    if b < 0:
        raise RuntimeError("Penanda akhir tidak ditemukan: " + end[:70])
    return src[:a] + replacement + "\n" + src[b:]

# Pastikan sessionId aman dibaca lintas thread.
if "private long sessionId = 0L;" not in s:
    raise SystemExit("GAGAL: deklarasi sessionId tidak cocok.")

s = s.replace(
    "private long sessionId = 0L;",
    "private volatile long sessionId = 0L;",
    1
)

field_marker = "    private static final long STARTUP_TIMEOUT_MS = 15000L;"
if s.count(field_marker) != 1:
    raise SystemExit("GAGAL: field timeout tidak cocok.")

s = s.replace(
    field_marker,
    "    private static final long STARTUP_TIMEOUT_MS = 30000L;\n"
    "    private volatile String startupVirtualDnsAddress;",
    1
)

onstart = """    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || intent.getAction() == null) {
            if (!running && !startupInProgress && !foregroundStarted) {
                if (VpnService.prepare(this) == null) {
                    startVpn();
                } else {
                    Log.w(TAG, "Pemulihan dibatalkan: izin VPN tidak tersedia.");
                    stopSelf(startId);
                    return START_NOT_STICKY;
                }
            }
            return (isVpnRunning() || startupInProgress)
                    ? START_STICKY : START_NOT_STICKY;
        }

        String action = intent.getAction();

        if (ACTION_START.equals(action)) {
            startVpn();
        } else if (ACTION_STOP.equals(action)) {
            stopVpn();
            return START_NOT_STICKY;
        } else if (ACTION_STATUS.equals(action)) {
            publishCurrentStatus();
            publishCurrentMetrics();
        } else if (ACTION_RELOAD_BLOCKLIST.equals(action)) {
            reloadBlocklist();
        } else {
            Log.w(TAG, "Action tidak dikenal: " + action);
        }

        stopIfIdle(startId);
        return (isVpnRunning() || startupInProgress)
                ? START_STICKY : START_NOT_STICKY;
    }

    private void stopIfIdle(int startId) {
        if (!running && !startupInProgress && !foregroundStarted
                && vpnInterface == null && dnsWorker == null) {
            stopSelf(startId);
        }
    }
"""

s = replace_region(
    s,
    "    @Override\n    public int onStartCommand(",
    "    @Override\n    public void onTaskRemoved(",
    onstart
)

startup = r'''    private synchronized void startVpn() {

        if (isVpnRunning()) {
            currentMessage = "BubuDNS sedang berjalan";
            updateNotification(currentMessage);
            publishStatus(STATUS_ACTIVE, "BubuDNS sedang berjalan.");
            return;
        }

        if (startupInProgress) {
            Log.i(TAG, "Startup masih berlangsung; permintaan duplikat diabaikan.");
            return;
        }

        if (vpnInterface != null || dnsWorker != null || foregroundStarted) {
            stopVpnInternal(false);
        }

        stopping = false;
        running = false;
        firstPacketNotified = false;
        startupInProgress = false;

        publishStatus(STATUS_STARTING,
                "BubuDNS sedang menyiapkan koneksi VPN.");

        final long currentSession = ++sessionId;
        resetDnsMetrics(currentSession);
        resetTrafficMetrics(currentSession);

        try {
            final DnsVpnConfig config = DnsVpnConfig.createDefault();

            if (!config.isValid()) {
                throw new IllegalStateException("Konfigurasi VPN tidak valid");
            }
            if (!config.isRouteIPv4Enabled() || config.isRouteIPv6Enabled()) {
                throw new IllegalStateException("Konfigurasi routing tidak didukung");
            }

            InetAddress interfaceAddress =
                    InetAddress.getByName(config.getInterfaceAddress());
            InetAddress virtualDnsAddress =
                    InetAddress.getByName(config.getVirtualDnsAddress());

            Builder builder = new Builder();
            builder.setSession("BubuDNS");
            builder.setMtu(config.getMtu());
            builder.addAddress(interfaceAddress,
                    config.getInterfacePrefixLength());
            builder.addDnsServer(virtualDnsAddress);
            builder.addRoute(virtualDnsAddress,
                    config.getDnsPrefixLength());
            builder.setBlocking(true);

            vpnInterface = builder.establish();
            if (vpnInterface == null) {
                throw new IOException("Android gagal membuat interface VPN");
            }
            interfaceEstablished = true;
            startupVirtualDnsAddress = config.getVirtualDnsAddress();

            // Foreground dimulai sebelum pekerjaan berat dijalankan.
            startForegroundCompat(
                    createNotification("Menyiapkan DNS BubuDNS"));
            foregroundStarted = true;
            currentMessage = "Memuat daftar perlindungan DNS";
            updateNotification(currentMessage);

            if (startupExecutor == null || startupExecutor.isShutdown()) {
                throw new IllegalStateException("Background executor tidak tersedia");
            }

            startupInProgress = true;

            startupFuture = startupExecutor.submit(() -> {
                try {
                    BlocklistManager manager =
                            new BlocklistManager(getApplicationContext());
                    List<String> categories = discoverStoredCategories();

                    if (!manager.loadAll(categories)) {
                        throw new IOException("Gagal memuat blocklist");
                    }

                    mainHandler.post(() ->
                            completeStartup(currentSession, manager));
                } catch (Exception error) {
                    String message = safeMessage(error);
                    mainHandler.post(() ->
                            failStartup(currentSession, message));
                }
            });

        } catch (Exception error) {
            failStartup(currentSession, safeMessage(error));
        }
    }

    private synchronized void completeStartup(
            long currentSession, BlocklistManager manager) {

        if (currentSession != sessionId || stopping
                || !startupInProgress || !interfaceEstablished
                || vpnInterface == null) {
            return;
        }

        try {
            FilterManager newFilterManager =
                    new FilterManager(getApplicationContext(), manager);

            blocklistManager = manager;
            filterManager = newFilterManager;

            DnsEngine dnsEngine = new DnsEngine(newFilterManager);
            DnsUpstreamClient upstreamClient = new DnsUpstreamClient(
                    new DnsUpstreamClient.SocketProtector() {
                        @Override
                        public boolean protect(DatagramSocket socket) {
                            return DnsVpnService.this.protect(socket);
                        }

                        @Override
                        public boolean protect(Socket socket) {
                            return DnsVpnService.this.protect(socket);
                        }
                    });

            DnsRequestProcessor processor =
                    new DnsRequestProcessor(dnsEngine, upstreamClient);

            dnsWorker = new DnsVpnWorker(
                    vpnInterface,
                    processor,
                    startupVirtualDnsAddress,
                    new DnsVpnWorker.Listener() {

                        @Override
                        public void onWorkerReady() {
                            mainHandler.post(() ->
                                    completeWorkerReady(currentSession));
                        }

                        @Override
                        public void onPacketProcessed() {
                            mainHandler.post(() -> {
                                synchronized (DnsVpnService.this) {
                                    if (currentSession != sessionId
                                            || stopping || !running
                                            || startupInProgress
                                            || firstPacketNotified) {
                                        return;
                                    }

                                    firstPacketNotified = true;
                                    currentMessage =
                                            "DNS IPv4 aktif - paket berhasil diproses";
                                    updateNotification(currentMessage);
                                }
                            });
                        }

                        @Override
                        public void onTrafficBytes(
                                long uploadBytes, long downloadBytes) {
                            recordTrafficBytes(currentSession,
                                    uploadBytes, downloadBytes);
                        }

                        @Override
                        public void onDnsActivity(
                                String domain, DnsRequestProcessor.Status status) {
                            recordDnsActivity(currentSession, domain, status);
                        }

                        @Override
                        public void onPacketDropped(String reason) {
                            Log.w(TAG, "Paket dilewati: " + reason);
                        }

                        @Override
                        public void onWorkerError(String message) {
                            mainHandler.post(() ->
                                    handleWorkerError(currentSession, message));
                        }
                    });

            running = true;

            startupTimeoutRunnable = () -> {
                synchronized (DnsVpnService.this) {
                    if (currentSession == sessionId && startupInProgress) {
                        failStartup(currentSession,
                                "Worker tidak siap dalam batas waktu 30 detik.");
                    }
                }
            };

            mainHandler.postDelayed(
                    startupTimeoutRunnable, STARTUP_TIMEOUT_MS);

            dnsWorker.start();

        } catch (Exception error) {
            failStartup(currentSession, safeMessage(error));
        }
    }

    private synchronized void completeWorkerReady(long currentSession) {
        DnsVpnWorker worker = dnsWorker;

        if (currentSession != sessionId || stopping
                || !startupInProgress || worker == null
                || !worker.isRunning() || !worker.isReady()) {
            return;
        }

        startupInProgress = false;

        if (startupTimeoutRunnable != null) {
            mainHandler.removeCallbacks(startupTimeoutRunnable);
            startupTimeoutRunnable = null;
        }

        startupFuture = null;
        currentMessage = "VPN aktif - menunggu permintaan DNS";

        updateNotification(currentMessage);
        startTrafficNotificationTicker();

        publishStatus(STATUS_ACTIVE,
                "VPN aktif. Worker siap menerima permintaan DNS.");

        Log.i(TAG, "DNS VPN siap. Stream TUN berhasil dibuka.");
    }

    private synchronized void failStartup(
            long currentSession, String message) {

        if (currentSession != sessionId || stopping) {
            return;
        }

        Log.e(TAG, "Startup VPN gagal: " + message);
        stopVpnInternal(false);
        publishStatus(STATUS_ERROR,
                "Gagal mengaktifkan VPN: " + message);
        stopSelf();
    }

    private synchronized void handleWorkerError(
            long currentSession, String message) {

        if (currentSession != sessionId || stopping) {
            return;
        }

        if (startupInProgress) {
            failStartup(currentSession, "Worker gagal: " + message);
            return;
        }

        Log.e(TAG, "DNS worker gagal: " + message);
        stopVpnInternal(true);
        publishStatus(STATUS_ERROR, "DNS worker gagal: " + message);
    }
'''

s = replace_region(
    s,
    "    private synchronized void startVpn() {",
    "    private void startTrafficNotificationTicker() {",
    startup
)

if "completeWorkerReady" not in s or "STARTUP_TIMEOUT_MS = 30000L" not in s:
    raise SystemExit("GAGAL: validasi startup tidak lengkap.")

if "startForegroundCompat(" not in s or "hasNotificationPermission()" not in s:
    raise SystemExit("GAGAL: kode foreground/izin notifikasi tidak ditemukan.")

backup = p.with_name(
    p.name + ".before_async_start_" + time.strftime("%Y%m%d_%H%M%S") + ".bak"
)
tmp = p.with_name(p.name + ".stage2a.tmp")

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

print("BERHASIL: revisi startup asynchronous diterapkan.")
print("Hash baru  :", hashlib.sha256(p.read_bytes()).hexdigest())
print("Hash backup:", hashlib.sha256(backup.read_bytes()).hexdigest())
print("Backup     :", backup.name)
