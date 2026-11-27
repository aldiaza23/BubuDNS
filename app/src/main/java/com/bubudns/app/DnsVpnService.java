package com.bubudns.app;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import java.io.File;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Socket;
import java.net.InetAddress;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;

public final class DnsVpnService extends VpnService {

    // ============================================================
    // KONSTANTA ACTION / EXTRA
    // ============================================================

    public static final String ACTION_START =
            "com.bubudns.app.action.START_VPN";
    public static final String ACTION_STOP =
            "com.bubudns.app.action.STOP_VPN";
    public static final String ACTION_STATUS =
            "com.bubudns.app.action.VPN_STATUS";
    public static final String ACTION_RELOAD_BLOCKLIST =
            "com.bubudns.app.action.RELOAD_BLOCKLIST";

    public static final String EXTRA_STATUS =
            "com.bubudns.app.extra.STATUS";
    public static final String EXTRA_MESSAGE =
            "com.bubudns.app.extra.MESSAGE";

    public static final String ACTION_DNS_METRICS =
            "com.bubudns.app.action.DNS_METRICS";
    public static final String EXTRA_DNS_TOTAL =
            "com.bubudns.app.extra.DNS_TOTAL";
    public static final String EXTRA_DNS_FORWARDED =
            "com.bubudns.app.extra.DNS_FORWARDED";
    public static final String EXTRA_DNS_BLOCKED =
            "com.bubudns.app.extra.DNS_BLOCKED";
    public static final String EXTRA_DNS_LAST_ACTIVITY =
            "com.bubudns.app.extra.DNS_LAST_ACTIVITY";

    public static final String STATUS_STARTING = "STARTING";
    public static final String STATUS_ACTIVE   = "ACTIVE";
    public static final String STATUS_STOPPING = "STOPPING";
    public static final String STATUS_STOPPED  = "STOPPED";
    public static final String STATUS_ERROR    = "ERROR";

    private static final String TAG = "BubuDNS";

    // ============================================================
    // KONSTANTA NOTIFIKASI
    // ============================================================

    private static final String CHANNEL_ID = "bubudns_vpn_channel";
    private static final String CHANNEL_NAME = "BubuDNS VPN";
    private static final String CHANNEL_DESC = "Status layanan DNS BubuDNS";

    private static final int NOTIFICATION_ID = 8202;
    private static final int REQ_CONTENT = 8203;
    private static final int REQ_STOP = 8204;

    private static final long NOTIFICATION_REFRESH_MS = 1000L;

    // ============================================================
    // STATE
    // ============================================================

    private final Handler mainHandler =
            new Handler(Looper.getMainLooper());

    private ParcelFileDescriptor vpnInterface;
    private BubuLog bubuLog;
    private volatile DnsVpnWorker dnsWorker;
    private volatile BlocklistManager blocklistManager;
    private volatile FilterManager filterManager;

    private volatile boolean running = false;
    private volatile boolean stopping = false;
    private volatile boolean interfaceEstablished = false;

    private volatile long sessionId = 0L;
    private boolean foregroundStarted = false;
    private boolean firstPacketNotified = false;

    private volatile String currentStatus = STATUS_STOPPED;
    private volatile String currentMessage = "BubuDNS belum berjalan.";

    // Executor untuk pekerjaan berat di luar main thread.
    private ExecutorService startupExecutor;
    private Future<?> startupFuture;
    private Future<?> reloadFuture;
    private volatile boolean startupInProgress = false;
    private boolean reloadInProgress = false;
    private Runnable startupTimeoutRunnable;

    private static final long STARTUP_TIMEOUT_MS = 30000L;
    private volatile String startupVirtualDnsAddress;


    private int dnsTotal = 0;
    private int dnsForwarded = 0;
    private int dnsBlocked = 0;
    private String dnsLastActivity = "Belum ada aktivitas DNS";

    private long uploadedBytes = 0L;
    private long downloadedBytes = 0L;

    private final Runnable trafficNotificationTicker = new Runnable() {
        @Override
        public void run() {
            synchronized (DnsVpnService.this) {
                if (!running || stopping || !foregroundStarted) return;
                updateNotification(currentMessage);
                mainHandler.postDelayed(this, NOTIFICATION_REFRESH_MS);
            }
        }
    };

    // ============================================================
    // LIFECYCLE
    // ============================================================

    @Override
    public void onCreate() {
        super.onCreate();
        bubuLog = new BubuLog(getApplicationContext());
        createNotificationChannel();

        startupExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "BubuDNS-BackgroundLoader");
            thread.setPriority(Thread.NORM_PRIORITY);
            return thread;
        });
    }

    @Override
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

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        super.onTaskRemoved(rootIntent);
    }

    // ============================================================
    // STATUS BROADCAST
    // ============================================================

    private synchronized void publishStatus(String status, String message) {
        currentStatus = status;
        currentMessage = message;

        Intent intent = new Intent(ACTION_STATUS);
        intent.setPackage(getPackageName());
        intent.putExtra(EXTRA_STATUS, status);
        intent.putExtra(EXTRA_MESSAGE, message);
        sendBroadcast(intent);

        Log.i(TAG, "Status: " + status + " - " + message);
    }

    private synchronized void publishCurrentStatus() {
        if (STATUS_ACTIVE.equals(currentStatus) && !isVpnRunning()) {
            stopVpnInternal(false);
            publishStatus(STATUS_ERROR, "Worker atau interface VPN berhenti.");
            return;
        }

        Intent intent = new Intent(ACTION_STATUS);
        intent.setPackage(getPackageName());
        intent.putExtra(EXTRA_STATUS, currentStatus);
        intent.putExtra(EXTRA_MESSAGE, currentMessage);
        sendBroadcast(intent);
    }

    // ============================================================
    // METRIK DNS & TRAFFIC
    // ============================================================

    private synchronized void resetDnsMetrics(long currentSession) {
        if (currentSession != sessionId) return;

        dnsTotal = 0;
        dnsForwarded = 0;
        dnsBlocked = 0;
        dnsLastActivity = "Belum ada aktivitas DNS";

        publishDnsMetrics(currentSession, dnsTotal, dnsForwarded,
                dnsBlocked, dnsLastActivity);
    }

    private synchronized void resetTrafficMetrics(long currentSession) {
        if (currentSession != sessionId) return;
        uploadedBytes = 0L;
        downloadedBytes = 0L;
    }

    private synchronized void recordTrafficBytes(
            long currentSession, long uploadDelta, long downloadDelta) {
        if (currentSession != sessionId || stopping || !running) return;
        uploadedBytes = safeAdd(uploadedBytes, uploadDelta);
        downloadedBytes = safeAdd(downloadedBytes, downloadDelta);
    }

    private static long safeAdd(long current, long delta) {
        if (delta <= 0L) return current;
        if (Long.MAX_VALUE - current < delta) return Long.MAX_VALUE;
        return current + delta;
    }

    private synchronized void recordDnsActivity(
            long currentSession, String domain,
            DnsRequestProcessor.Status status) {

        if (currentSession != sessionId || stopping) return;

        if (dnsTotal < Integer.MAX_VALUE) dnsTotal++;

        String statusText;
        if (status == DnsRequestProcessor.Status.FORWARDED) {
            if (dnsForwarded < Integer.MAX_VALUE) dnsForwarded++;
            statusText = "DITERUSKAN";
        } else if (status == DnsRequestProcessor.Status.BLOCKED) {
            if (dnsBlocked < Integer.MAX_VALUE) dnsBlocked++;
            statusText = "DIBLOKIR";
        } else if (status == DnsRequestProcessor.Status.UPSTREAM_FAILED) {
            statusText = "GAGAL UPSTREAM";
        } else {
            statusText = "QUERY TIDAK VALID";
        }

        String safeDomain = (domain == null || domain.trim().isEmpty())
                ? "Domain tidak diketahui" : domain;
        safeDomain = safeDomain.replace('\n', ' ').replace('\r', ' ');

        String time = new SimpleDateFormat("HH:mm:ss", Locale.getDefault())
                .format(new Date());

        dnsLastActivity = time
                + " | Sumber aplikasi tidak tersedia"
                + " | " + safeDomain
                + " | " + statusText;

        if (bubuLog != null) bubuLog.log(safeDomain, statusText);

        publishDnsMetrics(currentSession, dnsTotal, dnsForwarded,
                dnsBlocked, dnsLastActivity);

        Log.i(TAG, "DNS #" + dnsTotal + " | " + safeDomain + " | " + statusText);
    }

    private void publishDnsMetrics(
            final long currentSession, final int total,
            final int forwarded, final int blocked,
            final String lastActivity) {

        mainHandler.post(() -> {
            synchronized (DnsVpnService.this) {
                if (currentSession != sessionId) return;

                Intent intent = new Intent(ACTION_DNS_METRICS);
                intent.setPackage(getPackageName());
                intent.putExtra(EXTRA_DNS_TOTAL, total);
                intent.putExtra(EXTRA_DNS_FORWARDED, forwarded);
                intent.putExtra(EXTRA_DNS_BLOCKED, blocked);
                intent.putExtra(EXTRA_DNS_LAST_ACTIVITY, lastActivity);
                sendBroadcast(intent);
            }
        });
    }

    private synchronized void publishCurrentMetrics() {
        publishDnsMetrics(sessionId, dnsTotal, dnsForwarded,
                dnsBlocked, dnsLastActivity);
    }

    // ============================================================
    // START VPN
    // ============================================================

    private synchronized void startVpn() {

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
                    synchronized (BlocklistManager.storageLock()) {
                        List<String> categories = discoverStoredCategories();

                        if (!manager.loadAll(categories)) {
                            throw new IOException("Gagal memuat blocklist");
                        }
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

    private void startTrafficNotificationTicker() {
        mainHandler.removeCallbacks(trafficNotificationTicker);
        mainHandler.postDelayed(trafficNotificationTicker,
                NOTIFICATION_REFRESH_MS);
    }

    // ============================================================
    // RELOAD BLOCKLIST
    // ============================================================

    private synchronized void reloadBlocklist() {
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
    }

    private void startForegroundCompat(Notification notification) {
        int type = 0;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) { // 34
            type = ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED;
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {        // 29
            type = ServiceInfo.FOREGROUND_SERVICE_TYPE_MANIFEST;
        }

        if (type != 0) {
            startForeground(NOTIFICATION_ID, notification, type);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }

        // Cek status izin notifikasi untuk keperluan log/OEM
        if (!hasNotificationPermission()) {
            Log.w(TAG, "Izin notifikasi POST_NOTIFICATIONS belum diberikan.");
        }
    }

    private boolean hasNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) { // 33
            return ContextCompat.checkSelfPermission(this,
                    Manifest.permission.POST_NOTIFICATIONS)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return NotificationManagerCompat.from(this).areNotificationsEnabled();
    }

    // ============================================================
    // DISCOVER KATEGORI BLOCKLIST
    // ============================================================

    private List<String> discoverStoredCategories() {
        Set<String> categories = new LinkedHashSet<>(
                Arrays.asList("iklan", "malware", "pelacak", "phishing"));

        File directory = new File(getFilesDir(), "blocklists");
        File[] files = directory.listFiles();

        if (files != null) {
            for (File file : files) {
                if (!file.isFile()) continue;
                String filename = file.getName();
                if (!filename.endsWith(".txt")) continue;
                String category = filename.substring(0, filename.length() - 4);
                if (category.matches("[a-zA-Z0-9_-]{1,40}")) {
                    categories.add(category);
                }
            }
        }
        return new ArrayList<>(categories);
    }

    // ============================================================
    // STOP VPN
    // ============================================================

    private synchronized void stopVpn() {
        if (!stopping) {
            publishStatus(STATUS_STOPPING,
                    "BubuDNS sedang menghentikan VPN.");
        }
        stopVpnInternal(true);
        publishStatus(STATUS_STOPPED, "VPN telah dihentikan.");
    }

    private synchronized void stopVpnInternal(boolean stopService) {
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

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;

        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID,
                CHANNEL_NAME,
                NotificationManager.IMPORTANCE_LOW
        );
        channel.setDescription(CHANNEL_DESC);
        channel.setShowBadge(false);
        channel.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);

        NotificationManager manager =
                getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
    }

    private Notification createNotification(String message) {

        Intent activityIntent = new Intent(this, MainActivity.class);
        PendingIntent contentPendingIntent = PendingIntent.getActivity(
                this, REQ_CONTENT, activityIntent,
                PendingIntent.FLAG_UPDATE_CURRENT
                        | PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, DnsVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPendingIntent = PendingIntent.getService(
                this, REQ_STOP, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT
                        | PendingIntent.FLAG_IMMUTABLE);

        final long uploadSnapshot;
        final long downloadSnapshot;
        synchronized (this) {
            uploadSnapshot = uploadedBytes;
            downloadSnapshot = downloadedBytes;
        }

        String trafficText = "↑ UPLOAD: " + formatBytes(uploadSnapshot)
                + "   ↓ DOWNLOAD: " + formatBytes(downloadSnapshot);

        NotificationCompat.Builder builder =
                new NotificationCompat.Builder(this, CHANNEL_ID)
                        .setSmallIcon(android.R.drawable.ic_lock_lock)
                        .setContentTitle("BubuDNS • DNS AKTIF")
                        .setContentText(trafficText)
                        .setSubText("Perlindungan DNS berjalan")
                        .setContentIntent(contentPendingIntent)
                        .setOngoing(true)
                        .setOnlyAlertOnce(true)
                        .setCategory(NotificationCompat.CATEGORY_SERVICE)
                        .setPriority(NotificationCompat.PRIORITY_LOW)
                        .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                        .setStyle(new NotificationCompat.BigTextStyle()
                                .bigText(message
                                        + "\n" + trafficText
                                        + "\nPenghitung khusus lalu lintas DNS VPN."))
                        .addAction(
                                android.R.drawable.ic_menu_close_clear_cancel,
                                "Matikan",
                                stopPendingIntent);

        return builder.build();
    }

    private void updateNotification(String message) {
        if (!foregroundStarted) return;

        // Jika izin notifikasi tidak ada, jangan spam notify().
        if (!hasNotificationPermission()) {
            Log.w(TAG, "updateNotification dilewati: izin notifikasi tidak ada.");
            return;
        }

        NotificationManager manager =
                getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.notify(NOTIFICATION_ID, createNotification(message));
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        double value = bytes;
        String[] units = {"B", "KB", "MB", "GB", "TB"};
        int unit = 0;
        while (value >= 1024.0 && unit < units.length - 1) {
            value /= 1024.0;
            unit++;
        }
        return String.format(Locale.US, "%.2f %s", value, units[unit]);
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        if (message == null || message.trim().isEmpty()) {
            return e.getClass().getSimpleName();
        }
        return message;
    }

    // ============================================================
    // LIFECYCLE TAMBAHAN
    // ============================================================

    @Override
    public void onRevoke() {
        stopVpnInternal(true);
        publishStatus(STATUS_STOPPED, "Izin VPN dicabut oleh Android.");
        super.onRevoke();
    }

    @Override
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
}