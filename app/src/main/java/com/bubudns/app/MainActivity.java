package com.bubudns.app;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ImageView;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity
        implements DnsVpnController.Callback {

    private static final String PREF_NAME = "bubudns_settings";
    private static final String KEY_DARK_MODE = "dark_mode";
    private static final String KEY_STORAGE_PROMPT =
            "storage_permission_prompt";

    // Penanda agar permintaan izin notifikasi tidak berulang.
    private static final String KEY_NOTIFICATION_PROMPT =
            "notification_permission_prompt";

    private static final int REQUEST_NOTIFICATION_PERMISSION = 8301;

    private static final String STATUS_UNKNOWN = "UNKNOWN";

    private static final String ACTION_DNS_METRICS =
            "com.bubudns.app.action.DNS_METRICS";

    private static final String EXTRA_TOTAL =
            "com.bubudns.app.extra.DNS_TOTAL";

    private static final String EXTRA_FORWARDED =
            "com.bubudns.app.extra.DNS_FORWARDED";

    private static final String EXTRA_BLOCKED =
            "com.bubudns.app.extra.DNS_BLOCKED";

    private static final String EXTRA_LAST_ACTIVITY =
            "com.bubudns.app.extra.DNS_LAST_ACTIVITY";

    private static final int REQUEST_VPN_PERMISSION =
            DnsVpnController.REQUEST_VPN_PERMISSION;

    private TextView statusText;
    private TextView totalText;
    private TextView forwardedText;
    private TextView blockedText;
    private TextView activityText;
    private TextView filterStatusText;
    private TextView storageStatusText;

    private Button vpnButton;
    private Button themeButton;
    private Button updateFilterButton;
    private Button storageButton;

    private LinearLayout root;
    private LinearLayout filterContainer;

    private DnsVpnController vpnController;
    private BlocklistManager blocklistManager;
    private FilterManager filterManager;
    private BlocklistDownloader blocklistDownloader;

    private boolean darkMode;
    private boolean receiverRegistered = false;
    private boolean downloading = false;
    private boolean activityStarted = false;
    private boolean activityDestroyed = false;
    private boolean storagePromptShown = false;
    private boolean notificationPermissionRequesting = false;
    private boolean showingAbout = false;
    private boolean showingFilter = false;
    private boolean showingSettings = false;
    private String selectedCategory = null;

    private String lastVpnStatus = STATUS_UNKNOWN;

    private String lastStatusMessage =
            "BubuDNS siap. Memeriksa status layanan VPN.";

    private volatile String lastFilterMessage =
            "Filter belum diperbarui.";

    private volatile boolean categoriesLoaded = false;
    private volatile boolean categoryLoadFailed = false;
    private ExecutorService categoryExecutor;

    private int backgroundColor;
    private int panelColor;
    private int textColor;
    private int secondaryTextColor;

    private int totalDns = 0;
    private int forwardedDns = 0;
    private int blockedDns = 0;

    private String lastActivity =
            "Belum ada aktivitas DNS.";

    private final BroadcastReceiver vpnStatusReceiver =
            new BroadcastReceiver() {

        @Override
        public void onReceive(Context context, Intent intent) {

            if (intent == null || activityDestroyed) {
                return;
            }

            String action = intent.getAction();

            if (DnsVpnService.ACTION_STATUS.equals(action)) {

                String status = intent.getStringExtra(
                        DnsVpnService.EXTRA_STATUS
                );

                String message = intent.getStringExtra(
                        DnsVpnService.EXTRA_MESSAGE
                );

                if (status != null) {
                    updateVpnStatus(status, message);
                }

            } else if (ACTION_DNS_METRICS.equals(action)) {

                updateDnsMetrics(intent);
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        SharedPreferences preferences =
                getSharedPreferences(PREF_NAME, MODE_PRIVATE);

        darkMode = preferences.getBoolean(
                KEY_DARK_MODE,
                true
        );

        vpnController = new DnsVpnController(
                getApplicationContext(),
                this
        );

        blocklistManager = new BlocklistManager(
                getApplicationContext()
        );

        filterManager = new FilterManager(
                getApplicationContext(),
                blocklistManager
        );

        blocklistManager.setListener(
                (category, count) -> runOnUiThread(() -> {

                    if (!activityDestroyed) {
                        refreshFilterPanel();
                    }
                })
        );

        blocklistDownloader = new BlocklistDownloader(
                getApplicationContext(),
                blocklistManager
        );

        buildInterface();
        updateInterface();

        startCategoryInitialization();

        root.post(this::checkStoragePermissionOnFirstLaunch);
    }

    @Override
    protected void onStart() {
        super.onStart();

        activityStarted = true;

        registerVpnStatusReceiver();
        requestServiceSnapshot();
    }

    @Override
    protected void onResume() {
        super.onResume();

        refreshStoragePermissionStatus();

        // Minta izin notifikasi setelah Activity tampil.
        requestNotificationPermissionIfNeeded();
    }

    @Override
    protected void onStop() {

        activityStarted = false;

        unregisterVpnStatusReceiver();

        super.onStop();
    }

    // ==========================================
    // NOTIFICATION PERMISSION
    // ==========================================

    private void requestNotificationPermissionIfNeeded() {

        // Izin POST_NOTIFICATIONS hanya berlaku mulai Android 13.
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }

        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED) {
            return;
        }

        if (notificationPermissionRequesting) {
            return;
        }

        SharedPreferences preferences =
                getSharedPreferences(PREF_NAME, MODE_PRIVATE);

        boolean alreadyPrompted = preferences.getBoolean(
                KEY_NOTIFICATION_PROMPT,
                false
        );

        // Jangan mengulang dialog secara terus-menerus
        // apabila pengguna sebelumnya sudah menolak.
        if (alreadyPrompted) {
            return;
        }

        notificationPermissionRequesting = true;

        // Simpan penanda sebelum menampilkan dialog sistem.
        preferences.edit()
                .putBoolean(KEY_NOTIFICATION_PROMPT, true)
                .apply();

        requestPermissions(
                new String[]{
                        Manifest.permission.POST_NOTIFICATIONS
                },
                REQUEST_NOTIFICATION_PERMISSION
        );
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode,
            String[] permissions,
            int[] grantResults) {

        super.onRequestPermissionsResult(
                requestCode,
                permissions,
                grantResults
        );

        if (requestCode != REQUEST_NOTIFICATION_PERMISSION) {
            return;
        }

        notificationPermissionRequesting = false;

    }

    // ==========================================
    // BUBULOG STORAGE PERMISSION
    // ==========================================

    private boolean hasStoragePermission() {

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return Environment.isExternalStorageManager();
        }

        return Environment.MEDIA_MOUNTED.equals(
                Environment.getExternalStorageState()
        );
    }

    private void checkStoragePermissionOnFirstLaunch() {

        if (activityDestroyed || hasStoragePermission()) {
            refreshStoragePermissionStatus();
            return;
        }

        SharedPreferences preferences =
                getSharedPreferences(PREF_NAME, MODE_PRIVATE);

        boolean alreadyPrompted = preferences.getBoolean(
                KEY_STORAGE_PROMPT,
                false
        );

        if (!alreadyPrompted && !storagePromptShown) {

            storagePromptShown = true;

            preferences.edit()
                    .putBoolean(KEY_STORAGE_PROMPT, true)
                    .apply();

            showStoragePermissionDialog();
        }
    }

    private void showStoragePermissionDialog() {

        if (activityDestroyed || isFinishing()) {
            return;
        }

        new AlertDialog.Builder(this)
                .setTitle("Izin Penyimpanan BubuLog")
                .setMessage(
                        "BubuDNS memerlukan izin khusus untuk "
                        + "menyimpan catatan aktivitas DNS secara "
                        + "otomatis di:\n\n"
                        + "/storage/emulated/0/BubuDNS/Logs/\n\n"
                        + "Izin ini akan digunakan untuk membuat "
                        + "dan memperbarui file log harian."
                )
                .setCancelable(false)
                .setNegativeButton("NANTI", (dialog, which) -> {
                    refreshStoragePermissionStatus();
                })
                .setPositiveButton("BERI IZIN", (dialog, which) -> {
                    requestStoragePermission();
                })
                .show();
    }

    private void requestStoragePermission() {

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {

            showMessage(
                    "Pengaturan izin khusus ini tersedia "
                    + "mulai Android 11."
            );

            return;
        }

        if (hasStoragePermission()) {
            refreshStoragePermissionStatus();
            return;
        }

        try {

            Intent intent = new Intent(
                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION
            );

            intent.setData(
                    Uri.parse("package:" + getPackageName())
            );

            startActivity(intent);

        } catch (Exception e) {

            try {

                Intent fallbackIntent = new Intent(
                        Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION
                );

                startActivity(fallbackIntent);

            } catch (Exception fallbackError) {

                showMessage(
                        "Tidak dapat membuka pengaturan izin "
                        + "penyimpanan Android."
                );
            }
        }
    }

    private void refreshStoragePermissionStatus() {

        if (storageStatusText == null) {
            return;
        }

        if (hasStoragePermission()) {

            storageStatusText.setText(
                    "BubuLog: Izin penyimpanan aktif"
            );

            storageStatusText.setTextColor(
                    Color.rgb(50, 180, 110)
            );

            storageButton.setText("IZIN AKTIF");
            storageButton.setEnabled(false);

        } else {

            storageStatusText.setText(
                    "BubuLog: Izin penyimpanan belum diberikan"
            );

            storageStatusText.setTextColor(
                    Color.rgb(220, 150, 50)
            );

            storageButton.setText("IZINKAN PENYIMPANAN");
            storageButton.setEnabled(true);
        }
    }

    // ==========================================
    // VPN STATUS
    // ==========================================

    private void registerVpnStatusReceiver() {

        if (receiverRegistered) {
            return;
        }

        IntentFilter filter = new IntentFilter();

        filter.addAction(DnsVpnService.ACTION_STATUS);
        filter.addAction(ACTION_DNS_METRICS);

        if (Build.VERSION.SDK_INT >= 33) {

            registerReceiver(
                    vpnStatusReceiver,
                    filter,
                    Context.RECEIVER_NOT_EXPORTED
            );

        } else {

            registerReceiver(
                    vpnStatusReceiver,
                    filter
            );
        }

        receiverRegistered = true;
    }

    private void unregisterVpnStatusReceiver() {

        if (!receiverRegistered) {
            return;
        }

        try {

            unregisterReceiver(vpnStatusReceiver);

        } catch (IllegalArgumentException e) {
            // Receiver sudah tidak terdaftar.
        }

        receiverRegistered = false;
    }

    private void requestServiceSnapshot() {

        if (activityDestroyed) {
            return;
        }

        Intent intent = new Intent(
                this,
                DnsVpnService.class
        );

        intent.setAction(
                DnsVpnService.ACTION_STATUS
        );

        try {

            startService(intent);

        } catch (RuntimeException e) {

            lastStatusMessage =
                    "Tidak dapat memeriksa status VPN: "
                            + safeMessage(e);

            if (statusText != null) {
                statusText.setText(lastStatusMessage);
            }
        }
    }

    private void updateVpnStatus(
            String status,
            String message) {

        lastVpnStatus = status;

        if (message != null && !message.trim().isEmpty()) {
            lastStatusMessage = message;
        }

        if (statusText != null) {
            statusText.setText(lastStatusMessage);
        }

        applyVpnButtonState();
    }

    private void applyVpnButtonState() {

        if (vpnButton == null) {
            return;
        }

        if (DnsVpnService.STATUS_ACTIVE.equals(lastVpnStatus)) {

            vpnButton.setText("MATIKAN VPN");
            vpnButton.setEnabled(true);
            setVpnButtonColor(Color.rgb(190, 65, 65));

        } else if (DnsVpnService.STATUS_STARTING.equals(lastVpnStatus)) {

            vpnButton.setText("MENYIAPKAN...");
            vpnButton.setEnabled(false);
            setVpnButtonColor(Color.GRAY);

        } else if (DnsVpnService.STATUS_STOPPING.equals(lastVpnStatus)) {

            vpnButton.setText("MENGHENTIKAN...");
            vpnButton.setEnabled(false);
            setVpnButtonColor(Color.GRAY);

        } else {

            vpnButton.setText("AKTIFKAN VPN");
            vpnButton.setEnabled(true);
            setVpnButtonColor(Color.rgb(30, 145, 90));
        }
    }

    private void setVpnButtonColor(int color) {

        if (vpnButton == null) {
            return;
        }

        GradientDrawable background =
                new GradientDrawable();

        background.setColor(color);
        background.setCornerRadius(dp(14));

        vpnButton.setBackground(background);
        vpnButton.setTextColor(Color.WHITE);
        vpnButton.setAllCaps(false);
    }

    // ==========================================
    // DNS METRICS
    // ==========================================

    private void updateDnsMetrics(Intent intent) {

        totalDns = Math.max(
                0,
                intent.getIntExtra(EXTRA_TOTAL, totalDns)
        );

        forwardedDns = Math.max(
                0,
                intent.getIntExtra(EXTRA_FORWARDED, forwardedDns)
        );

        blockedDns = Math.max(
                0,
                intent.getIntExtra(EXTRA_BLOCKED, blockedDns)
        );

        String activity = intent.getStringExtra(
                EXTRA_LAST_ACTIVITY
        );

        if (activity != null && !activity.trim().isEmpty()) {
            lastActivity = activity;
        }

        refreshDnsPanel();
    }

    private void resetDnsMetrics() {

        totalDns = 0;
        forwardedDns = 0;
        blockedDns = 0;

        lastActivity = "Menunggu permintaan DNS.";

        refreshDnsPanel();
    }

    // ==========================================
    // SIX MAIN BLOCKLIST CATEGORIES
    // ==========================================

    private static final String[] DEFAULT_CATEGORIES = {
            "iklan",
            "pelacak",
            "telemetri",
            "phishing",
            "malware",
            "penipuan"
    };

    /*
     * Nama kategori lama dan nama kategori penggantinya.
     *
     * File lama tidak dihapus.
     * Isinya digabungkan ke file kategori baru.
     */
    private static final String[][] LEGACY_CATEGORY_MAP = {
            {"ads", "iklan"},
            {"tracker", "pelacak"},
            {"telemetry", "telemetri"},
            {"scam", "penipuan"}
    };

    private boolean isLegacyAliasCategory(String category) {

        if (category == null) {
            return false;
        }

        for (String[] mapping : LEGACY_CATEGORY_MAP) {

            if (mapping[0].equalsIgnoreCase(category)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Memuat dan memigrasikan blocklist di thread latar belakang.
     * Tampilan utama tidak perlu menunggu pembacaan seluruh database.
     */
    private void startCategoryInitialization() {

        if (categoryExecutor != null) {
            categoryExecutor.shutdownNow();
        }

        categoryExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "BubuDNS-CategoryLoader");
            thread.setPriority(Thread.NORM_PRIORITY - 1);
            return thread;
        });

        categoryExecutor.execute(() -> {
            String failureMessage = null;

            try {
                synchronized (BlocklistManager.storageLock()) {
                    initializeCategories();
                }
                filterManager.refreshCategories();
            } catch (RuntimeException e) {
                failureMessage = "Sebagian data filter gagal dimuat: "
                        + safeMessage(e);
            }

            categoriesLoaded = failureMessage == null;
            categoryLoadFailed = failureMessage != null;

            if (failureMessage != null) {
                lastFilterMessage = failureMessage;
            }

            runOnUiThread(() -> {
                if (activityDestroyed || isFinishing() || isDestroyed()) {
                    return;
                }

                refreshFilterPanel();
                refreshFilterStatus();
                applyDownloadButtonState();
            });
        });
    }

    private void initializeCategories() {

        File directory = new File(
                getFilesDir(),
                "blocklists"
        );

        if (!directory.exists()) {
            directory.mkdirs();
        }

        /*
         * Tahap 1:
         * Migrasikan isi file kategori lama ke kategori baru.
         */
        for (String[] mapping : LEGACY_CATEGORY_MAP) {

            String oldCategory = mapping[0];
            String newCategory = mapping[1];

            boolean migrated = migrateLegacyCategory(
                    directory,
                    oldCategory,
                    newCategory
            );

            /*
             * Jika migrasi gagal, kategori lama tetap dimuat
             * agar datanya masih dapat digunakan.
             */
            if (!migrated) {

                File oldFile = new File(
                        directory,
                        oldCategory + ".txt"
                );

                if (oldFile.exists()) {
                    lastFilterMessage =
                            "Peringatan: migrasi kategori "
                            + oldCategory
                            + " belum berhasil. Data lama tetap disimpan.";
                }
            }
        }

        /*
         * Tahap 2:
         * Daftarkan enam kategori utama.
         */
        Set<String> categories = new LinkedHashSet<>(
                Arrays.asList(DEFAULT_CATEGORIES)
        );

        /*
         * Tahap 3:
         * Pertahankan kategori tambahan milik pengguna.
         * Alias lama tidak ditampilkan sebagai kategori ganda.
         */
        File[] files = directory.listFiles();

        if (files != null) {

            for (File file : files) {

                if (!file.isFile()) {
                    continue;
                }

                String filename = file.getName();

                if (!filename.endsWith(".txt")) {
                    continue;
                }

                String category = filename.substring(
                        0,
                        filename.length() - 4
                );

                if (!category.matches("[a-zA-Z0-9_-]{1,40}")) {
                    continue;
                }

                if (isLegacyAliasCategory(category)) {
                    continue;
                }

                categories.add(category);
            }
        }

        /*
         * Jika migrasi gagal, muat kategori lama sebagai
         * cadangan agar isinya tidak hilang dari aplikasi.
         */
        for (String[] mapping : LEGACY_CATEGORY_MAP) {

            File oldFile = new File(
                    directory,
                    mapping[0] + ".txt"
            );

            File newFile = new File(
                    directory,
                    mapping[1] + ".txt"
            );

            if (oldFile.exists() && !newFile.exists()) {
                categories.add(mapping[0]);
            }
        }

        /*
         * Tahap 4:
         * Muat semua kategori ke BlocklistManager.
         */
        for (String category : categories) {
            if (!blocklistManager.loadCategory(category)) {
                throw new IllegalStateException(
                        "Gagal memuat kategori: " + category
                );
            }
        }
    }

    private boolean migrateLegacyCategory(
            File directory,
            String oldCategory,
            String newCategory) {

        File oldFile = new File(
                directory,
                oldCategory + ".txt"
        );

        if (!oldFile.exists() || !oldFile.isFile()) {
            return true;
        }

        Set<String> oldDomains = readLegacyDomains(oldFile);

        if (oldDomains == null) {
            return false;
        }

        /*
         * File kosong tidak perlu digabungkan.
         * File sumber tetap dipertahankan.
         */
        if (oldDomains.isEmpty()) {
            return true;
        }

        /*
         * mergeCategory menggabungkan data lama dengan data
         * kategori tujuan, bukan mengganti seluruh isinya.
         */
        return blocklistManager.mergeCategory(
                newCategory,
                oldDomains
        );
    }

    private Set<String> readLegacyDomains(File file) {

        Set<String> domains = new HashSet<>();

        try (
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(
                                new FileInputStream(file),
                                StandardCharsets.UTF_8
                        )
                )
        ) {

            String line;

            while ((line = reader.readLine()) != null) {

                String value = line.trim();

                if (value.isEmpty()) {
                    continue;
                }

                domains.add(value);
            }

            return domains;

        } catch (IOException e) {

            return null;
        }
    }

    // ==========================================
    // MAIN INTERFACE
    // ==========================================

    private void buildInterface() {

        showingAbout = false;
        showingFilter = false;
        selectedCategory = null;
        applyThemeColors();

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(24), dp(20), dp(26));
        root.setBackgroundColor(backgroundColor);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(root);

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.bubudns_logo_master);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        logo.setContentDescription("Logo BubuDNS");
        LinearLayout.LayoutParams logoParams =
                new LinearLayout.LayoutParams(dp(100), dp(100));
        logoParams.gravity = Gravity.CENTER_HORIZONTAL;
        logoParams.bottomMargin = dp(9);
        root.addView(logo, logoParams);

        TextView title = new TextView(this);
        title.setText("BubuDNS");
        title.setTextSize(26);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(textColor);
        title.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams titleParams = matchWidth();
        titleParams.bottomMargin = dp(20);
        root.addView(title, titleParams);

        buildVpnMonitorPanel();

        Button filterButton = createHomeNavigationButton(
                "Pengelola Filter",
                "Kelola kategori dan daftar domain",
                () -> buildFilterInterface()
        );
        LinearLayout.LayoutParams filterParams = matchWidth();
        filterParams.topMargin = dp(12);
        root.addView(filterButton, filterParams);

        Button aboutButton = createHomeNavigationButton(
                "About Developer",
                "Informasi aplikasi dan pembuat BubuDNS",
                () -> {
                    showingAbout = true;
                    buildAboutInterface();
                }
        );
        LinearLayout.LayoutParams aboutParams = matchWidth();
        aboutParams.topMargin = dp(8);
        root.addView(aboutButton, aboutParams);

        Button donateButton = createHomeNavigationButton(
                "Donate",
                "Dukung pengembangan BubuDNS",
                () -> showDonateDialog()
        );
        LinearLayout.LayoutParams donateParams = matchWidth();
        donateParams.topMargin = dp(8);
        root.addView(donateButton, donateParams);

        setContentView(scroll);
        vpnButton.setOnClickListener(v -> toggleVpn());
        statusText.setText(lastStatusMessage);
        applyVpnButtonState();
        refreshDnsPanel();
    }

    private Button createHomeNavigationButton(
            String title,
            String description,
            Runnable action) {

        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(title + "\n" + description + "   ›");
        button.setTextSize(14);
        button.setTextColor(textColor);
        button.setGravity(Gravity.CENTER);
        button.setPadding(dp(16), dp(10), dp(16), dp(10));
        button.setMinHeight(dp(64));
        button.setBackground(createPanelBackground());
        button.setOnClickListener(v -> action.run());
        return button;
    }

    private void buildFilterInterface() {

        showingAbout = false;
        showingFilter = true;
        showingSettings = false;
        selectedCategory = null;
        applyThemeColors();

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(16), dp(18), dp(20));
        root.setBackgroundColor(backgroundColor);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(root);

        TextView back = new TextView(this);
        back.setText("‹   Kembali");
        back.setTextSize(15);
        back.setTextColor(textColor);
        back.setPadding(0, dp(6), 0, dp(16));
        back.setOnClickListener(v -> buildInterface());
        root.addView(back, matchWidth());

        buildFilterPanel();
        setContentView(scroll);
        refreshFilterPanel();
        refreshFilterStatus();
        applyDownloadButtonState();
    }

    // ==========================================
    // ABOUT APPLICATION
    // ==========================================

    private TextView createBrandLogo(int sizeDp) {
        TextView logo = new TextView(this);
        logo.setText("b");
        logo.setTextSize(sizeDp >= 70 ? 48 : 25);
        logo.setTypeface(null, Typeface.BOLD);
        logo.setTextColor(Color.WHITE);
        logo.setGravity(Gravity.CENTER);

        GradientDrawable shape = new GradientDrawable();
        shape.setShape(GradientDrawable.OVAL);
        shape.setColor(Color.rgb(49, 133, 255));
        shape.setStroke(dp(2), Color.rgb(125, 180, 255));
        logo.setBackground(shape);

        return logo;
    }

    private void buildAboutInterface() {
        showingAbout = true;
        showingFilter = false;
        showingSettings = false;
        applyThemeColors();

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(20), dp(18), dp(20), dp(28));
        page.setBackgroundColor(backgroundColor);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(page);

        TextView back = new TextView(this);
        back.setText("‹   Kembali");
        back.setTextSize(15);
        back.setTextColor(textColor);
        back.setPadding(0, dp(8), 0, dp(20));
        back.setOnClickListener(v -> buildInterface());
        page.addView(back);

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.bubudns_logo_master);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        logo.setAdjustViewBounds(true);
        logo.setContentDescription("Logo BubuDNS");

        LinearLayout.LayoutParams logoParams =
                new LinearLayout.LayoutParams(dp(82), dp(82));
        logoParams.gravity = Gravity.CENTER_HORIZONTAL;
        logoParams.bottomMargin = dp(14);
        page.addView(logo, logoParams);

        addAboutText(
                page, "About BubuDNS", 25, true,
                textColor, Gravity.CENTER
        );
        addAboutText(
                page, "Application & developer information",
                13, false, secondaryTextColor, Gravity.CENTER
        );

        addAboutText(
                page,
                "BubuDNS membantu menghadirkan pengalaman "
                + "internet yang lebih bersih dan nyaman dengan "
                + "menyaring domain iklan, pelacak, telemetri, "
                + "phishing, malware, dan penipuan.",
                14, false, textColor, Gravity.CENTER
        );

        addAboutText(
                page,
                "Penyaringan dilakukan berdasarkan daftar domain "
                + "yang digunakan aplikasi. Perlindungan dapat "
                + "berbeda bergantung pada daftar filter dan "
                + "konfigurasi perangkat.",
                13, false, secondaryTextColor, Gravity.CENTER
        );

        addAboutText(
                page, "Developer", 18, true,
                textColor, Gravity.CENTER
        );
        addAboutText(
                page, "Dibuat oleh: Bubu\nrizaldi.aldiaza",
                14, false, textColor, Gravity.CENTER
        );

        addAboutText(
                page, "Find us on", 18, true,
                textColor, Gravity.CENTER
        );

        addAboutLink(page, "Facebook",
                "https://m.facebook.com/rizaldi.aldiaza/");
        addAboutLink(page, "Instagram",
                "https://www.instagram.com/aldiaza23/");
        addAboutLink(page, "YouTube",
                "https://m.youtube.com/channel/UC0d5PVtWGccAfg0fdelaQQg");
        addAboutLink(page, "TikTok",
                "https://www.tiktok.com/@aldiazastory");
        addAboutLink(page, "X",
                "https://x.com/aldiaza23");
        addAboutLink(page, "Website",
                "https://aldiaza.blogspot.com/?m=1");
        addAboutLink(page, "GitHub",
                "https://github.com/aldiaza23/nganu");

        addAboutText(
                page,
                "Terima kasih telah menggunakan BubuDNS. "
                + "Semoga aktivitas internetmu menjadi lebih "
                + "bersih, aman, dan nyaman.",
                14, false, secondaryTextColor, Gravity.CENTER
        );

        addAboutText(
                page, "BubuDNS",
                12, true, secondaryTextColor, Gravity.CENTER
        );

        setContentView(scroll);
    }

    private void showDonateDialog() {

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setGravity(Gravity.CENTER);
        content.setPadding(dp(18), dp(12), dp(18), dp(8));

        TextView message = new TextView(this);
        message.setText(
                "Dukung pengembangan BubuDNS.\n"
                + "Terima kasih atas dukunganmu!"
        );
        message.setTextSize(14);
        message.setTextColor(textColor);
        message.setGravity(Gravity.CENTER);
        message.setPadding(0, dp(4), 0, dp(16));
        content.addView(message, matchWidth());

        ImageView qrImage = new ImageView(this);
        qrImage.setImageResource(R.drawable.donate_qris);
        qrImage.setScaleType(ImageView.ScaleType.FIT_CENTER);
        qrImage.setAdjustViewBounds(true);
        qrImage.setMaxHeight(dp(320));

        LinearLayout.LayoutParams imageParams =
                new LinearLayout.LayoutParams(dp(240), dp(240));
        imageParams.gravity = Gravity.CENTER;
        content.addView(qrImage, imageParams);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Donate")
                .setView(content)
                .setPositiveButton("Tutup", null)
                .create();

        dialog.show();
    }

    private void addAboutText(
            LinearLayout parent,
            String value,
            float size,
            boolean bold,
            int color,
            int gravity) {

        TextView item = new TextView(this);
        item.setText(value);
        item.setTextSize(size);
        item.setTextColor(color);
        item.setGravity(gravity);
        item.setPadding(0, dp(9), 0, dp(9));

        if (bold) {
            item.setTypeface(null, Typeface.BOLD);
        }

        parent.addView(item, matchWidth());
    }

    private void addAboutLink(
            LinearLayout parent,
            String label,
            String url) {

        TextView link = new TextView(this);
        link.setText(label + "   ↗");
        link.setTextSize(14);
        link.setTextColor(textColor);
        link.setGravity(Gravity.CENTER);
        link.setPadding(dp(14), dp(13), dp(14), dp(13));
        link.setBackground(createPanelBackground());
        link.setClickable(true);
        link.setFocusable(true);

        LinearLayout.LayoutParams params = matchWidth();
        params.topMargin = dp(6);
        parent.addView(link, params);

        link.setOnClickListener(v -> {
            try {
                startActivity(new Intent(
                        Intent.ACTION_VIEW,
                        Uri.parse(url)
                ));
            } catch (Exception e) {
                showMessage("Tidak dapat membuka tautan.");
            }
        });
    }

    @Override
    public void onBackPressed() {
        if (showingAbout || showingFilter || selectedCategory != null) {
            buildInterface();
            return;
        }
        super.onBackPressed();
    }

    private void buildVpnMonitorPanel() {

        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(14), dp(14), dp(14), dp(14));
        panel.setBackground(createPanelBackground());

        TextView vpnHeading = new TextView(this);
        vpnHeading.setText("STATUS VPN");
        vpnHeading.setTextSize(11);
        vpnHeading.setTypeface(null, Typeface.BOLD);
        vpnHeading.setTextColor(secondaryTextColor);
        vpnHeading.setGravity(Gravity.CENTER);
        vpnHeading.setPadding(0, 0, 0, dp(8));
        panel.addView(vpnHeading, matchWidth());

        vpnButton = new Button(this);
        vpnButton.setTextSize(14);
        vpnButton.setMinHeight(dp(52));
        vpnButton.setPadding(dp(12), dp(8), dp(12), dp(8));
        vpnButton.setAllCaps(false);
        panel.addView(vpnButton, matchWidth());

        statusText = new TextView(this);
        statusText.setTextSize(12);
        statusText.setTextColor(secondaryTextColor);
        statusText.setGravity(Gravity.CENTER);
        statusText.setPadding(dp(8), dp(7), dp(8), dp(2));
        panel.addView(statusText, matchWidth());

        LinearLayout metricsRow = new LinearLayout(this);
        metricsRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams metricsRowParams = matchWidth();
        metricsRowParams.topMargin = dp(12);

        totalText = addDnsMetricCard(metricsRow, "TOTAL DNS", 0);
        forwardedText = addDnsMetricCard(metricsRow, "DITERUSKAN", 1);
        blockedText = addDnsMetricCard(metricsRow, "DIBLOKIR", 2);
        panel.addView(metricsRow, metricsRowParams);

        View divider = new View(this);
        divider.setBackgroundColor(secondaryTextColor);
        LinearLayout.LayoutParams dividerParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        dividerParams.topMargin = dp(13);
        dividerParams.bottomMargin = dp(9);
        panel.addView(divider, dividerParams);

        TextView activityHeading = new TextView(this);
        activityHeading.setText("AKTIVITAS DNS TERAKHIR");
        activityHeading.setTextSize(11);
        activityHeading.setTypeface(null, Typeface.BOLD);
        activityHeading.setTextColor(secondaryTextColor);
        activityHeading.setGravity(Gravity.CENTER);
        panel.addView(activityHeading, matchWidth());

        activityText = new TextView(this);
        activityText.setTextSize(12);
        activityText.setTextColor(textColor);
        activityText.setGravity(Gravity.CENTER);
        activityText.setPadding(0, dp(7), 0, dp(2));
        panel.addView(activityText, matchWidth());

        LinearLayout.LayoutParams panelParams = matchWidth();
        panelParams.bottomMargin = dp(2);
        root.addView(panel, panelParams);
    }

    private TextView addDnsMetricCard(
            LinearLayout parent,
            String label,
            int position) {

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER);
        card.setPadding(dp(4), dp(10), dp(4), dp(10));
        card.setBackground(createInnerBackground());

        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(
                0, dp(76), 1f);
        if (position > 0) {
            cardParams.leftMargin = dp(7);
        }
        parent.addView(card, cardParams);

        TextView heading = new TextView(this);
        heading.setText(label);
        heading.setTextSize(9);
        heading.setTypeface(null, Typeface.BOLD);
        heading.setTextColor(secondaryTextColor);
        heading.setGravity(Gravity.CENTER);
        card.addView(heading, matchWidth());

        TextView value = new TextView(this);
        value.setText("0");
        value.setTextSize(21);
        value.setTypeface(null, Typeface.BOLD);
        value.setTextColor(textColor);
        value.setGravity(Gravity.CENTER);
        card.addView(value, matchWidth());
        return value;
    }

    private void toggleVpn() {

        if (DnsVpnService.STATUS_ACTIVE.equals(lastVpnStatus)) {

            lastVpnStatus = DnsVpnService.STATUS_STOPPING;

            lastStatusMessage =
                    "Permintaan penghentian VPN dikirim.";

            statusText.setText(lastStatusMessage);
            applyVpnButtonState();

            vpnController.stopVpn();

        } else if (
                DnsVpnService.STATUS_STARTING.equals(lastVpnStatus)
                || DnsVpnService.STATUS_STOPPING.equals(lastVpnStatus)
        ) {

            return;

        } else {

            vpnController.prepareVpn(this);
        }
    }

    // ==========================================
    // FILTER PANEL
    // ==========================================

    private void buildFilterPanel() {

        TextView heading = new TextView(this);
        heading.setText("Pengelola filter");
        heading.setTextSize(22);
        heading.setTypeface(null, Typeface.BOLD);
        heading.setTextColor(textColor);
        root.addView(heading, matchWidth());

        TextView description = new TextView(this);
        description.setText("Atur kategori dan daftar domain yang diblokir.");
        description.setTextSize(12);
        description.setTextColor(secondaryTextColor);
        description.setPadding(0, dp(4), 0, dp(10));
        root.addView(description, matchWidth());

        updateFilterButton = new Button(this);
        updateFilterButton.setText("Update filter");
        updateFilterButton.setAllCaps(false);
        updateFilterButton.setTextColor(textColor);
        updateFilterButton.setMinHeight(dp(50));
        updateFilterButton.setBackground(createPanelBackground());
        updateFilterButton.setOnClickListener(v -> startFilterDownload());
        root.addView(updateFilterButton, matchWidth());

        filterStatusText = new TextView(this);
        filterStatusText.setTextSize(11);
        filterStatusText.setTextColor(secondaryTextColor);
        filterStatusText.setPadding(dp(2), dp(6), dp(2), dp(8));
        root.addView(filterStatusText, matchWidth());

        filterContainer = new LinearLayout(this);
        filterContainer.setOrientation(LinearLayout.VERTICAL);
        filterContainer.setPadding(0, dp(6), 0, dp(5));
        root.addView(filterContainer, matchWidth());
    }

    private void startFilterDownload() {

        if (!categoriesLoaded
                || downloading
                || blocklistDownloader == null
                || activityDestroyed) {
            return;
        }

        downloading = true;

        lastFilterMessage =
                "Mengunduh enam database BubuDNS dari GitHub...";

        applyDownloadButtonState();
        refreshFilterStatus();

        blocklistDownloader.download(
                (success, message, count) -> {

                    /*
                     * PENTING:
                     * Reload harus dikirim setelah database berhasil
                     * ditulis, meskipun Activity sudah dihancurkan.
                     */
                    if (success) {
                        reloadServiceBlocklist();
                    }

                    /*
                     * Bagian UI hanya boleh disentuh jika Activity
                     * masih hidup.
                     */
                    if (activityDestroyed
                            || isFinishing()
                            || isDestroyed()) {
                        return;
                    }

                    downloading = false;

                    if (success) {

                        filterManager.refreshCategories();

                        lastFilterMessage =
                                "Enam database berhasil diperbarui: "
                                + count
                                + " entri kategori.";

                    } else {

                        lastFilterMessage =
                                message == null
                                        ? "Unduhan filter gagal."
                                        : message;
                    }

                    refreshFilterPanel();
                    refreshFilterStatus();
                    applyDownloadButtonState();

                    showMessage(lastFilterMessage);
                }
        );
    }

    private void reloadServiceBlocklist() {

        Context appContext = getApplicationContext();

        Intent intent = new Intent(
                appContext,
                DnsVpnService.class
        );

        intent.setAction(
                DnsVpnService.ACTION_RELOAD_BLOCKLIST
        );

        try {

            /*
             * Jangan bergantung pada lastVpnStatus.
             * Service sendiri yang memeriksa kondisi VPN.
             */
            appContext.startService(intent);

        } catch (RuntimeException e) {

            /*
             * Jangan mengakses tampilan Activity yang sudah mati.
             */
            if (!activityDestroyed
                    && !isFinishing()
                    && !isDestroyed()) {

                lastFilterMessage +=
                        "\nPermintaan reload gagal: "
                                + safeMessage(e);
            }
        }
    }

    private void applyDownloadButtonState() {

        if (updateFilterButton == null) {
            return;
        }

        updateFilterButton.setEnabled(categoriesLoaded && !downloading);

        if (!categoriesLoaded) {

            updateFilterButton.setText(
                    categoryLoadFailed
                            ? "GAGAL MEMUAT KATEGORI"
                            : "MEMUAT KATEGORI..."
            );

        } else if (downloading) {

            updateFilterButton.setText("MENGUNDUH FILTER...");

        } else {

            updateFilterButton.setText("UPDATE FILTER");
        }
    }

    private void refreshFilterStatus() {

        if (filterStatusText != null) {
            filterStatusText.setText(lastFilterMessage);
        }
    }

    private void refreshDnsPanel() {

        if (totalText == null) {
            return;
        }

        totalText.setText(String.valueOf(totalDns));

        forwardedText.setText(String.valueOf(forwardedDns));
        blockedText.setText(String.valueOf(blockedDns));

        activityText.setText(lastActivity);
    }

    private void refreshFilterPanel() {

        if (filterContainer == null) {
            return;
        }

        filterContainer.removeAllViews();

        if (!categoriesLoaded) {
            TextView loading = new TextView(this);
            loading.setText(categoryLoadFailed
                    ? "Database kategori gagal dimuat. Periksa kembali aplikasi."
                    : "Memuat database kategori...");
            loading.setTextSize(12);
            loading.setTextColor(secondaryTextColor);
            filterContainer.addView(loading);
            return;
        }

        if (filterManager == null || blocklistManager == null) {
            return;
        }

        for (String category : blocklistManager.getCategories()) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(12), dp(9), dp(10), dp(9));
            row.setBackground(createPanelBackground());
            LinearLayout.LayoutParams rowParams = matchWidth();
            rowParams.bottomMargin = dp(8);
            filterContainer.addView(row, rowParams);

            LinearLayout information = new LinearLayout(this);
            information.setOrientation(LinearLayout.VERTICAL);
            information.setClickable(true);
            information.setFocusable(true);

            TextView name = new TextView(this);
            name.setText(formatCategory(category));
            name.setTextSize(15);
            name.setTypeface(null, Typeface.BOLD);
            name.setTextColor(textColor);

            TextView count = new TextView(this);
            count.setText(blocklistManager.getDomainCount(category) + " domain  ·  Lihat daftar ›");
            count.setTextSize(11);
            count.setTextColor(secondaryTextColor);
            information.addView(name);
            information.addView(count);
            information.setOnClickListener(v -> buildCategoryDetailInterface(category));

            Button addButton = new Button(this);
            addButton.setText("+");
            addButton.setTextSize(18);
            addButton.setTextColor(textColor);
            addButton.setMinWidth(dp(44));
            addButton.setMinHeight(dp(44));
            addButton.setBackground(createPanelBackground());
            addButton.setOnClickListener(v -> showAddDomainDialog(category));

            Switch toggle = new Switch(this);
            toggle.setChecked(filterManager.isCategoryEnabled(category));
            toggle.setOnCheckedChangeListener((button, checked) -> {
                filterManager.setCategoryEnabled(category, checked);
                reloadServiceBlocklist();
            });

            row.addView(information, new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1));
            row.addView(addButton);
            row.addView(toggle);
        }
    }

    private void buildCategoryDetailInterface(String category) {

        selectedCategory = category;
        showingFilter = true;
        applyThemeColors();

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(18), dp(16), dp(18), dp(20));
        page.setBackgroundColor(backgroundColor);

        TextView back = new TextView(this);
        back.setText("‹   Pengelola filter");
        back.setTextSize(15);
        back.setTextColor(textColor);
        back.setPadding(0, dp(6), 0, dp(16));
        back.setOnClickListener(v -> buildFilterInterface());
        page.addView(back, matchWidth());

        TextView heading = new TextView(this);
        heading.setText(formatCategory(category));
        heading.setTextSize(22);
        heading.setTypeface(null, Typeface.BOLD);
        heading.setTextColor(textColor);
        page.addView(heading, matchWidth());

        TextView description = new TextView(this);
        description.setText("Domain dalam kategori ini akan diblokir saat filter aktif.");
        description.setTextSize(12);
        description.setTextColor(secondaryTextColor);
        description.setPadding(0, dp(4), 0, dp(12));
        page.addView(description, matchWidth());

        Button add = new Button(this);
        add.setText("+ Tambah domain");
        add.setAllCaps(false);
        add.setTextColor(textColor);
        add.setMinHeight(dp(48));
        add.setBackground(createPanelBackground());
        add.setOnClickListener(v -> showAddDomainDialog(category));
        page.addView(add, matchWidth());

        ScrollView scroll = new ScrollView(this);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(0, dp(10), 0, 0);

        java.util.List<String> domains = blocklistManager.getDomains(category);
        if (domains.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("Belum ada domain dalam kategori ini.");
            empty.setTextColor(secondaryTextColor);
            empty.setTextSize(13);
            empty.setPadding(0, dp(14), 0, dp(14));
            list.addView(empty);
        } else {
            for (String domain : domains) {
                TextView item = new TextView(this);
                item.setText(domain + "    ×");
                item.setTextSize(13);
                item.setTextColor(textColor);
                item.setPadding(dp(10), dp(12), dp(10), dp(12));
                item.setBackground(createPanelBackground());
                LinearLayout.LayoutParams itemParams = matchWidth();
                itemParams.bottomMargin = dp(6);
                list.addView(item, itemParams);
                item.setOnClickListener(v -> new AlertDialog.Builder(this)
                        .setTitle("Hapus domain?")
                        .setMessage(domain + " akan dihapus dari kategori " + formatCategory(category) + ".")
                        .setNegativeButton("Batal", null)
                        .setPositiveButton("Hapus", (dialog, which) -> {
                            if (blocklistManager.removeDomain(category, domain)) {
                                reloadServiceBlocklist();
                                buildCategoryDetailInterface(category);
                                showMessage("Domain berhasil dihapus.");
                            } else {
                                showMessage("Domain gagal dihapus.");
                            }
                        }).show());
            }
        }

        scroll.addView(list);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        scrollParams.topMargin = dp(8);
        page.addView(scroll, scrollParams);
        setContentView(page);
    }

    private void showAddDomainDialog(String category) {

        EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setHint("Contoh: example.com");

        new AlertDialog.Builder(this)
                .setTitle("Tambah domain · " + formatCategory(category))
                .setMessage("Masukkan nama domain yang ingin diblokir.")
                .setView(input)
                .setNegativeButton("Batal", null)
                .setPositiveButton("Tambah", (dialog, which) -> {
                    String domain = input.getText().toString().trim();
                    if (domain.isEmpty()) {
                        showMessage("Nama domain belum diisi.");
                        return;
                    }
                    if (blocklistManager.addDomain(category, domain)) {
                        reloadServiceBlocklist();
                        if (selectedCategory != null) {
                            buildCategoryDetailInterface(category);
                        } else {
                            refreshFilterPanel();
                        }
                        showMessage("Domain berhasil ditambahkan.");
                    } else {
                        showMessage("Domain tidak valid atau gagal disimpan.");
                    }
                })
                .show();
    }

    // ==========================================
    // THEME
    // ==========================================

    private void toggleTheme() {

        darkMode = !darkMode;

        getSharedPreferences(PREF_NAME, MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_DARK_MODE, darkMode)
                .apply();

        buildInterface();
    }

    private void applyThemeColors() {

        if (darkMode) {

            backgroundColor = Color.rgb(22, 25, 32);
            panelColor = Color.rgb(37, 42, 52);
            textColor = Color.rgb(240, 242, 247);
            secondaryTextColor = Color.rgb(165, 174, 188);

        } else {

            backgroundColor = Color.rgb(246, 247, 250);
            panelColor = Color.WHITE;
            textColor = Color.rgb(30, 35, 45);
            secondaryTextColor = Color.rgb(100, 110, 125);
        }
    }

    private GradientDrawable createPanelBackground() {

        GradientDrawable drawable = new GradientDrawable();

        drawable.setColor(panelColor);
        drawable.setCornerRadius(dp(18));

        return drawable;
    }

    private GradientDrawable createInnerBackground() {

        GradientDrawable drawable = new GradientDrawable();

        drawable.setColor(
                darkMode
                        ? Color.rgb(28, 33, 42)
                        : Color.rgb(237, 240, 245)
        );

        drawable.setCornerRadius(dp(14));

        return drawable;
    }

    // ==========================================
    // UTILITIES
    // ==========================================

    private String formatCategory(String category) {

        if (category == null || category.isEmpty()) {
            return category;
        }

        return category.substring(0, 1)
                .toUpperCase(Locale.ROOT)
                + category.substring(1);
    }

    private void showMessage(String message) {

        if (!activityStarted
                || activityDestroyed
                || isFinishing()
                || isDestroyed()) {
            return;
        }

        new AlertDialog.Builder(this)
                .setMessage(message)
                .setPositiveButton("OK", null)
                .show();
    }

    private LinearLayout.LayoutParams matchWidth() {

        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
    }

    private int dp(int value) {

        return (int) (
                value * getResources()
                        .getDisplayMetrics()
                        .density + 0.5f
        );
    }

    // ==========================================
    // VPN CONTROLLER CALLBACKS
    // ==========================================

    @Override
    public void onVpnPermissionRequired(Intent permissionIntent) {

        if (permissionIntent == null) {
            onError("Permintaan izin VPN tidak tersedia.");
            return;
        }

        startActivityForResult(
                permissionIntent,
                REQUEST_VPN_PERMISSION
        );
    }

    @Override
    public void onVpnStartRequested() {

        lastVpnStatus = DnsVpnService.STATUS_STARTING;

        lastStatusMessage =
                "Permintaan memulai VPN dikirim.";

        if (statusText != null) {
            statusText.setText(lastStatusMessage);
        }

        applyVpnButtonState();
    }

    @Override
    public void onVpnStopRequested() {

        lastVpnStatus = DnsVpnService.STATUS_STOPPING;

        lastStatusMessage =
                "Permintaan menghentikan VPN dikirim.";

        if (statusText != null) {
            statusText.setText(lastStatusMessage);
        }

        applyVpnButtonState();
    }

    @Override
    public void onError(String message) {

        lastVpnStatus = DnsVpnService.STATUS_ERROR;

        lastStatusMessage = message == null
                ? "Terjadi kesalahan pada layanan VPN."
                : message;

        if (statusText != null) {
            statusText.setText(lastStatusMessage);
        }

        applyVpnButtonState();

        showMessage(lastStatusMessage);
    }

    @Override
    protected void onActivityResult(
            int requestCode,
            int resultCode,
            Intent data) {

        super.onActivityResult(
                requestCode,
                resultCode,
                data
        );

        if (requestCode == REQUEST_VPN_PERMISSION) {

            vpnController.onPermissionResult(
                    resultCode == RESULT_OK
            );

            if (resultCode != RESULT_OK) {

                lastVpnStatus = DnsVpnService.STATUS_STOPPED;

                lastStatusMessage =
                        "Izin VPN tidak diberikan.";

                if (statusText != null) {
                    statusText.setText(lastStatusMessage);
                }

                applyVpnButtonState();
            }
        }
    }

    private void updateInterface() {

        if (statusText != null) {
            statusText.setText(lastStatusMessage);
        }

        refreshFilterPanel();
        refreshFilterStatus();
        refreshDnsPanel();
        refreshStoragePermissionStatus();
        applyVpnButtonState();
        applyDownloadButtonState();
    }

    private static String safeMessage(RuntimeException e) {

        String message = e.getMessage();

        if (message == null
                || message.trim().isEmpty()) {

            return e.getClass().getSimpleName();
        }

        return message;
    }

    @Override
    protected void onDestroy() {

        activityDestroyed = true;
        activityStarted = false;

        unregisterVpnStatusReceiver();

        if (blocklistDownloader != null) {
            blocklistDownloader.shutdown();
        }

        if (categoryExecutor != null) {
            categoryExecutor.shutdownNow();
        }

        super.onDestroy();
    }
}
