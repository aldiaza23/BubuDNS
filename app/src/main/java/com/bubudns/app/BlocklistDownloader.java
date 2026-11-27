package com.bubudns.app;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public final class BlocklistDownloader {

    public interface Callback {
        void onComplete(boolean success, String message, int count);
    }

    private static final int CONNECT_TIMEOUT = 15000;
    private static final int READ_TIMEOUT = 45000;
    private static final int MAX_DOWNLOAD_SIZE = 50 * 1024 * 1024;

    private static final String USER_AGENT = "BubuDNS/2.0";

    /*
     * Format:
     * [nama kategori internal, URL sumber GitHub]
     */
    private static final String[][] SOURCES = {
        {
            "iklan",
            "https://raw.githubusercontent.com/aldiaza23/Dns/main/ads.txt"
        },
        {
            "pelacak",
            "https://raw.githubusercontent.com/aldiaza23/Dns/main/tracker.txt"
        },
        {
            "telemetri",
            "https://raw.githubusercontent.com/aldiaza23/Dns/main/telemetry.txt"
        },
        {
            "phishing",
            "https://raw.githubusercontent.com/aldiaza23/Dns/main/phishing.txt"
        },
        {
            "malware",
            "https://raw.githubusercontent.com/aldiaza23/Dns/main/malware.txt"
        },
        {
            "penipuan",
            "https://raw.githubusercontent.com/aldiaza23/Dns/main/scam.txt"
        }
    };

    private final BlocklistManager blocklistManager;

    private final ExecutorService executor =
            Executors.newSingleThreadExecutor();

    private final Handler mainHandler =
            new Handler(Looper.getMainLooper());

    private final AtomicBoolean downloading =
            new AtomicBoolean(false);

    public BlocklistDownloader(
            Context context,
            BlocklistManager blocklistManager
    ) {
        if (context == null || blocklistManager == null) {
            throw new IllegalArgumentException(
                    "Context dan BlocklistManager tidak boleh null"
            );
        }

        this.blocklistManager = blocklistManager;
    }

    public boolean isDownloading() {
        return downloading.get();
    }

    public void download(final Callback callback) {

        if (!downloading.compareAndSet(false, true)) {
            notifyCallback(
                    callback,
                    false,
                    "Pembaruan sedang berjalan.",
                    0
            );
            return;
        }

        executor.execute(new Runnable() {
            @Override
            public void run() {

                boolean success = false;
                String message = "";
                int totalCount = 0;

                try {
                    Set<String>[] downloadedData =
                            new Set[SOURCES.length];

                    /*
                     * Tahap 1:
                     * Unduh dan validasi seluruh database.
                     * Database lokal belum diubah.
                     */
                    for (int i = 0; i < SOURCES.length; i++) {

                        String category = SOURCES[i][0];
                        String sourceUrl = SOURCES[i][1];

                        Set<String> domains =
                                downloadDomains(sourceUrl);

                        if (domains.isEmpty()) {
                            throw new IOException(
                                    "Database " + category + " kosong."
                            );
                        }

                        downloadedData[i] = domains;
                        totalCount += domains.size();
                    }

                    /*
                     * Tahap 2:
                     * Gabungkan hasil ke kategori internal.
                     */
                    for (int i = 0; i < SOURCES.length; i++) {

                        String category = SOURCES[i][0];

                        boolean merged =
                                blocklistManager.mergeCategory(
                                        category,
                                        downloadedData[i]
                                );

                        if (!merged) {
                            throw new IOException(
                                    "Gagal menyimpan kategori "
                                    + category
                            );
                        }
                    }

                    success = true;

                    message =
                            "Enam database berhasil diperbarui. "
                            + "Total entri kategori: "
                            + totalCount;

                } catch (Exception e) {

                    message =
                            "Pembaruan gagal: "
                            + getErrorMessage(e);
                }

                downloading.set(false);

                notifyCallback(
                        callback,
                        success,
                        message,
                        totalCount
                );
            }
        });
    }

    private Set<String> downloadDomains(String sourceUrl)
            throws IOException {

        HttpURLConnection connection = null;
        Set<String> domains = new HashSet<>();

        try {
            connection =
                    (HttpURLConnection)
                    new URL(sourceUrl).openConnection();

            connection.setRequestMethod("GET");
            connection.setConnectTimeout(CONNECT_TIMEOUT);
            connection.setReadTimeout(READ_TIMEOUT);
            connection.setInstanceFollowRedirects(true);

            connection.setRequestProperty(
                    "User-Agent",
                    USER_AGENT
            );

            connection.setRequestProperty(
                    "Accept",
                    "text/plain"
            );

            int responseCode = connection.getResponseCode();

            if (responseCode != HttpURLConnection.HTTP_OK) {
                throw new IOException(
                        "HTTP " + responseCode
                );
            }

            String contentType = connection.getContentType();

            if (contentType != null
                    && contentType.toLowerCase(Locale.ROOT)
                    .contains("text/html")) {

                throw new IOException(
                        "Server mengirim HTML, bukan TXT."
                );
            }

            int contentLength = connection.getContentLength();

            if (contentLength > MAX_DOWNLOAD_SIZE) {
                throw new IOException(
                        "Ukuran file melebihi batas 50 MB."
                );
            }

            try (
                InputStream input = connection.getInputStream();

                BufferedReader reader =
                        new BufferedReader(
                                new InputStreamReader(
                                        input,
                                        StandardCharsets.UTF_8
                                )
                        )
            ) {

                String line;
                long downloadedBytes = 0;

                while ((line = reader.readLine()) != null) {

                    downloadedBytes +=
                            line.getBytes(StandardCharsets.UTF_8).length + 1;

                    if (downloadedBytes > MAX_DOWNLOAD_SIZE) {
                        throw new IOException(
                                "Unduhan melebihi batas 50 MB."
                        );
                    }

                    String domain = extractDomain(line);

                    if (domain != null) {
                        domains.add(domain);
                    }
                }
            }

            if (domains.isEmpty()) {
                throw new IOException(
                        "Tidak ditemukan domain valid."
                );
            }

            return domains;

        } finally {

            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private String extractDomain(String line) {

        if (line == null) {
            return null;
        }

        line = line.trim();

        if (line.isEmpty()
                || line.startsWith("#")
                || line.startsWith("!")) {
            return null;
        }

        String[] parts = line.split("\\s+");

        if (parts.length == 0) {
            return null;
        }

        String candidate;

        /*
         * Format hosts:
         * 0.0.0.0 example.com
         */
        if (parts.length >= 2 && isIpAddress(parts[0])) {
            candidate = parts[1];
        } else {
            candidate = parts[0];
        }

        candidate = candidate.trim().toLowerCase(Locale.ROOT);

        /*
         * Format Adblock:
         * ||example.com^
         * ||example.com^$third-party
         */
        if (candidate.startsWith("||")) {
            candidate = candidate.substring(2);

            int caret = candidate.indexOf('^');
            int options = candidate.indexOf('$');

            int end = -1;

            if (caret >= 0 && options >= 0) {
                end = Math.min(caret, options);
            } else if (caret >= 0) {
                end = caret;
            } else if (options >= 0) {
                end = options;
            }

            if (end >= 0) {
                candidate = candidate.substring(0, end);
            }
        }

        if (candidate.startsWith("*.")) {
            candidate = candidate.substring(2);
        }

        if (candidate.startsWith("www.")) {
            candidate = candidate.substring(4);
        }

        return isValidDomain(candidate) ? candidate : null;
    }

    private boolean isValidDomain(String domain) {

        if (domain == null
                || domain.length() < 4
                || domain.length() > 253) {
            return false;
        }

        if (domain.startsWith(".")
                || domain.endsWith(".")
                || domain.contains("..")
                || domain.contains(":")
                || domain.contains("/")
                || domain.contains("*")
                || domain.contains("_")) {
            return false;
        }

        String[] labels = domain.split("\\.");

        if (labels.length < 2) {
            return false;
        }

        for (String label : labels) {

            if (label.isEmpty() || label.length() > 63) {
                return false;
            }

            if (!label.matches(
                    "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
            )) {
                return false;
            }
        }

        return true;
    }

    private boolean isIpAddress(String value) {
        return value != null
                && value.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    private String getErrorMessage(Exception e) {

        String message = e.getMessage();

        if (message == null || message.trim().isEmpty()) {
            return e.getClass().getSimpleName();
        }

        return message;
    }

    private void notifyCallback(
            final Callback callback,
            final boolean success,
            final String message,
            final int count
    ) {

        if (callback == null) {
            return;
        }

        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                callback.onComplete(
                        success,
                        message,
                        count
                );
            }
        });
    }

    public void shutdown() {
        executor.shutdown();
    }
}
