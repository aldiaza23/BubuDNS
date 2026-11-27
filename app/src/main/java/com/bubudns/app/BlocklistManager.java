package com.bubudns.app;

import android.content.Context;
import android.util.AtomicFile;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.regex.Pattern;

/**
 * BubuDNS Blocklist Manager
 *
 * Mengelola daftar domain berdasarkan kategori.
 * Penyimpanan menggunakan AtomicFile.
 */
public final class BlocklistManager {

    public interface Listener {
        void onBlocklistChanged(
                String category,
                int domainCount
        );
    }

    private static final String DIRECTORY_NAME =
            "blocklists";

    /*
     * Sinkronisasi lintas instance untuk operasi migrasi Activity
     * dan pemuatan database oleh VPN Service.
     */
    private static final Object STORAGE_LOCK = new Object();

    static Object storageLock() {
        return STORAGE_LOCK;
    }

    private static final String FILE_SUFFIX =
            ".txt";

    private static final Pattern VALID_LABEL =
            Pattern.compile(
                    "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
            );

    private static final Pattern VALID_CATEGORY =
            Pattern.compile(
                    "[a-zA-Z0-9_-]{1,40}"
            );

    private final File directory;

    private volatile ConcurrentMap<String, Set<String>> blocklists =
            new ConcurrentHashMap<>();

    private volatile Listener listener;

    public BlocklistManager(Context context) {

        if (context == null) {
            throw new IllegalArgumentException(
                    "Context tidak boleh null"
            );
        }

        Context appContext =
                context.getApplicationContext();

        if (appContext == null) {
            appContext = context;
        }

        directory = new File(
                appContext.getFilesDir(),
                DIRECTORY_NAME
        );

        if (!directory.exists()
                && !directory.mkdirs()) {

            throw new IllegalStateException(
                    "Tidak dapat membuat direktori blocklist"
            );
        }

        if (!directory.isDirectory()) {
            throw new IllegalStateException(
                    "Lokasi blocklist bukan direktori"
            );
        }
    }

    public void setListener(Listener listener) {
        this.listener = listener;
    }

    /**
     * Membuat kategori baru tanpa menimpa
     * kategori yang sudah ada.
     */
    public synchronized boolean createCategory(
            String category) {

        if (!isValidCategory(category)) {
            return false;
        }

        if (blocklists.containsKey(category)) {
            return false;
        }

        File file = getCategoryFile(category);

        if (file.exists()) {
            return false;
        }

        Set<String> empty =
                Collections.emptySet();

        if (!writeCategory(category, empty)) {
            return false;
        }

        blocklists.put(
                category,
                ConcurrentHashMap.newKeySet()
        );

        notifyChanged(category, 0);

        return true;
    }

    /**
     * Memuat seluruh kategori secara transaksional.
     * Cache lama dipertahankan jika terjadi kegagalan.
     */
    public synchronized boolean loadAll(
            List<String> categories) {

        if (categories == null) {
            return false;
        }

        ConcurrentMap<String, Set<String>> loadedLists =
                new ConcurrentHashMap<>();

        for (String category : categories) {

            if (!isValidCategory(category)) {
                return false;
            }

            Set<String> loaded =
                    readCategory(category);

            if (loaded == null) {
                return false;
            }

            loadedLists.put(category, loaded);
        }

        // Pergantian cache atomik setelah seluruh kategori berhasil dibaca.
        // Pembaca DNS tetap menggunakan cache lama sampai cache baru siap.
        blocklists = loadedLists;

        return true;
    }

    /**
     * Memuat satu kategori dari penyimpanan.
     */
    public synchronized boolean loadCategory(
            String category) {

        if (!isValidCategory(category)) {
            return false;
        }

        Set<String> loaded =
                readCategory(category);

        if (loaded == null) {
            return false;
        }

        blocklists.put(category, loaded);

        notifyChanged(
                category,
                loaded.size()
        );

        return true;
    }

    /**
     * Menggabungkan domain baru dengan data lama.
     * Duplikat otomatis dihilangkan.
     * Data lama tidak dihapus.
     */
    public synchronized boolean mergeCategory(
            String category,
            Set<String> additions) {

        if (!isValidCategory(category)
                || additions == null) {

            return false;
        }

        // Baca data lama langsung dari penyimpanan.
        Set<String> merged =
                readCategory(category);

        if (merged == null) {
            return false;
        }

        // Normalisasi domain tambahan.
        for (String entry : additions) {

            String normalized =
                    normalizeDomain(entry);

            if (normalized != null) {
                merged.add(normalized);
            }
        }

        // Jangan mengganti kategori dengan hasil kosong.
        if (merged.isEmpty()) {
            return false;
        }

        // Simpan secara atomik.
        if (!writeCategory(category, merged)) {
            return false;
        }

        // Perbarui cache setelah penyimpanan berhasil.
        blocklists.put(category, merged);

        notifyChanged(
                category,
                merged.size()
        );

        return true;
    }

    /**
     * Mengganti seluruh isi kategori.
     */
    public synchronized boolean replaceCategory(
            String category,
            List<String> entries) {

        if (!isValidCategory(category)
                || entries == null) {

            return false;
        }

        Set<String> normalized = new HashSet<>();

        for (String entry : entries) {
            normalized.addAll(
                    parseEntries(entry)
            );
        }

        if (!writeCategory(category, normalized)) {
            return false;
        }

        blocklists.put(category, normalized);

        notifyChanged(
                category,
                normalized.size()
        );

        return true;
    }

    /**
     * Menambahkan domain ke kategori.
     */
    public synchronized boolean addDomain(
            String category,
            String entry) {

        if (!isValidCategory(category)) {
            return false;
        }

        Set<String> parsed =
                parseEntries(entry);

        if (parsed.isEmpty()) {
            return false;
        }

        Set<String> updated = new HashSet<>(
                blocklists.getOrDefault(
                        category,
                        Collections.emptySet()
                )
        );

        if (!updated.addAll(parsed)) {
            return true;
        }

        if (!writeCategory(category, updated)) {
            return false;
        }

        blocklists.put(category, updated);

        notifyChanged(
                category,
                updated.size()
        );

        return true;
    }

    /**
     * Menghapus domain dari kategori.
     */
    public synchronized boolean removeDomain(
            String category,
            String entry) {

        if (!isValidCategory(category)) {
            return false;
        }

        String domain = normalizeDomain(entry);

        if (domain == null) {
            return false;
        }

        Set<String> updated = new HashSet<>(
                blocklists.getOrDefault(
                        category,
                        Collections.emptySet()
                )
        );

        if (!updated.remove(domain)) {
            return true;
        }

        if (!writeCategory(category, updated)) {
            return false;
        }

        blocklists.put(category, updated);

        notifyChanged(
                category,
                updated.size()
        );

        return true;
    }

    /**
     * Pemeriksaan global seluruh kategori.
     */
    public boolean isBlocked(String query) {

        String domain = normalizeDomain(query);

        if (domain == null) {
            return false;
        }

        for (String category : getCategories()) {

            if (isBlocked(category, domain)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Pemeriksaan kategori tertentu.
     *
     * Mendukung exact matching dan parent-domain.
     */
    public boolean isBlocked(
            String category,
            String query) {

        if (!isValidCategory(category)) {
            return false;
        }

        String domain = normalizeDomain(query);

        if (domain == null) {
            return false;
        }

        Set<String> list =
                blocklists.get(category);

        if (list == null) {
            return false;
        }

        String current = domain;

        while (true) {

            if (list.contains(current)) {
                return true;
            }

            int dot = current.indexOf('.');

            if (dot < 0) {
                break;
            }

            current = current.substring(dot + 1);
        }

        return false;
    }

    public int getDomainCount(String category) {

        if (!isValidCategory(category)) {
            return 0;
        }

        Set<String> list =
                blocklists.get(category);

        return list == null ? 0 : list.size();
    }

    /**
     * Menghitung domain unik dari seluruh kategori.
     */
    public int getTotalDomainCount() {

        Set<String> unique = new HashSet<>();

        for (Set<String> list : blocklists.values()) {
            unique.addAll(list);
        }

        return unique.size();
    }

    /**
     * Mengambil daftar kategori dalam cache aktif.
     */
    public List<String> getCategories() {

        List<String> result =
                new ArrayList<>(blocklists.keySet());

        Collections.sort(result);

        return result;
    }

    /**
     * Mengambil salinan daftar domain suatu kategori
     * untuk ditampilkan oleh antarmuka.
     */
    public synchronized List<String> getDomains(String category) {

        if (!isValidCategory(category)) {
            return Collections.emptyList();
        }

        Set<String> domains = blocklists.get(category);

        if (domains == null || domains.isEmpty()) {
            return Collections.emptyList();
        }

        List<String> result = new ArrayList<>(domains);
        Collections.sort(result);

        return result;
    }

    /**
     * Mengosongkan isi kategori tanpa menghapus
     * kategori dari penyimpanan.
     */
    public synchronized boolean clearCategory(
            String category) {

        if (!isValidCategory(category)) {
            return false;
        }

        if (!writeCategory(
                category,
                Collections.emptySet())) {

            return false;
        }

        blocklists.put(
                category,
                ConcurrentHashMap.newKeySet()
        );

        notifyChanged(category, 0);

        return true;
    }

    /**
     * Membaca kategori menggunakan AtomicFile.
     */
    private Set<String> readCategory(
            String category) {

        AtomicFile atomicFile =
                new AtomicFile(
                        getCategoryFile(category)
                );

        Set<String> result =
                new HashSet<>();

        try (FileInputStream input =
                     atomicFile.openRead();

             BufferedReader reader =
                     new BufferedReader(
                             new InputStreamReader(
                                     input,
                                     StandardCharsets.UTF_8
                             )
                     )) {

            String line;

            while ((line = reader.readLine()) != null) {
                result.addAll(
                        parseEntries(line)
                );
            }

            return result;

        } catch (FileNotFoundException e) {

            // File kategori belum tersedia.
            return result;

        } catch (IOException | RuntimeException e) {

            return null;
        }
    }

    /**
     * Menulis kategori secara atomik.
     */
    private boolean writeCategory(
            String category,
            Set<String> domains) {

        if (!isValidCategory(category)
                || domains == null) {

            return false;
        }

        if (!directory.exists()
                && !directory.mkdirs()) {

            return false;
        }

        if (!directory.isDirectory()) {
            return false;
        }

        AtomicFile atomicFile =
                new AtomicFile(
                        getCategoryFile(category)
                );

        FileOutputStream output = null;

        try {

            Set<String> sanitized =
                    new HashSet<>();

            for (String domain : domains) {

                String normalized =
                        normalizeDomain(domain);

                if (normalized != null) {
                    sanitized.add(normalized);
                }
            }

            List<String> sorted =
                    new ArrayList<>(sanitized);

            Collections.sort(sorted);

            output = atomicFile.startWrite();

            BufferedWriter writer =
                    new BufferedWriter(
                            new OutputStreamWriter(
                                    output,
                                    StandardCharsets.UTF_8
                            )
                    );

            for (String domain : sorted) {
                writer.write(domain);
                writer.newLine();
            }

            writer.flush();

            atomicFile.finishWrite(output);
            output = null;

            return true;

        } catch (IOException | RuntimeException e) {

            if (output != null) {
                atomicFile.failWrite(output);
                output = null;
            }

            return false;
        }
    }

    private File getCategoryFile(String category) {

        return new File(
                directory,
                category + FILE_SUFFIX
        );
    }

    /**
     * Mengubah satu baris blocklist menjadi domain.
     *
     * Mendukung:
     * - Domain biasa
     * - Format hosts
     * - Format Adblock dasar
     * - Wildcard dasar
     */
    private static Set<String> parseEntries(
            String raw) {

        Set<String> result = new HashSet<>();

        if (raw == null) {
            return result;
        }

        String line = raw.trim();

        if (line.isEmpty()
                || line.startsWith("#")
                || line.startsWith("!")) {

            return result;
        }

        String[] fields = line.split("\\s+");

        if (fields.length == 0) {
            return result;
        }

        /*
         * Format hosts.
         */
        if (isLocalAddress(fields[0])) {

            for (int i = 1; i < fields.length; i++) {

                if (fields[i].startsWith("#")) {
                    break;
                }

                String domain =
                        normalizeDomain(fields[i]);

                if (domain != null) {
                    result.add(domain);
                }
            }

            return result;
        }

        String candidate = fields[0];

        /*
         * Format Adblock dasar.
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

        /*
         * Wildcard dasar.
         */
        if (candidate.startsWith("*.")) {
            candidate = candidate.substring(2);
        }

        String domain =
                normalizeDomain(candidate);

        if (domain != null) {
            result.add(domain);
        }

        return result;
    }

    private static boolean isLocalAddress(
            String value) {

        return "0.0.0.0".equals(value)
                || "127.0.0.1".equals(value)
                || "::1".equals(value)
                || "0:0:0:0:0:0:0:1"
                        .equalsIgnoreCase(value);
    }

    /**
     * Normalisasi dan validasi domain ASCII.
     */
    private static String normalizeDomain(
            String input) {

        if (input == null) {
            return null;
        }

        String domain = input.trim()
                .toLowerCase(Locale.ROOT);

        if (domain.isEmpty()) {
            return null;
        }

        if (domain.startsWith("http://")
                || domain.startsWith("https://")) {

            return null;
        }

        if (domain.contains("/")
                || domain.contains(":")
                || domain.contains("@")
                || domain.contains("?")
                || domain.contains("#")
                || domain.contains("*")) {

            return null;
        }

        // Izinkan satu titik penutup FQDN.
        if (domain.endsWith(".")) {
            domain = domain.substring(
                    0,
                    domain.length() - 1
            );
        }

        // Tolak titik penutup berulang.
        if (domain.endsWith(".")
                || domain.length() < 1
                || domain.length() > 253) {

            return null;
        }

        String[] labels =
                domain.split("\\.", -1);

        if (labels.length < 2) {
            return null;
        }

        for (String label : labels) {

            if (label.isEmpty()
                    || label.length() > 63
                    || !VALID_LABEL.matcher(label).matches()) {

                return null;
            }
        }

        return domain;
    }

    private static boolean isValidCategory(
            String category) {

        return category != null
                && VALID_CATEGORY.matcher(category).matches();
    }

    /**
     * Memberi notifikasi perubahan.
     */
    private void notifyChanged(
            String category,
            int count) {

        Listener current = listener;

        if (current == null) {
            return;
        }

        try {
            current.onBlocklistChanged(
                    category,
                    count
            );

        } catch (RuntimeException ignored) {
            // Callback eksternal gagal.
        }
    }
}
