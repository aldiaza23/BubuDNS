package com.bubudns.app;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * BubuDNS - Filter Manager
 *
 * Mengatur status aktif/nonaktif kategori filter.
 * Data domain dikelola oleh BlocklistManager.
 *
 * SharedPreferences menjadi sumber status utama
 * agar perubahan dapat dibaca antar-instance.
 */
public final class FilterManager {

    private static final String PREF_NAME =
            "bubudns_filter_settings";

    private static final String KEY_PREFIX =
            "filter_";

    private final SharedPreferences preferences;
    private final BlocklistManager blocklistManager;

    private final Map<String, Boolean> categoryStates =
            new HashMap<>();

    public FilterManager(
            Context context,
            BlocklistManager blocklistManager) {

        if (context == null) {
            throw new IllegalArgumentException(
                    "Context tidak boleh null"
            );
        }

        if (blocklistManager == null) {
            throw new IllegalArgumentException(
                    "BlocklistManager tidak boleh null"
            );
        }

        Context appContext =
                context.getApplicationContext();

        if (appContext == null) {
            appContext = context;
        }

        this.preferences =
                appContext.getSharedPreferences(
                        PREF_NAME,
                        Context.MODE_PRIVATE
                );

        this.blocklistManager = blocklistManager;

        loadSettings();
    }

    /**
     * Validasi nama kategori.
     */
    private static boolean isValidCategory(
            String category) {

        return category != null
                && category.matches(
                        "[a-zA-Z0-9_-]{1,40}"
                );
    }

    /**
     * Memuat status kategori dari SharedPreferences.
     */
    private synchronized void loadSettings() {

        Set<String> categories =
                new HashSet<>(
                        blocklistManager.getCategories()
                );

        categoryStates.clear();

        for (String category : categories) {

            if (!isValidCategory(category)) {
                continue;
            }

            boolean enabled =
                    preferences.getBoolean(
                            KEY_PREFIX + category,
                            true
                    );

            categoryStates.put(
                    category,
                    enabled
            );
        }
    }

    /**
     * Mengubah status satu kategori.
     */
    public synchronized void setCategoryEnabled(
            String category,
            boolean enabled) {

        if (!isValidCategory(category)) {
            return;
        }

        preferences.edit()
                .putBoolean(
                        KEY_PREFIX + category,
                        enabled
                )
                .apply();

        categoryStates.put(
                category,
                enabled
        );
    }

    /**
     * Mengambil status kategori langsung dari
     * SharedPreferences.
     */
    public synchronized boolean isCategoryEnabled(
            String category) {

        if (!isValidCategory(category)) {
            return false;
        }

        boolean enabled =
                preferences.getBoolean(
                        KEY_PREFIX + category,
                        true
                );

        categoryStates.put(
                category,
                enabled
        );

        return enabled;
    }

    /**
     * Memeriksa domain hanya pada kategori aktif.
     */
    public synchronized boolean isBlocked(
            String domain) {

        if (domain == null
                || domain.trim().isEmpty()) {

            return false;
        }

        List<String> categories =
                blocklistManager.getCategories();

        for (String category : categories) {

            if (!isValidCategory(category)) {
                continue;
            }

            if (!isCategoryEnabled(category)) {
                continue;
            }

            if (blocklistManager.isBlocked(
                    category,
                    domain)) {

                return true;
            }
        }

        return false;
    }

    /**
     * Mengaktifkan seluruh kategori.
     */
    public synchronized void enableAll() {
        updateAllCategories(true);
    }

    /**
     * Menonaktifkan seluruh kategori.
     */
    public synchronized void disableAll() {
        updateAllCategories(false);
    }

    /**
     * Memperbarui seluruh status kategori
     * dalam satu transaksi SharedPreferences.
     */
    private synchronized void updateAllCategories(
            boolean enabled) {

        SharedPreferences.Editor editor =
                preferences.edit();

        for (String category :
                blocklistManager.getCategories()) {

            if (!isValidCategory(category)) {
                continue;
            }

            categoryStates.put(
                    category,
                    enabled
            );

            editor.putBoolean(
                    KEY_PREFIX + category,
                    enabled
            );
        }

        editor.apply();
    }

    /**
     * Mengambil salinan status kategori terbaru.
     */
    public synchronized Map<String, Boolean>
            getCategoryStates() {

        Map<String, Boolean> result =
                new HashMap<>();

        for (String category :
                blocklistManager.getCategories()) {

            if (!isValidCategory(category)) {
                continue;
            }

            boolean enabled =
                    preferences.getBoolean(
                            KEY_PREFIX + category,
                            true
                    );

            categoryStates.put(
                    category,
                    enabled
            );

            result.put(
                    category,
                    enabled
            );
        }

        return Collections.unmodifiableMap(result);
    }

    /**
     * Memperbarui daftar kategori.
     *
     * Panggil setelah kategori baru dibuat
     * atau kategori dimuat ulang.
     */
    public synchronized void refreshCategories() {
        loadSettings();
    }
}
