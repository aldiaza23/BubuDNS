package com.bubudns.app;

import java.util.Locale;

/**
 * BubuDNS - DNS Filtering Engine
 *
 * Memvalidasi domain dan memeriksa kategori
 * filter yang sedang aktif.
 */
public final class DnsEngine {

    public enum Result {
        BLOCKED,
        ALLOWED,
        INVALID
    }

    public interface DomainBlockChecker {
        boolean isBlocked(String domain);
    }

    private final DomainBlockChecker blockChecker;

    /**
     * Konstruktor fleksibel.
     */
    public DnsEngine(DomainBlockChecker blockChecker) {

        if (blockChecker == null) {
            throw new IllegalArgumentException(
                    "DomainBlockChecker tidak boleh null"
            );
        }

        this.blockChecker = blockChecker;
    }

    /**
     * Integrasi utama dengan FilterManager.
     */
    public DnsEngine(final FilterManager filterManager) {
        this(asChecker(filterManager));
    }

    /**
     * Kompatibilitas dengan BlocklistManager lama.
     */
    public DnsEngine(final BlocklistManager blocklistManager) {
        this(asChecker(blocklistManager));
    }

    private static DomainBlockChecker asChecker(
            final FilterManager manager) {

        if (manager == null) {
            throw new IllegalArgumentException(
                    "FilterManager tidak boleh null"
            );
        }

        return new DomainBlockChecker() {
            @Override
            public boolean isBlocked(String domain) {
                return manager.isBlocked(domain);
            }
        };
    }

    private static DomainBlockChecker asChecker(
            final BlocklistManager manager) {

        if (manager == null) {
            throw new IllegalArgumentException(
                    "BlocklistManager tidak boleh null"
            );
        }

        return new DomainBlockChecker() {
            @Override
            public boolean isBlocked(String domain) {
                return manager.isBlocked(domain);
            }
        };
    }

    /**
     * Mengevaluasi domain.
     */
    public Result evaluate(String domain) {

        String normalized = normalizeDomain(domain);

        if (normalized == null) {
            return Result.INVALID;
        }

        try {

            return blockChecker.isBlocked(normalized)
                    ? Result.BLOCKED
                    : Result.ALLOWED;

        } catch (RuntimeException e) {

            return Result.INVALID;
        }
    }

    /**
     * Normalisasi dan validasi nama domain.
     *
     * Satu titik di akhir diperbolehkan sebagai
     * penanda root DNS.
     * Lebih dari satu titik di akhir ditolak.
     */
    public static String normalizeDomain(String input) {

        if (input == null) {
            return null;
        }

        String domain = input.trim()
                .toLowerCase(Locale.ROOT);

        if (domain.endsWith(".")) {
            domain = domain.substring(
                    0,
                    domain.length() - 1
            );
        }

        if (domain.length() < 1
                || domain.length() > 253
                || domain.startsWith(".")
                || domain.endsWith(".")
                || domain.contains("..")
                || domain.contains("/")
                || domain.contains(":")
                || domain.contains("@")
                || domain.contains(" ")) {

            return null;
        }

        String[] labels = domain.split("\\.", -1);

        if (labels.length < 2) {
            return null;
        }

        for (String label : labels) {

            if (label.length() < 1
                    || label.length() > 63) {

                return null;
            }

            if (!label.matches(
                    "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) {

                return null;
            }
        }

        return domain;
    }

    public boolean isBlocked(String domain) {
        return evaluate(domain) == Result.BLOCKED;
    }

    public boolean isValidDomain(String domain) {
        return normalizeDomain(domain) != null;
    }
}
