package com.bubudns.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;

/**
 * BubuDNS - VPN Controller
 *
 * Mengelola:
 * - Persiapan izin VPN Android.
 * - Permintaan aktivasi VPN.
 * - Permintaan penghentian VPN.
 * - Pemeriksaan persetujuan VPN.
 *
 * Controller tidak memproses paket DNS.
 */
public final class DnsVpnController {

    public static final int REQUEST_VPN_PERMISSION = 8201;

    public interface Callback {

        void onVpnPermissionRequired(
                Intent permissionIntent
        );

        void onVpnStartRequested();

        void onVpnStopRequested();

        void onError(String message);
    }

    private final Context context;
    private final Callback callback;

    public DnsVpnController(
            Context context,
            Callback callback) {

        if (context == null) {
            throw new IllegalArgumentException(
                    "Context tidak boleh null"
            );
        }

        Context applicationContext =
                context.getApplicationContext();

        this.context = applicationContext != null
                ? applicationContext
                : context;

        this.callback = callback;
    }

    /**
     * Memeriksa persetujuan VPN dari Android.
     */
    public boolean isPermissionGranted() {

        return VpnService.prepare(context) == null;
    }

    /**
     * Meminta persetujuan VPN jika belum diberikan.
     */
    public void prepareVpn(Activity activity) {

        if (activity == null) {

            reportError(
                    "Activity tidak boleh null"
            );

            return;
        }

        try {

            Intent permissionIntent =
                    VpnService.prepare(activity);

            if (permissionIntent == null) {

                startVpn();
                return;
            }

            if (callback == null) {

                reportError(
                        "Callback diperlukan untuk permintaan izin VPN"
                );

                return;
            }

            try {

                callback.onVpnPermissionRequired(
                        permissionIntent
                );

            } catch (RuntimeException e) {

                reportError(
                        "Callback izin VPN gagal: "
                                + safeMessage(e)
                );
            }

        } catch (RuntimeException e) {

            reportError(
                    "Gagal mempersiapkan izin VPN: "
                            + safeMessage(e)
            );
        }
    }

    /**
     * Dipanggil setelah hasil permintaan izin VPN diterima.
     */
    public void onPermissionResult(
            boolean granted) {

        if (!granted) {

            reportError(
                    "Izin VPN ditolak pengguna"
            );

            return;
        }

        if (!isPermissionGranted()) {

            reportError(
                    "Android belum memberikan izin VPN"
            );

            return;
        }

        startVpn();
    }

    /**
     * Meminta Android menjalankan DnsVpnService.
     */
    public void startVpn() {

        try {

            if (!isPermissionGranted()) {

                reportError(
                        "Izin VPN belum diberikan"
                );

                return;
            }

            Intent intent = new Intent(
                    context,
                    DnsVpnService.class
            );

            intent.setAction(
                    DnsVpnService.ACTION_START
            );

            if (Build.VERSION.SDK_INT
                    >= Build.VERSION_CODES.O) {

                context.startForegroundService(intent);

            } else {

                context.startService(intent);
            }

            /*
             * Ini hanya konfirmasi bahwa permintaan
             * telah dikirim, bukan bahwa VPN sudah aktif.
             */
            if (callback != null) {

                try {
                    callback.onVpnStartRequested();

                } catch (RuntimeException e) {

                    reportError(
                            "Callback permintaan mulai gagal: "
                                    + safeMessage(e)
                    );
                }
            }

        } catch (RuntimeException e) {

            reportError(
                    "Gagal meminta layanan VPN dimulai: "
                            + safeMessage(e)
            );
        }
    }

    /**
     * Mengirim ACTION_STOP ke DnsVpnService.
     *
     * Pembersihan worker, interface TUN,
     * dan foreground notification dilakukan
     * oleh Service melalui alur penghentian normal.
     */
    public void stopVpn() {

        try {

            Intent intent = new Intent(
                    context,
                    DnsVpnService.class
            );

            intent.setAction(
                    DnsVpnService.ACTION_STOP
            );

            /*
             * Service sudah berjalan sebagai foreground service.
             * Kirim perintah ke Service yang sedang aktif,
             * bukan menghentikannya secara langsung.
             */
            context.startService(intent);

            if (callback != null) {

                try {
                    callback.onVpnStopRequested();

                } catch (RuntimeException e) {

                    reportError(
                            "Callback permintaan berhenti gagal: "
                                    + safeMessage(e)
                    );
                }
            }

        } catch (RuntimeException e) {

            reportError(
                    "Gagal meminta layanan VPN berhenti: "
                            + safeMessage(e)
            );
        }
    }

    /**
     * Menyampaikan kesalahan kepada pemanggil.
     */
    private void reportError(String message) {

        if (callback == null) {
            return;
        }

        try {

            callback.onError(message);

        } catch (RuntimeException ignored) {
            // Callback tidak boleh merusak Controller.
        }
    }

    private static String safeMessage(
            RuntimeException e) {

        String message = e.getMessage();

        if (message == null
                || message.trim().isEmpty()) {

            return e.getClass().getSimpleName();
        }

        return message;
    }
}
