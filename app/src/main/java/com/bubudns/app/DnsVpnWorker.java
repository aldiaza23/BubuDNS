package com.bubudns.app;

import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

public final class DnsVpnWorker implements Runnable {

    private static final int MAX_PACKET_SIZE = 65535;
    private static final int DNS_PORT = 53;

    public interface Listener {

        void onPacketProcessed();

        void onPacketDropped(String reason);

        void onWorkerError(String message);

        /** Dipanggil setelah kedua stream TUN berhasil dibuka. */
        default void onWorkerReady() {
        }

        default void onDnsActivity(
                String domain,
                DnsRequestProcessor.Status status) {
        }

        /**
         * Statistik satu transaksi DNS yang berhasil dibalas.
         * Upload = ukuran paket permintaan DNS.
         * Download = ukuran paket respons DNS.
         */
        default void onTrafficBytes(
                long uploadedBytes,
                long downloadedBytes) {
        }
    }

    private final ParcelFileDescriptor vpnInterface;
    private final DnsRequestProcessor processor;
    private final Listener listener;
    private final byte[] virtualDnsAddress;

    private final AtomicBoolean running =
            new AtomicBoolean(false);

    private final AtomicBoolean stopRequested =
            new AtomicBoolean(false);

    private final AtomicBoolean ready =
            new AtomicBoolean(false);

    private volatile Thread workerThread;

    public DnsVpnWorker(
            ParcelFileDescriptor vpnInterface,
            DnsRequestProcessor processor,
            String virtualDnsAddress,
            Listener listener) {

        if (vpnInterface == null) {
            throw new IllegalArgumentException(
                    "VPN interface tidak boleh null"
            );
        }

        if (processor == null) {
            throw new IllegalArgumentException(
                    "DnsRequestProcessor tidak boleh null"
            );
        }

        this.vpnInterface = vpnInterface;
        this.processor = processor;
        this.virtualDnsAddress = parseIpv4(virtualDnsAddress);
        this.listener = listener;
    }

    /** Memulai worker. */
    public synchronized void start() {

        if (stopRequested.get() || running.get()) {
            return;
        }

        Thread current = workerThread;

        if (current != null && current.isAlive()) {
            return;
        }

        Thread thread = new Thread(
                this,
                "BubuDNS-PacketWorker"
        );

        workerThread = thread;
        ready.set(false);
        running.set(true);

        try {
            thread.start();
        } catch (RuntimeException e) {
            ready.set(false);
            running.set(false);
            workerThread = null;
            throw e;
        }
    }

    /** Descriptor tetap dimiliki DnsVpnService. */
    public synchronized void stop() {

        stopRequested.set(true);
        ready.set(false);
        running.set(false);

        Thread thread = workerThread;

        if (thread != null) {
            thread.interrupt();
        }
    }

    @Override
    public void run() {

        Thread currentThread = Thread.currentThread();
        boolean errorReported = false;

        try {

            synchronized (this) {

                if (stopRequested.get()
                        || workerThread != currentThread
                        || !running.get()) {
                    return;
                }
            }

            FileInputStream input = new FileInputStream(
                    vpnInterface.getFileDescriptor()
            );

            FileOutputStream output = new FileOutputStream(
                    vpnInterface.getFileDescriptor()
            );

            // Pastikan worker belum dihentikan sebelum mengumumkan READY.
            synchronized (this) {
                if (stopRequested.get()
                        || workerThread != currentThread
                        || !running.get()) {
                    return;
                }
                ready.set(true);
            }

            if (listener != null) {
                listener.onWorkerReady();
            }

            byte[] buffer = new byte[MAX_PACKET_SIZE];

            while (isWorkerActive(currentThread)) {

                int length = input.read(buffer);

                if (length < 0) {

                    if (!stopRequested.get()) {
                        throw new IOException(
                                "TUN mencapai akhir stream"
                        );
                    }

                    break;
                }

                if (length == 0) {
                    continue;
                }

                if (!isWorkerActive(currentThread)) {
                    break;
                }

                byte[] packet = new byte[length];

                System.arraycopy(
                        buffer,
                        0,
                        packet,
                        0,
                        length
                );

                processPacket(
                        packet,
                        output,
                        currentThread
                );
            }

        } catch (IOException e) {

            if (!stopRequested.get()) {

                errorReported = true;

                reportError(
                        "Kesalahan TUN: " + safeMessage(e)
                );
            }

        } catch (Exception e) {

            if (!stopRequested.get()) {

                errorReported = true;

                reportError(
                        "Worker gagal: " + safeMessage(e)
                );
            }

        } finally {

            ready.set(false);
            running.set(false);

            synchronized (this) {

                if (workerThread == currentThread) {
                    workerThread = null;
                }
            }

            if (!stopRequested.get()
                    && !errorReported) {

                reportError(
                        "Worker berhenti tanpa perintah penghentian."
                );
            }
        }
    }

    /** Memproses satu paket IPv4 UDP DNS. */
    private void processPacket(
            byte[] packet,
            FileOutputStream output,
            Thread currentThread) {

        if (!isWorkerActive(currentThread)) {
            return;
        }

        final IpPacketParser.UdpPacket parsed;

        try {

            parsed = IpPacketParser.parseUdpPacket(packet);

        } catch (Exception e) {

            reportDropped(
                    "Paket gagal diparsing: " + safeMessage(e)
            );

            return;
        }

        if (parsed == null) {
            reportDropped("Paket bukan IPv4 UDP valid");
            return;
        }

        if (!isSameAddress(
                parsed.destinationAddress,
                virtualDnsAddress)) {

            reportDropped("Tujuan bukan DNS virtual");
            return;
        }

        if (parsed.destinationPort != DNS_PORT) {
            reportDropped("Port tujuan bukan DNS 53");
            return;
        }

        if (parsed.payload == null
                || parsed.payload.length < 12) {

            reportDropped("Payload DNS terlalu pendek");
            return;
        }

        final DnsRequestProcessor.ProcessResult result;

        try {

            result = processor.process(parsed.payload);

        } catch (Exception e) {

            reportDropped(
                    "Permintaan DNS gagal diproses: "
                            + safeMessage(e)
            );

            return;
        }

        if (result == null) {
            reportDropped("Processor tidak menghasilkan hasil DNS");
            return;
        }

        if (!result.hasResponse()) {
            reportDropped("Processor tidak menghasilkan respons");
            return;
        }

        if (!isWorkerActive(currentThread)) {
            return;
        }

        final byte[] responsePacket;

        try {

            responsePacket = IpPacketBuilder.buildUdpPacket(
                    virtualDnsAddress,
                    parsed.sourceAddress,
                    DNS_PORT,
                    parsed.sourcePort,
                    result.response
            );

        } catch (Exception e) {

            reportDropped(
                    "Gagal membangun paket respons: "
                            + safeMessage(e)
            );

            return;
        }

        if (responsePacket == null
                || responsePacket.length == 0) {

            reportDropped("Paket respons kosong");
            return;
        }

        if (!isWorkerActive(currentThread)) {
            return;
        }

        /*
         * Statistik hanya dicatat setelah respons
         * berhasil ditulis ke interface TUN.
         */
        try {

            output.write(responsePacket);
            output.flush();

        } catch (IOException e) {

            if (!stopRequested.get()) {

                reportError(
                        "Gagal mengirim respons TUN: "
                                + safeMessage(e)
                );
            }

            return;
        }

        if (!isWorkerActive(currentThread)) {
            return;
        }

        notifyTrafficBytes(
                packet.length,
                responsePacket.length,
                currentThread
        );

        notifyDnsActivity(
                result.domain,
                result.status,
                currentThread
        );

        notifyPacketProcessed(currentThread);
    }

    private boolean isWorkerActive(Thread thread) {

        return thread != null
                && workerThread == thread
                && running.get()
                && !stopRequested.get()
                && !thread.isInterrupted();
    }

    private void notifyTrafficBytes(
            long uploadedBytes,
            long downloadedBytes,
            Thread thread) {

        if (listener == null
                || !isWorkerActive(thread)) {
            return;
        }

        try {

            listener.onTrafficBytes(
                    uploadedBytes,
                    downloadedBytes
            );

        } catch (RuntimeException ignored) {
            // Callback statistik tidak boleh mematikan worker.
        }
    }

    private void notifyDnsActivity(
            String domain,
            DnsRequestProcessor.Status status,
            Thread thread) {

        if (listener == null
                || !isWorkerActive(thread)) {
            return;
        }

        try {

            listener.onDnsActivity(
                    domain,
                    status
            );

        } catch (RuntimeException ignored) {
            // Callback tidak boleh mematikan worker.
        }
    }

    private void notifyPacketProcessed(Thread thread) {

        if (listener == null
                || !isWorkerActive(thread)) {
            return;
        }

        try {

            listener.onPacketProcessed();

        } catch (RuntimeException ignored) {
            // Callback tidak boleh mematikan worker.
        }
    }

    private void reportDropped(String reason) {

        if (listener == null || stopRequested.get()) {
            return;
        }

        try {

            listener.onPacketDropped(reason);

        } catch (RuntimeException ignored) {
            // Callback tidak boleh mematikan worker.
        }
    }

    private void reportError(String message) {

        if (listener == null || stopRequested.get()) {
            return;
        }

        try {

            listener.onWorkerError(message);

        } catch (RuntimeException ignored) {
            // Callback tidak boleh mematikan worker.
        }
    }

    private static boolean isSameAddress(
            byte[] first,
            byte[] second) {

        if (first == null
                || second == null
                || first.length != 4
                || second.length != 4) {

            return false;
        }

        for (int i = 0; i < 4; i++) {

            if (first[i] != second[i]) {
                return false;
            }
        }

        return true;
    }

    /** Mengubah alamat IPv4 menjadi empat byte. */
    private static byte[] parseIpv4(String address) {

        if (address == null || address.isEmpty()) {

            throw new IllegalArgumentException(
                    "Alamat DNS virtual tidak boleh kosong"
            );
        }

        String[] parts = address.split("\\.", -1);

        if (parts.length != 4) {

            throw new IllegalArgumentException(
                    "Alamat DNS virtual bukan IPv4 valid"
            );
        }

        byte[] result = new byte[4];

        for (int i = 0; i < 4; i++) {

            String part = parts[i];

            if (part.isEmpty() || part.length() > 3) {

                throw new IllegalArgumentException(
                        "Oktet IPv4 tidak valid"
                );
            }

            for (int j = 0; j < part.length(); j++) {

                char c = part.charAt(j);

                if (c < '0' || c > '9') {

                    throw new IllegalArgumentException(
                            "Oktet IPv4 harus berupa angka"
                    );
                }
            }

            if (part.length() > 1
                    && part.charAt(0) == '0') {

                throw new IllegalArgumentException(
                        "Nol di depan oktet IPv4 ditolak"
                );
            }

            int value = Integer.parseInt(part);

            if (value < 0 || value > 255) {

                throw new IllegalArgumentException(
                        "Oktet IPv4 di luar batas"
                );
            }

            result[i] = (byte) value;
        }

        return result;
    }

    private static String safeMessage(Exception e) {

        String message = e.getMessage();

        if (message == null
                || message.trim().isEmpty()) {

            return e.getClass().getSimpleName();
        }

        return message;
    }

    public boolean isRunning() {
        return running.get();
    }

    /** True hanya setelah kedua stream TUN berhasil dibuka. */
    public boolean isReady() {
        return ready.get();
    }
}
