package com.bubudns.app;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Arrays;

/**
 * BubuDNS - Upstream DNS Client
 *
 * Transport:
 * - UDP port 53
 * - TCP port 53 sebagai fallback jika UDP terpotong
 *
 * Primary : Cloudflare 1.1.1.1
 * Backup  : Google 8.8.8.8
 */
public final class DnsUpstreamClient
        implements DnsRequestProcessor.UpstreamResolver {

    private static final int DNS_PORT = 53;
    private static final int TIMEOUT_MS = 3000;
    private static final int MAX_UDP_PACKET = 65507;
    private static final int MAX_DNS_MESSAGE = 65535;

    private static final String PRIMARY_DNS = "1.1.1.1";
    private static final String BACKUP_DNS = "8.8.8.8";

    public interface SocketProtector {
        boolean protect(DatagramSocket socket);
        boolean protect(Socket socket);
    }

    private final SocketProtector socketProtector;
    private final int timeoutMs;
    private final InetAddress primaryAddress;
    private final InetAddress backupAddress;

    public DnsUpstreamClient(SocketProtector protector) {
        this(protector, TIMEOUT_MS);
    }

    public DnsUpstreamClient(
            SocketProtector protector,
            int timeoutMs) {

        if (protector == null) {
            throw new IllegalArgumentException(
                    "SocketProtector tidak boleh null"
            );
        }

        if (timeoutMs < 500 || timeoutMs > 30000) {
            throw new IllegalArgumentException(
                    "Timeout harus 500-30000 ms"
            );
        }

        this.socketProtector = protector;
        this.timeoutMs = timeoutMs;

        try {
            primaryAddress = InetAddress.getByName(PRIMARY_DNS);
            backupAddress = InetAddress.getByName(BACKUP_DNS);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "Gagal menyiapkan alamat upstream DNS",
                    e
            );
        }
    }

    /**
     * Mencoba primary terlebih dahulu.
     * Jika gagal atau mendapat SERVFAIL, mencoba backup.
     *
     * Batas waktu setiap upstream mencakup UDP dan TCP fallback.
     */
    @Override
    public byte[] resolve(byte[] query) throws Exception {

        validateQuery(query);

        Exception primaryFailure;

        try {
            byte[] response = sendQuery(
                    query,
                    primaryAddress,
                    createDeadline()
            );

            if (!isServerFailure(response)) {
                return response;
            }

            primaryFailure = new IOException(
                    "Primary DNS mengembalikan SERVFAIL"
            );

        } catch (Exception e) {
            primaryFailure = e;
        }

        try {
            byte[] response = sendQuery(
                    query,
                    backupAddress,
                    createDeadline()
            );

            if (isServerFailure(response)) {
                throw new IOException(
                        "Backup DNS juga mengembalikan SERVFAIL"
                );
            }

            return response;

        } catch (Exception backupFailure) {
            backupFailure.addSuppressed(primaryFailure);

            throw new IOException(
                    "Semua upstream DNS gagal",
                    backupFailure
            );
        }
    }

    private long createDeadline() {
        return System.nanoTime()
                + (timeoutMs * 1000000L);
    }

    /**
     * Menghitung sisa waktu sebelum deadline.
     */
    private static int remainingTimeout(
            long deadlineNanos) throws SocketTimeoutException {

        long remaining =
                deadlineNanos - System.nanoTime();

        if (remaining <= 0) {
            throw new SocketTimeoutException(
                    "Batas waktu upstream DNS habis"
            );
        }

        long millis =
                (remaining + 999999L) / 1000000L;

        return (int) Math.max(
                1L,
                Math.min(Integer.MAX_VALUE, millis)
        );
    }

    /**
     * UDP query.
     * Jika TC aktif, lanjutkan dengan TCP pada server yang sama.
     */
    private byte[] sendQuery(
            byte[] query,
            InetAddress server,
            long deadlineNanos) throws Exception {

        byte[] response;

        try (DatagramSocket socket =
                     new DatagramSocket()) {

            if (!socketProtector.protect(socket)) {
                throw new IOException(
                        "Socket UDP gagal dilindungi dari VPN loop"
                );
            }

            socket.connect(
                    new InetSocketAddress(server, DNS_PORT)
            );

            socket.setSoTimeout(
                    remainingTimeout(deadlineNanos)
            );

            byte[] queryCopy =
                    Arrays.copyOf(query, query.length);

            DatagramPacket request =
                    new DatagramPacket(
                            queryCopy,
                            queryCopy.length
                    );

            socket.send(request);

            byte[] buffer =
                    new byte[MAX_UDP_PACKET];

            DatagramPacket incoming =
                    new DatagramPacket(
                            buffer,
                            buffer.length
                    );

            socket.setSoTimeout(
                    remainingTimeout(deadlineNanos)
            );

            socket.receive(incoming);

            if (!server.equals(incoming.getAddress())
                    || incoming.getPort() != DNS_PORT) {

                throw new IOException(
                        "Sumber respons DNS tidak cocok"
                );
            }

            response = Arrays.copyOf(
                    incoming.getData(),
                    incoming.getLength()
            );

            validateResponseHeader(query, response);
        }

        int flags = readUnsignedShort(response, 2);

        if ((flags & 0x0200) != 0) {
            return sendTcpQuery(
                    query,
                    server,
                    deadlineNanos
            );
        }

        return response;
    }

    /**
     * TCP fallback DNS.
     *
     * Format:
     * - 2 byte panjang pesan
     * - DNS message
     *
     * Deadline yang sama digunakan untuk koneksi
     * dan seluruh proses pembacaan respons.
     */
    private byte[] sendTcpQuery(
            byte[] query,
            InetAddress server,
            long deadlineNanos) throws Exception {

        try (Socket socket = new Socket()) {

            if (!socketProtector.protect(socket)) {
                throw new IOException(
                        "Socket TCP gagal dilindungi dari VPN loop"
                );
            }

            socket.connect(
                    new InetSocketAddress(server, DNS_PORT),
                    remainingTimeout(deadlineNanos)
            );

            socket.setSoTimeout(
                    remainingTimeout(deadlineNanos)
            );

            DataOutputStream output =
                    new DataOutputStream(
                            socket.getOutputStream()
                    );

            DataInputStream input =
                    new DataInputStream(
                            socket.getInputStream()
                    );

            byte[] queryCopy =
                    Arrays.copyOf(query, query.length);

            output.writeShort(queryCopy.length);
            output.write(queryCopy);
            output.flush();

            socket.setSoTimeout(
                    remainingTimeout(deadlineNanos)
            );

            int responseLength;

            try {
                responseLength = input.readUnsignedShort();
            } catch (EOFException e) {
                throw new IOException(
                        "Upstream TCP menutup koneksi sebelum respons",
                        e
                );
            }

            if (responseLength < 12
                    || responseLength > MAX_DNS_MESSAGE) {

                throw new IOException(
                        "Panjang respons TCP DNS tidak valid"
                );
            }

            byte[] response =
                    new byte[responseLength];

            readFullyWithDeadline(
                    socket,
                    input,
                    response,
                    deadlineNanos
            );

            validateResponseHeader(query, response);

            int flags = readUnsignedShort(response, 2);

            if ((flags & 0x0200) != 0) {
                throw new IOException(
                        "Respons DNS TCP masih terpotong"
                );
            }

            return response;
        }
    }

    /**
     * Membaca respons TCP sambil memperbarui timeout
     * berdasarkan sisa deadline.
     */
    private static void readFullyWithDeadline(
            Socket socket,
            DataInputStream input,
            byte[] buffer,
            long deadlineNanos) throws IOException {

        int offset = 0;

        while (offset < buffer.length) {

            socket.setSoTimeout(
                    remainingTimeout(deadlineNanos)
            );

            int count = input.read(
                    buffer,
                    offset,
                    buffer.length - offset
            );

            if (count < 0) {
                throw new EOFException(
                        "Respons TCP DNS tidak lengkap"
                );
            }

            if (count == 0) {
                continue;
            }

            offset += count;
        }
    }

    /**
     * Validasi awal query.
     */
    private static void validateQuery(
            byte[] query) throws IOException {

        if (query == null
                || query.length < 12
                || query.length > MAX_UDP_PACKET) {

            throw new IOException(
                    "Paket DNS query tidak valid"
            );
        }

        int flags = readUnsignedShort(query, 2);

        if ((flags & 0x8000) != 0) {
            throw new IOException(
                    "Paket yang dikirim bukan DNS query"
            );
        }
    }

    /**
     * Validasi header respons upstream.
     * Question Section lengkap tetap diperiksa
     * oleh DnsRequestProcessor.
     */
    private static void validateResponseHeader(
            byte[] query,
            byte[] response) throws IOException {

        if (response == null
                || response.length < 12
                || response.length > MAX_DNS_MESSAGE) {

            throw new IOException(
                    "Respons DNS tidak valid"
            );
        }

        int queryId = readUnsignedShort(query, 0);
        int responseId = readUnsignedShort(response, 0);

        if (queryId != responseId) {
            throw new IOException(
                    "Transaction ID DNS tidak cocok"
            );
        }

        int flags = readUnsignedShort(response, 2);

        if ((flags & 0x8000) == 0) {
            throw new IOException(
                    "Paket upstream bukan DNS response"
            );
        }

        int queryOpcode =
                (readUnsignedShort(query, 2) >>> 11) & 0x0F;

        int responseOpcode =
                (flags >>> 11) & 0x0F;

        if (queryOpcode != responseOpcode) {
            throw new IOException(
                    "Opcode respons DNS tidak cocok"
            );
        }
    }

    private static boolean isServerFailure(
            byte[] response) {

        int flags = readUnsignedShort(response, 2);

        return (flags & 0x000F) == 2;
    }

    private static int readUnsignedShort(
            byte[] data,
            int offset) {

        if (data == null
                || offset < 0
                || offset + 1 >= data.length) {
            return -1;
        }

        return ((data[offset] & 0xFF) << 8)
                | (data[offset + 1] & 0xFF);
    }

    public int getTimeoutMs() {
        return timeoutMs;
    }

    public String getPrimaryAddress() {
        return PRIMARY_DNS;
    }

    public String getBackupAddress() {
        return BACKUP_DNS;
    }
}
