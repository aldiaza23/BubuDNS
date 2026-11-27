package com.bubudns.app;

import java.util.Arrays;

/**
 * BubuDNS - IPv4 UDP Packet Parser
 *
 * Membaca paket IPv4 UDP dari interface TUN.
 * Mengambil alamat IP, port, dan payload.
 */
public final class IpPacketParser {

    private static final int IPV4_MIN_HEADER_SIZE = 20;

    private static final int UDP_HEADER_SIZE = 8;

    private static final int PROTOCOL_UDP = 17;

    private static final int DNS_PORT = 53;

    private IpPacketParser() {
        // Utility class.
    }

    /**
     * Hasil parsing paket IPv4 UDP.
     */
    public static final class UdpPacket {

        public final byte[] sourceAddress;

        public final byte[] destinationAddress;

        public final int sourcePort;

        public final int destinationPort;

        public final int ttl;

        public final int identification;

        public final byte[] payload;

        public final int ipHeaderLength;

        public final int totalLength;

        private UdpPacket(
                byte[] sourceAddress,
                byte[] destinationAddress,
                int sourcePort,
                int destinationPort,
                int ttl,
                int identification,
                byte[] payload,
                int ipHeaderLength,
                int totalLength) {

            this.sourceAddress = sourceAddress.clone();

            this.destinationAddress =
                    destinationAddress.clone();

            this.sourcePort = sourcePort;

            this.destinationPort = destinationPort;

            this.ttl = ttl;

            this.identification = identification;

            this.payload = payload.clone();

            this.ipHeaderLength = ipHeaderLength;

            this.totalLength = totalLength;
        }

        public boolean isDnsRequest() {
            return destinationPort == DNS_PORT;
        }
    }

    /**
     * Membaca paket IPv4 UDP.
     *
     * Mengembalikan null jika paket tidak valid
     * atau bukan IPv4 UDP yang didukung.
     */
    public static UdpPacket parseUdpPacket(byte[] packet) {

        if (packet == null
                || packet.length < IPV4_MIN_HEADER_SIZE
                        + UDP_HEADER_SIZE) {

            return null;
        }

        /*
         * 1. Validasi versi IPv4.
         */
        int version = (packet[0] >>> 4) & 0x0F;

        if (version != 4) {
            return null;
        }

        /*
         * 2. Validasi panjang header IPv4.
         */
        int ihl = (packet[0] & 0x0F) * 4;

        if (ihl < IPV4_MIN_HEADER_SIZE
                || ihl > packet.length
                || packet.length < ihl + UDP_HEADER_SIZE) {

            return null;
        }

        /*
         * 3. Validasi total length.
         */
        int totalLength = readUnsignedShort(
                packet,
                2
        );

        if (totalLength < ihl + UDP_HEADER_SIZE
                || totalLength != packet.length
                || totalLength > 65535) {

            return null;
        }

        /*
         * 4. TTL tidak boleh nol.
         */
        int ttl = packet[8] & 0xFF;

        if (ttl == 0) {
            return null;
        }

        /*
         * 5. Hanya mendukung UDP.
         */
        if ((packet[9] & 0xFF) != PROTOCOL_UDP) {
            return null;
        }

        /*
         * 6. Validasi fragmentasi IPv4.
         *
         * Reserved flag harus nol.
         * MF dan fragment offset belum didukung.
         * DF tetap diperbolehkan.
         */
        int fragmentField = readUnsignedShort(
                packet,
                6
        );

        if ((fragmentField & 0x8000) != 0
                || (fragmentField & 0x3FFF) != 0) {

            return null;
        }

        /*
         * 7. Validasi panjang UDP.
         */
        int udpOffset = ihl;

        int udpLength = readUnsignedShort(
                packet,
                udpOffset + 4
        );

        if (udpLength < UDP_HEADER_SIZE
                || udpLength != totalLength - ihl) {

            return null;
        }

        /*
         * 8. Baca port UDP.
         */
        int sourcePort = readUnsignedShort(
                packet,
                udpOffset
        );

        int destinationPort = readUnsignedShort(
                packet,
                udpOffset + 2
        );

        if (sourcePort == 0
                || destinationPort == 0) {

            return null;
        }

        /*
         * 9. Ambil alamat IPv4.
         */
        byte[] sourceAddress =
                Arrays.copyOfRange(
                        packet,
                        12,
                        16
                );

        byte[] destinationAddress =
                Arrays.copyOfRange(
                        packet,
                        16,
                        20
                );

        /*
         * 10. Ambil identification.
         */
        int identification = readUnsignedShort(
                packet,
                4
        );

        /*
         * 11. Ambil payload UDP.
         */
        byte[] payload = Arrays.copyOfRange(
                packet,
                udpOffset + UDP_HEADER_SIZE,
                udpOffset + udpLength
        );

        return new UdpPacket(
                sourceAddress,
                destinationAddress,
                sourcePort,
                destinationPort,
                ttl,
                identification,
                payload,
                ihl,
                totalLength
        );
    }

    /**
     * Memeriksa apakah paket merupakan
     * permintaan DNS UDP.
     */
    public static boolean isDnsRequest(byte[] packet) {

        UdpPacket parsed = parseUdpPacket(packet);

        return parsed != null
                && parsed.isDnsRequest();
    }

    /**
     * Membaca unsigned 16-bit big-endian.
     */
    private static int readUnsignedShort(
            byte[] data,
            int offset) {

        return ((data[offset] & 0xFF) << 8)
                | (data[offset + 1] & 0xFF);
    }
}
