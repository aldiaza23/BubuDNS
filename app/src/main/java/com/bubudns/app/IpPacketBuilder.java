package com.bubudns.app;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * BubuDNS - IPv4 UDP Packet Builder
 *
 * Membungkus payload DNS menjadi paket IPv4 UDP.
 * Paket hasilnya ditulis kembali ke interface TUN.
 */
public final class IpPacketBuilder {

    private static final int IPV4_HEADER_SIZE = 20;
    private static final int UDP_HEADER_SIZE = 8;

    private static final int IPV4_VERSION_IHL = 0x45;
    private static final int IPV4_TTL = 64;
    private static final int IPV4_PROTOCOL_UDP = 17;

    private IpPacketBuilder() {
        // Utility class.
    }

    /**
     * Membuat paket IPv4 UDP respons.
     *
     * sourceAddress  = alamat DNS virtual
     * destinationAddress = alamat perangkat peminta
     * sourcePort = 53
     * destinationPort = port asal permintaan
     */
    public static byte[] buildUdpPacket(
            byte[] sourceAddress,
            byte[] destinationAddress,
            int sourcePort,
            int destinationPort,
            byte[] payload) {

        if (sourceAddress == null
                || destinationAddress == null
                || payload == null) {
            throw new IllegalArgumentException(
                    "Parameter paket tidak boleh null");
        }

        if (sourceAddress.length != 4
                || destinationAddress.length != 4) {
            throw new IllegalArgumentException(
                    "Alamat harus berupa IPv4");
        }

        validatePort(sourcePort);
        validatePort(destinationPort);

        int udpLength = UDP_HEADER_SIZE + payload.length;
        int totalLength = IPV4_HEADER_SIZE + udpLength;

        if (totalLength > 65535) {
            throw new IllegalArgumentException(
                    "Ukuran paket IPv4 melebihi batas");
        }

        byte[] packet = new byte[totalLength];

        // IPv4 header.
        packet[0] = (byte) IPV4_VERSION_IHL;
        packet[1] = 0;

        writeShort(packet, 2, totalLength);

        // Identification.
        writeShort(packet, 4, 0);

        // Flags dan fragment offset.
        writeShort(packet, 6, 0);

        packet[8] = (byte) IPV4_TTL;
        packet[9] = (byte) IPV4_PROTOCOL_UDP;

        // Checksum sementara nol.
        writeShort(packet, 10, 0);

        System.arraycopy(
                sourceAddress,
                0,
                packet,
                12,
                4);

        System.arraycopy(
                destinationAddress,
                0,
                packet,
                16,
                4);

        // IPv4 header checksum.
        int ipChecksum = calculateChecksum(
                packet,
                0,
                IPV4_HEADER_SIZE);

        writeShort(packet, 10, ipChecksum);

        // UDP header.
        int udpOffset = IPV4_HEADER_SIZE;

        writeShort(packet, udpOffset, sourcePort);
        writeShort(packet, udpOffset + 2, destinationPort);
        writeShort(packet, udpOffset + 4, udpLength);

        // UDP checksum IPv4 boleh nol.
        writeShort(packet, udpOffset + 6, 0);

        // DNS payload.
        System.arraycopy(
                payload,
                0,
                packet,
                udpOffset + UDP_HEADER_SIZE,
                payload.length);

        return packet;
    }

    /**
     * Versi praktis menggunakan alamat IPv4 dalam bentuk teks.
     */
    public static byte[] buildUdpPacket(
            String sourceAddress,
            String destinationAddress,
            int sourcePort,
            int destinationPort,
            byte[] payload) {

        try {
            byte[] source = parseIpv4(sourceAddress);
            byte[] destination = parseIpv4(destinationAddress);

            return buildUdpPacket(
                    source,
                    destination,
                    sourcePort,
                    destinationPort,
                    payload);

        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(
                    "Alamat IPv4 tidak valid",
                    e);
        }
    }

    private static byte[] parseIpv4(String address)
            throws UnknownHostException {

        if (address == null) {
            throw new UnknownHostException(
                    "Alamat IPv4 kosong");
        }

        String[] parts = address.split("\\.", -1);

        if (parts.length != 4) {
            throw new UnknownHostException(
                    "Format IPv4 tidak valid");
        }

        byte[] result = new byte[4];

        for (int i = 0; i < 4; i++) {

            if (parts[i].isEmpty()
                    || !parts[i].matches("[0-9]{1,3}")) {
                throw new UnknownHostException(
                        "Oktet IPv4 tidak valid");
            }

            int value = Integer.parseInt(parts[i]);

            if (value < 0 || value > 255) {
                throw new UnknownHostException(
                        "Oktet IPv4 di luar batas");
            }

            result[i] = (byte) value;
        }

        return result;
    }

    private static void validatePort(int port) {

        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException(
                    "Nomor port tidak valid");
        }
    }

    private static void writeShort(
            byte[] data,
            int offset,
            int value) {

        data[offset] = (byte) ((value >>> 8) & 0xFF);
        data[offset + 1] = (byte) (value & 0xFF);
    }

    /**
     * Menghitung checksum one's complement IPv4.
     */
    private static int calculateChecksum(
            byte[] data,
            int offset,
            int length) {

        long sum = 0;

        for (int i = 0; i < length; i += 2) {

            int high = data[offset + i] & 0xFF;
            int low = 0;

            if (i + 1 < length) {
                low = data[offset + i + 1] & 0xFF;
            }

            sum += (high << 8) | low;
        }

        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }

        return (int) (~sum) & 0xFFFF;
    }
}
