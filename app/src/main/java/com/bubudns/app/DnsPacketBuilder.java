package com.bubudns.app;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

/**
 * BubuDNS - DNS Packet Builder
 *
 * Membentuk respons DNS lokal:
 * - NXDOMAIN
 * - SERVFAIL
 * - REFUSED
 * - FORMERR
 *
 * Mendukung Question Section dan EDNS(0) OPT.
 * Tidak mengirim paket ke jaringan.
 */
public final class DnsPacketBuilder {

    public static final int RCODE_NOERROR = 0;
    public static final int RCODE_FORMERR = 1;
    public static final int RCODE_SERVFAIL = 2;
    public static final int RCODE_NXDOMAIN = 3;
    public static final int RCODE_REFUSED = 5;

    private static final int DNS_HEADER_SIZE = 12;
    private static final int MAX_PACKET_SIZE = 65535;

    private static final int TYPE_OPT = 41;

    private static final int FLAG_QR = 0x8000;
    private static final int FLAG_OPCODE = 0x7800;
    private static final int FLAG_RD = 0x0100;
    private static final int FLAG_CD = 0x0010;
    private static final int FLAG_RESERVED_Z = 0x0040;

    private DnsPacketBuilder() {
        // Utility class.
    }

    public static byte[] buildBlockedResponse(byte[] query) {
        return buildErrorResponse(query, RCODE_NXDOMAIN);
    }

    public static byte[] buildServerFailureResponse(byte[] query) {
        return buildErrorResponse(query, RCODE_SERVFAIL);
    }

    public static byte[] buildRefusedResponse(byte[] query) {
        return buildErrorResponse(query, RCODE_REFUSED);
    }

    public static byte[] buildFormatErrorResponse(byte[] query) {
        return buildErrorResponse(query, RCODE_FORMERR);
    }

    /**
     * Membentuk respons DNS dengan RCODE tertentu.
     *
     * RA tidak diaktifkan karena builder ini tidak melakukan
     * rekursi DNS sendiri.
     *
     * Jika query memiliki EDNS(0), respons menyertakan
     * OPT Record baru tanpa menyalin option mentah dari query.
     */
    public static byte[] buildErrorResponse(
            byte[] query,
            int rcode) {

        if (query == null
                || query.length < DNS_HEADER_SIZE
                || query.length > MAX_PACKET_SIZE) {
            return null;
        }

        if (rcode < 0 || rcode > 15) {
            return null;
        }

        int flags = readUnsignedShort(query, 2);

        if (flags < 0) {
            return null;
        }

        // Jangan membuat respons dari paket yang sudah response.
        if ((flags & FLAG_QR) != 0) {
            return null;
        }

        // Reserved Z bit harus nol.
        if ((flags & FLAG_RESERVED_Z) != 0) {
            return null;
        }

        int qdCount = readUnsignedShort(query, 4);
        int anCount = readUnsignedShort(query, 6);
        int nsCount = readUnsignedShort(query, 8);
        int arCount = readUnsignedShort(query, 10);

        if (qdCount < 0
                || anCount < 0
                || nsCount < 0
                || arCount < 0) {
            return null;
        }

        if (qdCount > 1 || anCount != 0 || nsCount != 0) {
            return null;
        }

        int questionEnd = DNS_HEADER_SIZE;

        if (qdCount == 1) {
            questionEnd = findQuestionEnd(query);

            if (questionEnd < 0) {
                return null;
            }
        }

        EdnsInfo edns = null;

        if (arCount > 0) {
            edns = findEdnsInfo(
                    query,
                    questionEnd,
                    arCount
            );

            if (edns == null) {
                return null;
            }
        }

        ByteArrayOutputStream output =
                new ByteArrayOutputStream();

        try {

            // Transaction ID.
            output.write(query, 0, 2);

            // QR = 1.
            // Opcode dipertahankan.
            // RD dan CD dipertahankan.
            // RA = 0 karena tidak ada rekursi pada builder.
            // AD tidak diaktifkan.
            int responseFlags = FLAG_QR;

            responseFlags |= flags & FLAG_OPCODE;
            responseFlags |= flags & FLAG_RD;
            responseFlags |= flags & FLAG_CD;
            responseFlags |= rcode & 0x000F;

            writeShort(output, responseFlags);

            // Question Count.
            writeShort(output, qdCount);

            // Answer Count.
            writeShort(output, 0);

            // Authority Count.
            writeShort(output, 0);

            // Additional Count.
            writeShort(output, edns != null ? 1 : 0);

            // Salin Question Section.
            if (qdCount == 1) {
                output.write(
                        query,
                        DNS_HEADER_SIZE,
                        questionEnd - DNS_HEADER_SIZE
                );
            }

            // Tambahkan OPT Record baru.
            if (edns != null) {
                writeOptRecord(output, edns);
            }

            byte[] response = output.toByteArray();

            if (response.length > MAX_PACKET_SIZE) {
                return null;
            }

            return response;

        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Menentukan akhir Question Section.
     *
     * Format:
     * QNAME + QTYPE + QCLASS.
     *
     * Compression pointer tidak diterima pada query.
     */
    private static int findQuestionEnd(byte[] packet) {

        int position = DNS_HEADER_SIZE;
        int labelCount = 0;
        int wireNameLength = 1;

        while (position < packet.length) {

            int labelLength = packet[position] & 0xFF;
            position++;

            if (labelLength == 0) {
                break;
            }

            // Compression pointer atau label khusus ditolak.
            if ((labelLength & 0xC0) != 0) {
                return -1;
            }

            if (labelLength > 63
                    || labelLength > packet.length - position) {
                return -1;
            }

            wireNameLength += labelLength + 1;
            labelCount++;

            if (wireNameLength > 255 || labelCount > 127) {
                return -1;
            }

            position += labelLength;
        }

        if (position > packet.length
                || packet.length - position < 4) {
            return -1;
        }

        return position + 4;
    }

    /**
     * Mencari OPT Record pada Additional Section.
     *
     * Record selain OPT dilewati setelah struktur
     * dan panjangnya diperiksa.
     *
     * OPT harus:
     * - Hanya muncul satu kali.
     * - Memiliki owner root.
     * - Memiliki option TLV dengan panjang valid.
     */
    private static EdnsInfo findEdnsInfo(
            byte[] packet,
            int start,
            int recordCount) {

        if (start < DNS_HEADER_SIZE
                || start > packet.length
                || recordCount < 0) {
            return null;
        }

        int position = start;
        EdnsInfo result = null;

        for (int i = 0; i < recordCount; i++) {

            int ownerStart = position;

            NameInfo owner = skipName(packet, position);

            if (owner == null) {
                return null;
            }

            position = owner.nextPosition;

            // TYPE + CLASS + TTL + RDLENGTH.
            if (position > packet.length - 10) {
                return null;
            }

            int type = readUnsignedShort(packet, position);
            int recordClass = readUnsignedShort(
                    packet,
                    position + 2
            );

            long ttl = readUnsignedInt(packet, position + 4);

            int rdLength = readUnsignedShort(
                    packet,
                    position + 8
            );

            if (type < 0
                    || recordClass < 0
                    || rdLength < 0
                    || ttl < 0) {
                return null;
            }

            int rdataStart = position + 10;

            if (rdLength > packet.length - rdataStart) {
                return null;
            }

            int rdataEnd = rdataStart + rdLength;

            if (type == TYPE_OPT) {

                // OPT hanya boleh muncul satu kali.
                if (result != null) {
                    return null;
                }

                // Owner OPT harus root tanpa compression.
                if (owner.nextPosition != ownerStart + 1
                        || (packet[ownerStart] & 0xFF) != 0) {
                    return null;
                }

                // Validasi EDNS option.
                if (!validateEdnsOptions(
                        packet,
                        rdataStart,
                        rdataEnd)) {
                    return null;
                }

                // DO adalah bit 15 dari bagian flags EDNS.
                int ednsFlags = (int) ttl & 0xFFFF;
                boolean dnssecOk = (ednsFlags & 0x8000) != 0;

                result = new EdnsInfo(
                        recordClass,
                        dnssecOk
                );
            }

            position = rdataEnd;
        }

        // Tidak boleh ada byte yang tidak terhitung.
        if (position != packet.length) {
            return null;
        }

        return result;
    }

    /**
     * Membentuk OPT Record respons.
     *
     * Option dari query tidak disalin karena beberapa option
     * memiliki semantik request/response tersendiri.
     *
     * UDP payload size dipertahankan.
     * EDNS version response = 0.
     * DO dipertahankan.
     * RDLENGTH = 0.
     */
    private static void writeOptRecord(
            ByteArrayOutputStream output,
            EdnsInfo edns) throws IOException {

        // Root owner.
        output.write(0);

        // TYPE = OPT (41).
        writeShort(output, TYPE_OPT);

        // UDP payload size.
        writeShort(output, edns.udpPayloadSize);

        // Extended RCODE = 0.
        // EDNS version = 0.
        // DO dipertahankan.
        int ttl = edns.dnssecOk ? 0x00008000 : 0;

        writeInt(output, ttl);

        // RDLENGTH = 0.
        writeShort(output, 0);
    }

    /**
     * Memvalidasi EDNS option TLV.
     */
    private static boolean validateEdnsOptions(
            byte[] packet,
            int start,
            int end) {

        int position = start;

        while (position < end) {

            if (end - position < 4) {
                return false;
            }

            int optionLength = readUnsignedShort(
                    packet,
                    position + 2
            );

            if (optionLength < 0) {
                return false;
            }

            position += 4;

            if (optionLength > end - position) {
                return false;
            }

            position += optionLength;
        }

        return position == end;
    }

    /**
     * Melewati nama DNS pada Resource Record.
     * Mendukung compression pointer.
     */
    private static NameInfo skipName(
            byte[] packet,
            int start) {

        if (packet == null
                || start < DNS_HEADER_SIZE
                || start >= packet.length) {
            return null;
        }

        int position = start;
        int nextPosition = -1;
        int expandedLength = 1;
        int labels = 0;
        int jumps = 0;

        while (true) {

            if (position < 0 || position >= packet.length) {
                return null;
            }

            int length = packet[position] & 0xFF;

            if ((length & 0xC0) == 0xC0) {

                if (position + 1 >= packet.length) {
                    return null;
                }

                int pointer =
                        ((length & 0x3F) << 8)
                        | (packet[position + 1] & 0xFF);

                if (pointer < DNS_HEADER_SIZE
                        || pointer >= position
                        || pointer >= packet.length
                        || ++jumps > 32) {
                    return null;
                }

                if (nextPosition == -1) {
                    nextPosition = position + 2;
                }

                position = pointer;
                continue;
            }

            if ((length & 0xC0) != 0) {
                return null;
            }

            position++;

            if (length == 0) {

                if (nextPosition == -1) {
                    nextPosition = position;
                }

                break;
            }

            if (length > 63
                    || length > packet.length - position) {
                return null;
            }

            expandedLength += length + 1;

            if (expandedLength > 255 || ++labels > 127) {
                return null;
            }

            position += length;
        }

        return new NameInfo(nextPosition);
    }

    private static int readUnsignedShort(
            byte[] data,
            int offset) {

        if (data == null
                || offset < 0
                || offset > data.length - 2) {
            return -1;
        }

        return ((data[offset] & 0xFF) << 8)
                | (data[offset + 1] & 0xFF);
    }

    private static long readUnsignedInt(
            byte[] data,
            int offset) {

        if (data == null
                || offset < 0
                || offset > data.length - 4) {
            return -1;
        }

        return ((long) (data[offset] & 0xFF) << 24)
                | ((long) (data[offset + 1] & 0xFF) << 16)
                | ((long) (data[offset + 2] & 0xFF) << 8)
                | (long) (data[offset + 3] & 0xFF);
    }

    private static void writeShort(
            ByteArrayOutputStream output,
            int value) throws IOException {

        output.write((value >>> 8) & 0xFF);
        output.write(value & 0xFF);
    }

    private static void writeInt(
            ByteArrayOutputStream output,
            int value) throws IOException {

        output.write((value >>> 24) & 0xFF);
        output.write((value >>> 16) & 0xFF);
        output.write((value >>> 8) & 0xFF);
        output.write(value & 0xFF);
    }

    private static final class NameInfo {

        final int nextPosition;

        NameInfo(int nextPosition) {
            this.nextPosition = nextPosition;
        }
    }

    private static final class EdnsInfo {

        final int udpPayloadSize;
        final boolean dnssecOk;

        EdnsInfo(
                int udpPayloadSize,
                boolean dnssecOk) {

            this.udpPayloadSize = udpPayloadSize;
            this.dnssecOk = dnssecOk;
        }
    }
}
