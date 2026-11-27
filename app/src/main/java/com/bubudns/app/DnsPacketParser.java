package com.bubudns.app;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * BubuDNS - DNS Packet Parser
 *
 * Membaca DNS query dan DNS response.
 *
 * Fitur:
 * - Validasi header DNS.
 * - Mendukung QNAME biasa pada query.
 * - Mendukung compression pointer pada response.
 * - Mendukung dan memvalidasi Additional Records.
 * - Mendukung EDNS(0) OPT Record dan option TLV.
 * - Menolak reserved Z bit.
 * - Mempertahankan AD dan CD flag.
 * - Menyimpan salinan paket asli secara defensif.
 */
public final class DnsPacketParser {

    private static final int DNS_HEADER_SIZE = 12;
    private static final int DNS_MIN_QUERY_SIZE = 17;

    private static final int DNS_TYPE_OPT = 41;

    private static final int FLAG_QR = 0x8000;
    private static final int FLAG_OPCODE = 0x7800;
    private static final int FLAG_RESERVED_Z = 0x0040;

    private DnsPacketParser() {
        // Utility class
    }

    /**
     * Membaca DNS query dari paket masuk.
     *
     * Query harus memiliki:
     * - QR = 0
     * - Opcode standar
     * - QDCOUNT = 1
     * - ANCOUNT = 0
     * - NSCOUNT = 0
     *
     * Additional Records diperiksa agar EDNS(0)
     * dapat diterima dengan aman.
     */
    public static DnsQuery parse(byte[] packet) {

        if (packet == null
                || packet.length < DNS_MIN_QUERY_SIZE
                || packet.length > 65535) {
            return null;
        }

        int flags = readUnsignedShort(packet, 2);
        int questionCount = readUnsignedShort(packet, 4);
        int answerCount = readUnsignedShort(packet, 6);
        int authorityCount = readUnsignedShort(packet, 8);
        int additionalCount = readUnsignedShort(packet, 10);

        if (flags < 0
                || questionCount < 0
                || answerCount < 0
                || authorityCount < 0
                || additionalCount < 0) {
            return null;
        }

        // Paket harus berupa query.
        if ((flags & FLAG_QR) != 0) {
            return null;
        }

        // Hanya opcode standar.
        if ((flags & FLAG_OPCODE) != 0) {
            return null;
        }

        // Reserved Z bit harus nol.
        // AD dan CD bukan reserved bit.
        if ((flags & FLAG_RESERVED_Z) != 0) {
            return null;
        }

        if (questionCount != 1
                || answerCount != 0
                || authorityCount != 0) {
            return null;
        }

        NameResult name = decodeName(
                packet,
                DNS_HEADER_SIZE,
                false,
                false
        );

        if (name == null) {
            return null;
        }

        int questionEnd = name.nextPosition + 4;

        if (questionEnd > packet.length) {
            return null;
        }

        int queryType = readUnsignedShort(
                packet,
                name.nextPosition
        );

        int queryClass = readUnsignedShort(
                packet,
                name.nextPosition + 2
        );

        // BubuDNS saat ini memproses DNS class IN.
        if (queryType <= 0 || queryClass != 1) {
            return null;
        }

        // Validasi Additional Section, termasuk EDNS(0).
        if (!validateAdditionalRecords(
                packet,
                questionEnd,
                additionalCount)) {
            return null;
        }

        return new DnsQuery(
                readUnsignedShort(packet, 0),
                flags,
                (flags >>> 11) & 0x0F,
                (flags & 0x0100) != 0,
                name.domain,
                queryType,
                queryClass,
                questionEnd,
                packet.clone()
        );
    }

    /**
     * Alias untuk pemanggil parseQuery().
     */
    public static DnsQuery parseQuery(byte[] packet) {
        return parse(packet);
    }

    /**
     * Membaca Question dari DNS response upstream.
     *
     * Mendukung compression pointer pada QNAME.
     *
     * Validasi keseluruhan response tetap menjadi
     * tanggung jawab DnsRequestProcessor.
     */
    public static DnsQuery parseResponseQuestion(byte[] packet) {

        if (packet == null
                || packet.length < DNS_MIN_QUERY_SIZE
                || packet.length > 65535) {
            return null;
        }

        int flags = readUnsignedShort(packet, 2);
        int questionCount = readUnsignedShort(packet, 4);

        if (flags < 0 || questionCount != 1) {
            return null;
        }

        // Harus merupakan response.
        if ((flags & FLAG_QR) == 0) {
            return null;
        }

        // Hanya opcode standar.
        if ((flags & FLAG_OPCODE) != 0) {
            return null;
        }

        // Reserved Z bit harus nol.
        if ((flags & FLAG_RESERVED_Z) != 0) {
            return null;
        }

        NameResult name = decodeName(
                packet,
                DNS_HEADER_SIZE,
                true,
                false
        );

        if (name == null) {
            return null;
        }

        int questionEnd = name.nextPosition + 4;

        if (questionEnd > packet.length) {
            return null;
        }

        int queryType = readUnsignedShort(
                packet,
                name.nextPosition
        );

        int queryClass = readUnsignedShort(
                packet,
                name.nextPosition + 2
        );

        if (queryType <= 0 || queryClass <= 0) {
            return null;
        }

        return new DnsQuery(
                readUnsignedShort(packet, 0),
                flags,
                (flags >>> 11) & 0x0F,
                (flags & 0x0100) != 0,
                name.domain,
                queryType,
                queryClass,
                questionEnd,
                packet.clone()
        );
    }

    /**
     * Memvalidasi Additional Section.
     *
     * Record umum diperiksa batas strukturnya.
     * OPT Record diperiksa secara khusus.
     *
     * OPT:
     * - TYPE = 41
     * - Owner harus root
     * - Hanya boleh ada satu OPT Record
     * - Option TLV harus memiliki panjang valid
     */
    private static boolean validateAdditionalRecords(
            byte[] packet,
            int start,
            int recordCount) {

        if (packet == null
                || start < DNS_HEADER_SIZE
                || start > packet.length
                || recordCount < 0) {
            return false;
        }

        int position = start;
        boolean optFound = false;

        for (int i = 0; i < recordCount; i++) {

            NameResult owner = decodeName(
                    packet,
                    position,
                    true,
                    true
            );

            if (owner == null) {
                return false;
            }

            position = owner.nextPosition;

            // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
            if (position > packet.length - 10) {
                return false;
            }

            int recordType = readUnsignedShort(
                    packet,
                    position
            );

            int rdLength = readUnsignedShort(
                    packet,
                    position + 8
            );

            if (recordType < 0 || rdLength < 0) {
                return false;
            }

            int rdataStart = position + 10;

            if (rdLength > packet.length - rdataStart) {
                return false;
            }

            int rdataEnd = rdataStart + rdLength;

            if (recordType == DNS_TYPE_OPT) {

                // OPT hanya boleh satu kali.
                if (optFound) {
                    return false;
                }

                // Owner OPT harus root.
                if (!owner.domain.isEmpty()) {
                    return false;
                }

                optFound = true;

                if (!validateEdnsOptions(
                        packet,
                        rdataStart,
                        rdataEnd)) {
                    return false;
                }
            }

            position = rdataEnd;
        }

        // Tidak boleh ada data tambahan yang tidak terhitung.
        return position == packet.length;
    }

    /**
     * Memvalidasi daftar EDNS option dalam RDATA OPT.
     *
     * Format setiap option:
     * OPTION-CODE  : 2 byte
     * OPTION-LENGTH: 2 byte
     * OPTION-DATA  : sesuai panjang
     */
    private static boolean validateEdnsOptions(
            byte[] packet,
            int start,
            int end) {

        if (packet == null
                || start < 0
                || end < start
                || end > packet.length) {
            return false;
        }

        int position = start;

        while (position < end) {

            // Setiap option minimal memiliki 4 byte header.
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
     * Mendekode nama domain DNS.
     *
     * allowCompression:
     * Mengizinkan compression pointer.
     *
     * allowRoot:
     * Mengizinkan root name kosong.
     * Digunakan untuk owner OPT Record.
     */
    private static NameResult decodeName(
            byte[] packet,
            int start,
            boolean allowCompression,
            boolean allowRoot) {

        if (packet == null
                || start < DNS_HEADER_SIZE
                || start >= packet.length) {
            return null;
        }

        StringBuilder domain = new StringBuilder();
        Set<Integer> visited = new HashSet<>();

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

            // Compression pointer.
            if ((length & 0xC0) == 0xC0) {

                if (!allowCompression
                        || position + 1 >= packet.length) {
                    return null;
                }

                int pointer =
                        ((length & 0x3F) << 8)
                        | (packet[position + 1] & 0xFF);

                // Pointer harus mengarah ke bagian sebelumnya.
                if (pointer < DNS_HEADER_SIZE
                        || pointer >= position
                        || pointer >= packet.length
                        || ++jumps > 32
                        || !visited.add(pointer)) {
                    return null;
                }

                if (nextPosition == -1) {
                    nextPosition = position + 2;
                }

                position = pointer;
                continue;
            }

            // Bentuk label selain label biasa tidak valid.
            if ((length & 0xC0) != 0) {
                return null;
            }

            position++;

            // Terminator nama domain.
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

            if (domain.length() > 0) {
                domain.append('.');
            }

            for (int i = 0; i < length; i++) {

                int value = packet[position++] & 0xFF;

                // Hanya menerima karakter ASCII yang dapat dibaca.
                if (value < 33 || value > 126) {
                    return null;
                }

                // Titik di dalam label akan membuat representasi
                // nama domain menjadi ambigu.
                if (value == '.') {
                    return null;
                }

                domain.append((char) value);
            }
        }

        if (domain.length() == 0 && !allowRoot) {
            return null;
        }

        return new NameResult(
                domain.toString().toLowerCase(Locale.ROOT),
                nextPosition
        );
    }

    /**
     * Membaca unsigned 16-bit integer
     * dalam urutan network byte.
     */
    private static int readUnsignedShort(
            byte[] packet,
            int offset) {

        if (packet == null
                || offset < 0
                || offset > packet.length - 2) {
            return -1;
        }

        return ((packet[offset] & 0xFF) << 8)
                | (packet[offset + 1] & 0xFF);
    }

    /**
     * Hasil dekode nama domain.
     */
    private static final class NameResult {

        final String domain;
        final int nextPosition;

        NameResult(String domain, int nextPosition) {
            this.domain = domain;
            this.nextPosition = nextPosition;
        }
    }

    /**
     * Data hasil parsing DNS.
     *
     * Nama dan tipe field dipertahankan agar kompatibel
     * dengan DnsRequestProcessor dan komponen lain.
     */
    public static final class DnsQuery {

        public final int transactionId;
        public final int flags;
        public final int opcode;
        public final boolean recursionDesired;
        public final String domain;
        public final int queryType;
        public final int queryClass;
        public final int questionEnd;
        public final byte[] originalPacket;

        private DnsQuery(
                int transactionId,
                int flags,
                int opcode,
                boolean recursionDesired,
                String domain,
                int queryType,
                int queryClass,
                int questionEnd,
                byte[] originalPacket) {

            this.transactionId = transactionId;
            this.flags = flags;
            this.opcode = opcode;
            this.recursionDesired = recursionDesired;
            this.domain = domain;
            this.queryType = queryType;
            this.queryClass = queryClass;
            this.questionEnd = questionEnd;
            this.originalPacket = originalPacket;
        }
    }
}
