package com.bubudns.app;

import java.util.Arrays;

/**
 * BubuDNS - DNS Request Processor
 *
 * Alur:
 * 1. Menerima DNS query.
 * 2. Memvalidasi query.
 * 3. Memeriksa domain melalui DnsEngine.
 * 4. Domain diblokir: mengembalikan NXDOMAIN.
 * 5. Domain diizinkan: meneruskan ke upstream.
 * 6. Upstream gagal: mengembalikan SERVFAIL.
 *
 * Tidak menangani VPN atau pembacaan TUN.
 */
public final class DnsRequestProcessor {

    public interface UpstreamResolver {
        byte[] resolve(byte[] query) throws Exception;
    }

    public enum Status {
        BLOCKED,
        FORWARDED,
        INVALID,
        UPSTREAM_FAILED
    }

    public static final class ProcessResult {

        public final Status status;
        public final byte[] response;
        public final String domain;
        public final int queryType;

        private ProcessResult(
                Status status,
                byte[] response,
                String domain,
                int queryType) {

            this.status = status;

            this.response = response == null
                    ? null
                    : Arrays.copyOf(response, response.length);

            this.domain = domain;
            this.queryType = queryType;
        }

        public boolean hasResponse() {
            return response != null
                    && response.length >= 12;
        }
    }

    private final DnsEngine engine;
    private final UpstreamResolver upstreamResolver;

    public DnsRequestProcessor(
            DnsEngine engine,
            UpstreamResolver upstreamResolver) {

        if (engine == null) {
            throw new IllegalArgumentException(
                    "DnsEngine tidak boleh null"
            );
        }

        if (upstreamResolver == null) {
            throw new IllegalArgumentException(
                    "UpstreamResolver tidak boleh null"
            );
        }

        this.engine = engine;
        this.upstreamResolver = upstreamResolver;
    }

    /**
     * Memproses satu DNS query.
     */
    public ProcessResult process(byte[] request) {

        if (request == null
                || request.length < 12
                || request.length > 65535) {

            return result(
                    Status.INVALID,
                    null,
                    null,
                    0
            );
        }

        /*
         * Salinan menjaga data asli tetap stabil.
         */
        final byte[] originalRequest =
                Arrays.copyOf(request, request.length);

        final DnsPacketParser.DnsQuery query;

        try {

            query = DnsPacketParser.parse(originalRequest);

        } catch (Exception e) {

            return result(
                    Status.INVALID,
                    null,
                    null,
                    0
            );
        }

        if (query == null) {

            return result(
                    Status.INVALID,
                    null,
                    null,
                    0
            );
        }

        /*
         * Evaluasi domain melalui DNS Engine.
         */
        final DnsEngine.Result decision;

        try {

            decision = engine.evaluate(query.domain);

        } catch (Exception e) {

            return buildFailureResult(
                    originalRequest,
                    query
            );
        }

        if (decision == null
                || decision == DnsEngine.Result.INVALID) {

            return buildFailureResult(
                    originalRequest,
                    query
            );
        }

        /*
         * Domain diblokir.
         * Status BLOCKED hanya diberikan jika
         * respons NXDOMAIN berhasil dibuat.
         */
        if (decision == DnsEngine.Result.BLOCKED) {

            try {

                byte[] blockedResponse =
                        DnsPacketBuilder.buildBlockedResponse(
                                originalRequest
                        );

                if (blockedResponse == null
                        || blockedResponse.length < 12) {

                    return result(
                            Status.INVALID,
                            null,
                            query.domain,
                            query.queryType
                    );
                }

                return result(
                        Status.BLOCKED,
                        blockedResponse,
                        query.domain,
                        query.queryType
                );

            } catch (Exception e) {

                return result(
                        Status.INVALID,
                        null,
                        query.domain,
                        query.queryType
                );
            }
        }

        /*
         * Domain diizinkan.
         * Teruskan query ke upstream.
         */
        try {

            byte[] upstreamResponse =
                    upstreamResolver.resolve(
                            Arrays.copyOf(
                                    originalRequest,
                                    originalRequest.length
                            )
                    );

            if (!isValidUpstreamResponse(
                    originalRequest,
                    upstreamResponse,
                    query)) {

                return buildFailureResult(
                        originalRequest,
                        query
                );
            }

            return result(
                    Status.FORWARDED,
                    upstreamResponse,
                    query.domain,
                    query.queryType
            );

        } catch (Exception e) {

            return buildFailureResult(
                    originalRequest,
                    query
            );
        }
    }

    /**
     * Membentuk respons SERVFAIL secara aman.
     */
    private ProcessResult buildFailureResult(
            byte[] request,
            DnsPacketParser.DnsQuery query) {

        byte[] failureResponse = null;

        try {

            failureResponse =
                    DnsPacketBuilder.buildServerFailureResponse(
                            request
                    );

            if (failureResponse != null
                    && failureResponse.length < 12) {

                failureResponse = null;
            }

        } catch (Exception ignored) {
            failureResponse = null;
        }

        return result(
                Status.UPSTREAM_FAILED,
                failureResponse,
                query == null ? null : query.domain,
                query == null ? 0 : query.queryType
        );
    }

    /**
     * Memeriksa kecocokan respons upstream.
     */
    private boolean isValidUpstreamResponse(
            byte[] request,
            byte[] response,
            DnsPacketParser.DnsQuery query) {

        if (request == null
                || response == null
                || query == null
                || response.length < 12
                || response.length > 65535) {

            return false;
        }

        /*
         * Transaction ID harus sama.
         */
        int requestId = readUnsignedShort(
                request,
                0
        );

        int responseId = readUnsignedShort(
                response,
                0
        );

        if (requestId != responseId) {
            return false;
        }

        int flags = readUnsignedShort(
                response,
                2
        );

        /*
         * QR harus 1.
         */
        if ((flags & 0x8000) == 0) {
            return false;
        }

        /*
         * Opcode harus sama dengan query.
         */
        int responseOpcode =
                (flags >>> 11) & 0x0F;

        if (responseOpcode != query.opcode) {
            return false;
        }

        /*
         * Reserved Z bit harus nol.
         * AD dan CD tetap diperbolehkan.
         */
        if ((flags & 0x0040) != 0) {
            return false;
        }

        /*
         * Respons terpotong tidak boleh diteruskan.
         * TCP fallback ditangani DnsUpstreamClient.
         */
        if ((flags & 0x0200) != 0) {
            return false;
        }

        /*
         * Question Count harus tepat satu.
         */
        if (readUnsignedShort(response, 4) != 1) {
            return false;
        }

        /*
         * Periksa Question Section.
         */
        final DnsPacketParser.DnsQuery parsedResponse;

        try {

            parsedResponse =
                    DnsPacketParser.parseResponseQuestion(
                            response
                    );

        } catch (Exception e) {

            return false;
        }

        if (parsedResponse == null) {
            return false;
        }

        return query.domain.equalsIgnoreCase(
                    parsedResponse.domain
                )
                && query.queryType == parsedResponse.queryType
                && query.queryClass == parsedResponse.queryClass;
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

    private static ProcessResult result(
            Status status,
            byte[] response,
            String domain,
            int queryType) {

        return new ProcessResult(
                status,
                response,
                domain,
                queryType
        );
    }
}
