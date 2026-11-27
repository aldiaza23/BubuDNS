package com.bubudns.app;

/**
 * BubuDNS - VPN Configuration
 *
 * Konfigurasi dasar interface VPN.
 * Tidak membuat atau mengaktifkan VPN secara langsung.
 */
public final class DnsVpnConfig {

    private final String interfaceAddress;
    private final int interfacePrefixLength;

    private final String virtualDnsAddress;
    private final int dnsPrefixLength;

    private final int mtu;

    private final boolean routeIPv4;
    private final boolean routeIPv6;

    public DnsVpnConfig(
            String interfaceAddress,
            int interfacePrefixLength,
            String virtualDnsAddress,
            int dnsPrefixLength,
            int mtu,
            boolean routeIPv4,
            boolean routeIPv6) {

        this.interfaceAddress = interfaceAddress;
        this.interfacePrefixLength = interfacePrefixLength;
        this.virtualDnsAddress = virtualDnsAddress;
        this.dnsPrefixLength = dnsPrefixLength;
        this.mtu = mtu;
        this.routeIPv4 = routeIPv4;
        this.routeIPv6 = routeIPv6;

        validate();
    }

    /**
     * Konfigurasi default BubuDNS.
     */
    public static DnsVpnConfig createDefault() {

        return new DnsVpnConfig(
                "10.0.0.1",
                32,
                "10.0.0.2",
                32,
                1500,
                true,
                false
        );
    }

    /**
     * Validasi seluruh konfigurasi.
     */
    private void validate() {

        if (!isValidIPv4(interfaceAddress)) {
            throw new IllegalArgumentException(
                    "Alamat interface VPN tidak valid"
            );
        }

        if (!isValidIPv4(virtualDnsAddress)) {
            throw new IllegalArgumentException(
                    "Alamat DNS virtual tidak valid"
            );
        }

        if (!isUsableUnicastIPv4(interfaceAddress)) {
            throw new IllegalArgumentException(
                    "Alamat interface harus berupa IPv4 unicast"
            );
        }

        if (!isUsableUnicastIPv4(virtualDnsAddress)) {
            throw new IllegalArgumentException(
                    "Alamat DNS virtual harus berupa IPv4 unicast"
            );
        }

        if (interfacePrefixLength < 1
                || interfacePrefixLength > 32) {

            throw new IllegalArgumentException(
                    "Prefix interface harus 1-32"
            );
        }

        if (dnsPrefixLength != 32) {

            throw new IllegalArgumentException(
                    "Prefix DNS virtual harus 32"
            );
        }

        if (interfaceAddress.equals(virtualDnsAddress)) {

            throw new IllegalArgumentException(
                    "Alamat interface dan DNS virtual tidak boleh sama"
            );
        }

        if (mtu < 576 || mtu > 9000) {

            throw new IllegalArgumentException(
                    "MTU harus antara 576 dan 9000"
            );
        }

        if (!routeIPv4) {

            throw new IllegalArgumentException(
                    "Routing IPv4 wajib aktif"
            );
        }

        if (routeIPv6) {

            throw new IllegalArgumentException(
                    "Routing IPv6 belum didukung"
            );
        }
    }

    /**
     * Memvalidasi format IPv4 desimal.
     * Tidak menerima oktet dengan nol di depan.
     */
    private static boolean isValidIPv4(
            String address) {

        if (address == null || address.isEmpty()) {
            return false;
        }

        String[] parts =
                address.split("\\.", -1);

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {

            if (part.isEmpty()
                    || part.length() > 3) {
                return false;
            }

            int value = 0;

            for (int i = 0; i < part.length(); i++) {

                char c = part.charAt(i);

                if (c < '0' || c > '9') {
                    return false;
                }

                value = value * 10 + (c - '0');
            }

            if (value > 255) {
                return false;
            }

            if (part.length() > 1
                    && part.charAt(0) == '0') {
                return false;
            }
        }

        return true;
    }

    /**
     * Menolak alamat khusus yang tidak layak
     * digunakan sebagai alamat unicast VPN.
     */
    private static boolean isUsableUnicastIPv4(
            String address) {

        if (!isValidIPv4(address)) {
            return false;
        }

        String[] parts =
                address.split("\\.");

        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int third = Integer.parseInt(parts[2]);
        int fourth = Integer.parseInt(parts[3]);

        // Unspecified dan jaringan 0.0.0.0/8.
        if (first == 0) {
            return false;
        }

        // Loopback 127.0.0.0/8.
        if (first == 127) {
            return false;
        }

        // Multicast 224.0.0.0/4.
        if (first >= 224 && first <= 239) {
            return false;
        }

        // Reserved 240.0.0.0/4 dan limited broadcast.
        if (first >= 240) {
            return false;
        }

        // Dokumentasi TEST-NET.
        if (first == 192
                && second == 0
                && third == 2) {
            return false;
        }

        if (first == 198
                && second == 51
                && third == 100) {
            return false;
        }

        if (first == 203
                && second == 0
                && third == 113) {
            return false;
        }

        // Benchmarking 198.18.0.0/15.
        if (first == 198
                && (second == 18 || second == 19)) {
            return false;
        }

        // Alamat tidak boleh berupa limited broadcast.
        if (first == 255
                && second == 255
                && third == 255
                && fourth == 255) {
            return false;
        }

        return true;
    }

    public String getInterfaceAddress() {
        return interfaceAddress;
    }

    public int getInterfacePrefixLength() {
        return interfacePrefixLength;
    }

    public String getVirtualDnsAddress() {
        return virtualDnsAddress;
    }

    public int getDnsPrefixLength() {
        return dnsPrefixLength;
    }

    public int getMtu() {
        return mtu;
    }

    public boolean isRouteIPv4Enabled() {
        return routeIPv4;
    }

    public boolean isRouteIPv6Enabled() {
        return routeIPv6;
    }

    public boolean isValid() {

        try {
            validate();
            return true;

        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
