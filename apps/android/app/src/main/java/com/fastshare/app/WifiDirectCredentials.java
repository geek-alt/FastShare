package com.fastshare.app;

import java.util.Random;

/**
 * Ephemeral credentials for explicitly configured Wi-Fi Direct groups. Values are
 * generated in memory, never logged or reported, and held only as long as the
 * framework group needs a scoped ownership comparison.
 *
 * <p>API 37 {@code WifiP2pConfig.Builder.setNetworkName} requires a
 * {@code DIRECT-xy...} prefix (x,y alphanumeric), at most 32 UTF-8 bytes.
 * {@code setPassphrase} requires printable ASCII; 20 alphanumeric characters
 * satisfy the documented 8..63 range for legacy/R1-R2 compatible PCC modes.
 */
final class WifiDirectCredentials {
    private static final String ALPHANUM =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    static final String SSID_PREFIX = "DIRECT-";
    static final int SSID_RANDOM_CHARS = 16;
    static final int PASSPHRASE_LENGTH = 20;
    static final int MAX_SSID_BYTES = 32;
    static final int MIN_PASSPHRASE_LENGTH = 8;
    static final int MAX_PASSPHRASE_LENGTH = 63;

    static final class Credentials {
        final String networkName;
        final String passphrase;

        Credentials(String networkName, String passphrase) {
            this.networkName = networkName;
            this.passphrase = passphrase;
        }
    }

    private WifiDirectCredentials() {
    }

    static Credentials generate(Random random) {
        if (random == null) {
            throw new IllegalArgumentException("random_required");
        }
        String networkName = SSID_PREFIX + randomString(random, SSID_RANDOM_CHARS);
        String passphrase = randomString(random, PASSPHRASE_LENGTH);
        return new Credentials(networkName, passphrase);
    }

    private static String randomString(Random random, int length) {
        StringBuilder out = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            out.append(ALPHANUM.charAt(random.nextInt(ALPHANUM.length())));
        }
        return out.toString();
    }
}
