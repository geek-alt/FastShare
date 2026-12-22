package com.fastshare.app;

import java.security.SecureRandom;
import java.util.Locale;

/** USB lab-only entry point: no network, saved identity, user approval or file operations. */
public final class DirectNativeSmoke {
    private DirectNativeSmoke() {}

    private static String freshPin() {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        StringBuilder session = new StringBuilder();
        for (byte b : nonce) session.append(String.format(Locale.ROOT, "%02x", b & 255));
        String response = NativeBridge.directCommand("open " + session);
        if (!response.matches("pin [a-f0-9]{64}") || response.matches("pin 0+")) {
            throw new IllegalStateException("temporary identity unavailable");
        }
        try {
            if (!NativeBridge.directCommand("invalid " + session).startsWith("error ")) {
                throw new IllegalStateException("invalid operation accepted");
            }
        } finally {
            if (NativeBridge.directCommand("close " + session).startsWith("error ")) {
                throw new IllegalStateException("close failed");
            }
        }
        return response;
    }

    public static void main(String[] args) throws java.io.IOException {
        if (args.length != 0 || !new java.io.File(".").getCanonicalFile()
                .getName().equals("com.fastshare.app.directlab")) {
            throw new IllegalStateException("requires the private lab working directory");
        }
        if (freshPin().equals(freshPin())) {
            throw new IllegalStateException("temporary identity reused");
        }
        System.out.println("PASS: Android JNI temporary identities and command validation");
    }
}