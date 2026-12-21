# Android phone pairing check

Run `powershell -NoProfile -File tools/phone_peers/run.ps1` from this repository on Windows with Java 17, the Rust toolchain, and the Gradle cache from an Android build. The check builds the desktop JNI library and compiles the production Java bridge, identity store, QR encoder and camera-frame decoder. Test files, journals and both test identities live in a fresh temporary directory, removed after the process exits.

The test uses the non-Android JNI loopback allowance and two independent identities. It exercises cancel, duplicate host refusal, idle TLS deadline, declines on either side, mutual code matching, reloaded names and pins, stale invitation rejection, file decline, and two accepted transfers with independent SHA-256. It never uses the production trust store or LAN. It does not cover Android OS permissions, camera focus, radio coexistence or two physical screens.

## Optional physical host test

Only with permission to test the USB-attached OnePlus 12 on trusted Wi-Fi, run `powershell -NoProfile -File tools/phone_peers/oneplus-wifi.ps1 -RunOnPhone` after the desktop check and Android native build. Requires Android SDK 37 and build-tools 36.0.0. This test pushes a temporary dex file and the ARM64 JNI library to a unique shell-owned directory. It uses USB for control including an ephemeral invitation and SAS matching, and Wi-Fi for TLS pairing and a 4,000,003-byte generated file. Test consent is restricted to that temporary peer and fixture. Independent hashes must match. The script removes its temporary files on normal exit or handled failure. This does not grant permissions or use the installed app's keys.
