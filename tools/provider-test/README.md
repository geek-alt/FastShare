# Device validation helpers

These tests use generated data only. Do not copy production keys to the test directories. All test identities must be disposable.

## Storage provider

Build the app's debug classes with `apps/android/gradlew.bat -p apps/android --offline :app:compileDebugJavaWithJavac`. From the repository root run `powershell -NoProfile -File tools/provider-test/build.ps1`. The output is a separate, development-signed fixture with no requested permissions. It registers a DocumentsProvider restricted to the Android system and uses the app's LocalStager classes with its own ContentResolver.

On an authorized test device with no existing `com.fastshare.providertrial` package, install the fixture APK, then run:

```text
adb -s SERIAL shell am instrument -w com.fastshare.providertrial/com.fastshare.app.ProviderTrial
```

Check for the explicit PASS message and instrumentation result -1. Uninstall only the temporary fixture after testing. This tests real provider calls. Vendor pickers, third-party providers, permission dialogs and destination export require manual testing.

## Native Windows transfer

After building the Windows binaries, compile `tools/NativeSmoke.cs` against FastShare.exe using the .NET Framework x64 compiler and put the resulting console executable next to FastShare.exe, ftx.exe and fastshare_engine.dll. Run it there. It creates temporary identities with the CLI and uses two concurrent DLL sessions on loopback. A nonzero transfer child process ID fails the test. The tests cover cancellation, decline, pin selection, acceptance, nested output and matching signed receipt names.
