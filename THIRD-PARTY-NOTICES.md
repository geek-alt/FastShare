# Third-party notices

FastShare is source-available under the MIT + NO CLAUDE License (MITNC-1.0); see `LICENSE`. The license text follows the [MITNC-1.0 project](https://github.com/the-shop/mitnc).

## Android runtime

### ZXing core 3.5.3

- Project: https://github.com/zxing/zxing
- Maven: `com.google.zxing:core:3.5.3`
- License: Apache License 2.0
- Use: local QR generation/decoding for `ftx://pair` invitations on-device. No network service is used.

Copyright (c) 2007 ZXing authors. Licensed under the Apache License, Version 2.0.

### Android test dependencies (not shipped)

JUnit 4.13.2 (Eclipse Public License 1.0) and Gson 2.11.0 (Apache-2.0) are used only by the offline JVM tests.

## Native engine

The Rust workspace uses open-source crates pinned in `Cargo.lock`, including `rustls`, `aws-lc-rs`, `aws-lc-sys`, `rcgen`, `ring`, `quinn`, `tokio`, `rusqlite`, `blake3`, `zstd`, `sha2`, `x509-parser`, `mdns-sd`, `clap`, `serde`, `hex`, `base64`, `percent-encoding`, `socket2`, `anyhow`, `tempfile` and their transitive dependencies. Each crate remains under its own license (predominantly MIT / Apache-2.0); see its `Cargo.toml` and license files in the corresponding crates.io source package.

The optional Android ARM64 acceleration feature `sha2-asm` (RustCrypto asm-hashes) is MIT licensed:

```
Copyright (c) 2020 RustCrypto Developers
Copyright (c) 2017 Project Nayuki, Artyom Pavlov

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

AWS-LC and its Rust bindings provide TLS cryptography. See [the bundled AWS-LC license texts](docs/AWS-LC-LICENSES.txt).

## Windows desktop

The WPF application is compiled against Microsoft .NET Framework 4.8 and WPF assemblies supplied by Windows. It does not redistribute third-party WPF libraries. Viewing Windows media features and system QR display rely on Windows components. The app icon and artwork are original FastShare assets.
