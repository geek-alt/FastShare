# Third-party notices — FastShare Android app

The app uses the following third-party library, resolved from Maven Central by
Gradle (`apps/android/app/build.gradle.kts`):

## ZXing core 3.5.3

- Maven coordinate: `com.google.zxing:core:3.5.3`
- Source: https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.jar
- Project: https://github.com/zxing/zxing
- License: Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0)
- Use here: local QR decoding of Windows `ftx://pair` invitations inside the
  app (`QrLuminanceDecoder`, `PairScanActivity`). No network service, Google
  Play services or external scanner app is used; decoding happens on-device.

Copyright (c) 2007 ZXing authors. Licensed under the Apache License, Version 2.0;
you may obtain a copy of the License at
https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.

JUnit 4.13.2 (Eclipse Public License 1.0) and Gson 2.11.0 (Apache-2.0) are used
only for offline JVM tests and are not part of the runtime QR/pairing code.
