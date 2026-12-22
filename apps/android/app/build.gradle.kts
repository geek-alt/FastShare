plugins {
    id("com.android.application")
}

android {
    namespace = "com.fastshare.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.fastshare.app"
        minSdk = 26
        targetSdk = 37
        versionCode = 11
        versionName = "0.6.0-dev"
    }

    buildTypes {
        debug {
            if (providers.gradleProperty("directLab").isPresent) applicationIdSuffix = ".directlab"
        }
        release {
            isMinifyEnabled = false
        }
        // Regular application ID and main sources only. Local update for
        // installations already signed by the developer's Android debug key.
        create("localUpdate") {
            initWith(getByName("release"))
            signingConfig = signingConfigs.getByName("debug")
            isDebuggable = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // Local in-app QR decoding for Windows ftx://pair invitations (pure Java, no play services).
    implementation("com.google.zxing:core:3.5.3")
    // Offline JVM regression tests.
    testImplementation("junit:junit:4.13.2")
    testImplementation("com.google.code.gson:gson:2.11.0")
}
