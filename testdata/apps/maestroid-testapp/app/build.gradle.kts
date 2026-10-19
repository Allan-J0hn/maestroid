plugins {
    id("com.android.application")
}

android {
    namespace = "com.maestroid.testapp"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.maestroid.testapp"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "1.0-fixture"
    }

    signingConfigs {
        // Throwaway key committed on purpose so anyone can rebuild with the same certificate. Never trust it.
        create("fixture") {
            storeFile = file("../keystore/maestroid-testapp-THROWAWAY.jks")
            storePassword = "maestroid-test-only"
            keyAlias = "maestroid-fixture"
            keyPassword = "maestroid-test-only"
            enableV1Signing = false
            enableV2Signing = true
            enableV3Signing = false
            enableV4Signing = false
        }
    }

    buildTypes {
        release {
            // Unminified on purpose: class and method names must stay real for the expectations.
            optimization {
                enable = false
            }
            vcsInfo {
                include = false
            }
            signingConfig = signingConfigs.getByName("fixture")
        }
    }

    // No signing-block dependency metadata, so the APK only changes when its inputs change.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    // The planted findings are deliberate; lint would flag them during release builds.
    lint {
        checkReleaseBuilds = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
