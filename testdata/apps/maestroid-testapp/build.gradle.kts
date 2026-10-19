// Versions are pinned; changing any of them changes the APK and needs a rebaseline (see README.md).
plugins {
    id("com.android.application") version "9.4.0" apply false
    // AGP 9 compiles Kotlin itself (built-in Kotlin); this line only pins the Kotlin Gradle plugin version it uses.
    id("org.jetbrains.kotlin.android") version "2.3.20" apply false
}
