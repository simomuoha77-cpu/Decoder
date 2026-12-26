plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.juan.apkdecode"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.juan.apkdecode"
        minSdk = 23
        targetSdk = 35
        versionCode = 11
        versionName = "2.10.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests {
            // DexEngine's tests are pure byte-array logic and need no override. The JSON-based
            // tests (ProfileClassifier, JsonFragmentFinder) need the real org.json implementation
            // instead of the "Stub!" classes in android.jar, which is what the dependency below
            // provides on the unit test classpath.
            isReturnDefaultValues = true
        }
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20231013")
}
