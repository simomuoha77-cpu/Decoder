# Build JUAN APK DECODE without downloading Gradle in Termux

This source package includes `.github/workflows/android-apk.yml`.

1. Extract `Decoder-main` and upload/push its contents to the `main` branch of `simomuoha77-cpu/Decoder` (preserve the `.github` folder at repository root).
2. On GitHub, open **Actions**.
3. Select **JUAN APK DECODE - Android Build**.
4. Select **Run workflow** if a push did not start a build, then run it on `main`.
5. Wait for the workflow to finish successfully.
6. Open the successful run and download the `JUAN-APK-DECODE-debug` artifact. It contains `app-debug.apk`.

Project version in this source: **2.8.0** (versionCode 9).

This is a source-code ZIP, not a precompiled APK. The GitHub Actions workflow builds the APK on GitHub-hosted Linux with Android SDK and Gradle 8.9, avoiding the large Gradle download on the Android phone.
