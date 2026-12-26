# JUAN APK DECODE v2.10.0

## Changes
- Added **SCAN INSTALLED APP** to select an already-installed application and scan its installed base APK.
- Reused the existing bounded APK analysis pipeline for selected APK files and installed APK files.
- Retained TXT/JSON selection and MM TUNNEL-style JSON export.
- Version bumped to 2.10.0 (versionCode 11).

## Scope and limitations
- Installed-app scanning reads the installed APK package file. It does not execute the target app, inspect its private runtime memory, intercept live network traffic, bypass TLS pinning, or extract protected runtime secrets.
- Static scanning can identify update endpoints and public configuration documents. Existing automatic fetching is limited to eligible public HTTPS documents; app-specific authenticated update APIs may require legitimate access and further protocol analysis.
- Connection logs are evidence of connection stages, not proof that private server credentials are exposed.
- JUAN exports only actual profile-shaped data it recovers; it does not fabricate hosts, passwords, keys, or payloads.
