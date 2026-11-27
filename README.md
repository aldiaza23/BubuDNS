# BubuDNS

BubuDNS Master V4.

## GitHub Actions

Workflow `.github/workflows/build-test.yml` digunakan untuk membangun APK Debug untuk pengujian.

- Pemicu: push ke branch `main` atau `workflow_dispatch`.
- Java: 17.
- Android SDK: 35.
- Build: `assembleDebug`.
- Artifact: `BubuDNS-Master-V4-Test`.
- Masa simpan artifact: 14 hari.

APK tersedia pada bagian Artifacts di hasil workflow GitHub Actions.
