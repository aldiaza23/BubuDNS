# BubuDNS

Aplikasi Android untuk perlindungan DNS melalui VPN lokal
dan penyaringan domain menggunakan blocklist.

## Fitur

- Layanan DNS melalui VPN lokal Android.
- Pemrosesan paket DNS.
- Penyaringan domain berdasarkan blocklist.
- Pengunduhan dan validasi enam database.
- Pencatatan aktivitas otomatis melalui BubuLog.
- Informasi donasi di dalam aplikasi.

## Database

Folder database berisi enam daftar domain:

| File | Kategori |
|---|---|
| ads.txt | Iklan |
| tracker.txt | Pelacak |
| telemetry.txt | Telemetri |
| phishing.txt | Phishing |
| malware.txt | Malware |
| scam.txt | Penipuan |

## Persyaratan Build

- JDK 17
- Android SDK Platform 35
- Gradle Wrapper 8.13

## Build

Linux atau macOS: `./gradlew assembleDebug`

Windows: `gradlew.bat assembleDebug`

Lokasi APK debug:

`app/build/outputs/apk/debug/app-debug.apk`

## Struktur Proyek

    BubuDNS/
    ├── app/
    │   ├── src/main/
    │   │   ├── java/com/bubudns/app/
    │   │   ├── res/
    │   │   └── AndroidManifest.xml
    │   └── build.gradle.kts
    ├── database/
    │   ├── ads.txt
    │   ├── tracker.txt
    │   ├── telemetry.txt
    │   ├── phishing.txt
    │   ├── malware.txt
    │   └── scam.txt
    ├── gradle/wrapper/
    ├── .gitignore
    ├── build.gradle.kts
    ├── gradle.properties
    ├── gradlew
    ├── gradlew.bat
    ├── README.md
    └── settings.gradle.kts

## Catatan

- Pertahankan format database agar tetap kompatibel.
- File lokal, cache, hasil build, dan keystore tidak disertakan.
- Lisensi dan atribusi akan ditentukan setelah audit
  asal-usul kode dan sumber database.
