# MonoKey

An offline two-factor authenticator for Android with a read-only Windows companion. Generate codes on your phone and open an encrypted copy of your accounts on your PC.

[Download the latest release](https://github.com/7AsHole/MonoKey/releases/latest) · [Release notes](RELEASE.md)

## Install

| Platform | Release asset | Steps |
| --- | --- | --- |
| Android | `MonoKey-1.0.0-Android.apk` | Download the APK to your phone, open it and follow the Android installation prompts. |
| Windows x64 | `MonoKey-1.0.0-Windows-x64.zip` | Extract the whole archive and run `MonoKey.exe`. Keep the DLLs and data folder alongside it. |

Windows may require the Microsoft Visual C++ x64 runtime. The Windows executable is unsigned. Compare the SHA-256 hash of your download with the release checksum file before installing.

**Moving from the Android debug build?** The release has a separate app ID. Export a backup from the old app, import it in the release and verify your codes before uninstalling the old app.

## First use

1. On Android, tap **+** and scan a setup QR code or enter the issuer, account label and Base32 secret.
2. Check the settings and save. Tap a card to copy a code. The next code appears during the last few seconds.
3. Enable **Settings → App lock** to require device authentication on Android. Keep automatic time enabled.
4. Choose **Backup → Export encrypted JSON**. Use a unique password of at least 12 characters. Store it separately from the backup.
5. On another installation, choose **Open encrypted backup** and enter that password. Imports add missing accounts and skip existing matches.

## What works where

| Feature | Android | Windows |
| --- | --- | --- |
| TOTP, search, category filters, copy and OLED dark mode | Yes | Yes |
| QR scanning, manual entry and account editing | Yes | No |
| Encrypted backup import and persistent local storage | Yes | Yes |
| Export, HOTP counter advancement and app lock | Yes | No |

Standard TOTP uses 6 digits, SHA-1 and a 30-second interval. MonoKey also supports 8 digits, SHA-256, SHA-512, HOTP and manual Steam Guard entries with Base32 keys.

## Privacy and recovery

- No cloud sync. Export a new backup after changes. Keep provider recovery codes separately. A lost backup password cannot be reset.
- Android uses Keystore-backed secure storage and blocks screenshots. Windows uses encrypted storage tied to your Windows user. Anyone with access to that unlocked session can view saved codes. Use **Backup → Clear accounts on this PC** to remove the local copy.
- Backup encryption uses AES-256-GCM and PBKDF2-HMAC-SHA256 with 600,000 iterations. The master password is not saved. Copied codes may remain in clipboard history.
- A stale HOTP backup may require resynchronization with the provider. Test recovery before relying on MonoKey as your only authenticator.

## Build from source

Use Flutter with Dart 3.13.7 or compatible, plus the Android SDK or Visual Studio with Desktop development with C++.

```sh
flutter pub get
flutter analyze
flutter test
flutter build windows --release
flutter build apk --release
```

Android release signing expects your own PKCS12 keystore at `~/.monokey-signing/release.p12` with alias `monokey` and its shared store/key password in `~/.monokey-signing/password.txt`. Keep both outside Git. For local development use `flutter run`.

Build outputs are in `build/windows/x64/runner/Release/` and `build/app/outputs/flutter-apk/`.
