# Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg)

**[Download from the Play Store](https://play.google.com/store/apps/details?id=org.amnezia.awg)**

This is an Android GUI for [AmneziaWG](https://amnezia.org/learn-more/31_amneziawg).

## wg-obfuscator fork (branch `wg-obfuscator`)

This fork adds a built-in [wg-obfuscator](https://github.com/ClusterM/wg-obfuscator) client (protocol
v1.6, STUN masking) and imports the configs of WireGuard Obfuscator Easy, including its two QR codes.
It installs as a separate app, `org.amnezia.awg.obfs`, next to the official one.

- **Newest build:** the [`obfs-latest`](https://github.com/artt652/amneziawg-android/releases/tag/obfs-latest)
  pre-release, rebuilt on every push to `wg-obfuscator`.
- **Releases:** tags `v*-obfs*` on [Releases](https://github.com/artt652/amneziawg-android/releases).

Both are built by `.github/workflows/obfs-apk.yml` (Go and Java tests of the obfuscator, then a signed
release APK). Builds from the same signing key update each other in place.

## Building

```
$ git clone --recurse-submodules https://github.com/amnezia-vpn/amneziawg-android
$ cd amneziawg-android
$ ./gradlew assembleRelease
```

macOS users may need [flock(1)](https://github.com/discoteq/flock).
