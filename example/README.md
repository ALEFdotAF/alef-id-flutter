# ALEF ID host-app examples

These files are integration examples, not a generated runnable Android/iOS host project. Replace the `alef.af` host, `com.example.app`, `TEAMID`, and signing fingerprint placeholders. Register the exact callback and post-logout callback URIs with the ALEF ID public native client.

- `lib/main.dart`: client lifecycle, restore/recovery, login, profile, and logout.
- `android/app/src/main/AndroidManifest.xml`: AppAuth receiver with App Link and custom-scheme alternatives. Select the alternative matching the runtime redirect and remove the unused filter.
- `android/app/build.gradle.kts.snippet`: custom-scheme placeholder alternative.
- `ios/Runner/Info.plist`: custom-scheme registration.
- `ios/Runner/Runner.entitlements`: universal-link associated domain.
- `association-hosting/.well-known/assetlinks.json`: Android association hosted on the callback HTTPS origin.
- `association-hosting/.well-known/apple-app-site-association`: iOS association hosted on the callback HTTPS origin without a `.json` suffix.

Association files must be valid JSON served directly over HTTPS with `application/json`, without redirects. Use release signing identities for production. Native builds and device association validation must be performed in the host application's own Flutter/Android/iOS environment.
