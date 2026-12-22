# ALEF ID Flutter SDK — `alef_id` (0.1.0)

**Package:** `alef_id` · **Version:** `0.1.0` · **Runtime:** Flutter 3.44+ / Dart 3.12+ · **License:** MIT

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `alef_id` |
| Version | `0.1.0` |
| Runtime | Flutter 3.44+ / Dart 3.12+ |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-flutter` |
| Brand and login elements | [`BRAND.md`](BRAND.md) |
| License | MIT |

## Contents

- [Requirements and installation](#requirements-and-installation)
- [Initialize and restore](#initialize-and-restore)
  - [Login and callback handling](#login-and-callback-handling)
  - [Profile, refresh, and revocation](#profile-refresh-and-revocation)
  - [Logout](#logout)
- [Android callback setup](#android-callback-setup)
  - [App Link](#app-link)
  - [Private-use custom scheme](#private-use-custom-scheme)
- [iOS callback setup](#ios-callback-setup)
  - [Universal link](#universal-link)
  - [Private-use custom scheme](#private-use-custom-scheme)
- [Login button widget](#login-button-widget)
- [Secure storage and UI state](#secure-storage-and-ui-state)
- [Upgrading](#upgrading)
- [Development verification](#development-verification)
  - [Live integration — NOT RUN](#live-integration-not-run)
- [License](#license)

## Requirements and installation

- Dart 3.12+ and Flutter 3.44+.
- Android API 23+ and the deployment targets required by the current Flutter and plugin releases.
- An ALEF ID **public native client** with exact redirect and post-logout redirect URIs. Never put a client secret in a Flutter application.

For a published release:

```sh
flutter pub add alef_id
```

For a source checkout:

```yaml
dependencies:
  alef_id:
    git:
      url: https://github.com/ALEFdotAF/alef-id-flutter.git
      ref: main
```

Then run `flutter pub get`.

## Initialize and restore

```dart
import 'package:alef_id/alef_id.dart';

final alefId = AlefIdClient(
  AlefIdConfig(
    issuer: Uri.parse('https://id.api.alef.af'),
    clientId: 'your-public-native-client-id',
    redirectUri: Uri.parse('https://alef.af/oauth/callback'),
    postLogoutRedirectUri: Uri.parse('https://alef.af/logout/callback'),
  ),
);

await alefId.restore();
// On Android, call this after restore to recover an AppAuth callback received
// while the host Activity was being recreated.
final recoveredSession = await alefId.resumePendingAuthorization();
```

Call `dispose()` when the client is permanently discarded. One client instance owns one stored session; do not share it between different issuer/client/redirect configurations.

### Login and callback handling

```dart
try {
  final session = await alefId.login(
    options: AlefLoginOptions(promptValues: <String>['login']),
  );
  print(session.tokens.accessTokenExpirationDateTime);
} on AlefIdCancelledException {
  // Closing the system browser is a normal, recoverable outcome.
} on AlefIdCallbackException catch (error) {
  // stateMismatch, nonceMismatch, or callbackMismatch: fail closed.
  print(error.code);
} on AlefIdException catch (error) {
  print(error.code);
}
```

Do **not** build a callback URI from route parameters and do not exchange a code from a deep-link listener yourself. AppAuth receives the native callback and checks the exact registered redirect and state. The SDK then exchanges the authorization code in Dart with `AlefIdHttpClient` (`followRedirects = false`) and validates the RS256 ID token against the issuer JWKS, including nonce, issuer, audience, `azp`, expiry, and subject. This package deliberately exposes no `handleCallback(Uri)` token-exchange shortcut. `resumePendingAuthorization()` completes an authorization callback retained by AppAuth after Android activity recreation by using the pending nonce and client binding stored before launch; it returns `null` when none exists.

### Profile, refresh, and revocation

```dart
final profile = await alefId.fetchProfile();
print(profile.subject);

final rotated = await alefId.refresh();
await alefId.revoke(tokenType: AlefTokenType.accessToken);
```

`fetchProfile()` refreshes an expired access token when a refresh token is available and binds UserInfo `sub` to the stored validated subject. The SDK verifies RS256 ID-token signatures with the issuer JWKS; it does not trust an unsigned claims payload.

`refresh()` posts to the discovered token endpoint from Dart, preserves an unrotated refresh token and ID token, validates a returned ID token against the previously signed-in issuer and subject, and securely stores the rotated session. `revoke()` revokes a credential from the current secure session and does not clear local state.

### Logout

```dart
try {
  await alefId.logout();
} on AlefIdLogoutException catch (error) {
  // In-memory credentials were cleared and secure deletion was attempted.
  // Inspect typed failures without logging tokens or provider response bodies.
  print(error.revocationError?.code);
  print(error.endSessionError?.code);
}
```

Logout attempts refresh-token and access-token revocation and, when advertised and available, AppAuth RP-initiated end-session in the system browser. It clears in-memory credentials and attempts secure deletion even if a remote step fails. A `storageError` means secure deletion itself failed and the host must surface a reauthentication/retry path. Set `revokeTokens: false` or `endSession: false` only when the host intentionally omits that step. Revocation cannot invalidate an already-issued self-contained access token before expiry.

## Android callback setup

Choose the exact URI registered for the native client. An HTTPS App Link is preferred; a private-use custom scheme is supported as an alternative.

### App Link

1. Use a redirect such as `https://alef.af/oauth/callback`.
2. Merge `example/android/app/src/main/AndroidManifest.xml` into the host app. Its `net.openid.appauth.RedirectUriReceiverActivity` has an `android:autoVerify="true"` HTTPS intent filter with the exact host and path.
3. Replace `alef.af` and `/oauth/callback`; do not add wildcards or a different runtime URI.
4. Serve `example/association-hosting/.well-known/assetlinks.json` at `https://alef.af/.well-known/assetlinks.json`, replacing the package name and SHA-256 signing-certificate fingerprint.
5. The association file must be HTTPS, valid JSON, directly reachable without redirects, and served as `application/json`. Verify the release signing fingerprint, not only a debug fingerprint.

### Private-use custom scheme

1. Use a redirect such as `com.example.app:/oauth2redirect` and register that exact value.
2. Set `appAuthRedirectScheme` in the host Android Gradle configuration as shown in `example/android/app/build.gradle.kts.snippet`.
3. Alternatively, use the custom-scheme intent filter in the example manifest instead of the Gradle placeholder. Keep the scheme lowercase.

Do not configure both callback examples with different values at runtime. AppAuth's receiver must match the single `redirectUri` passed to `AlefIdConfig`.

## iOS callback setup

### Universal link

1. Use `https://alef.af/oauth/callback` as the exact redirect URI.
2. Add `applinks:alef.af` to the host target's associated-domains entitlement, as in `example/ios/Runner/Runner.entitlements`, and enable **Associated Domains** in the Apple Developer portal.
3. Serve `example/association-hosting/.well-known/apple-app-site-association` at `https://alef.af/.well-known/apple-app-site-association` (no `.json` suffix), replacing `TEAMID` and the bundle ID.
4. Serve it over HTTPS as `application/json`, without redirects. Install the app after changing AASA so iOS refreshes its association cache.

### Private-use custom scheme

Merge the `CFBundleURLTypes` entry from `example/ios/Runner/Info.plist` and use the matching `com.example.app:/oauth2redirect` runtime URI. Universal links use associated domains, not `CFBundleURLTypes`.

## Login button widget

`AlefLoginButton` is a Material 3 widget built on `AlefIdBuilder` and the client's `AlefAuthState`:

- `AlefAuthInitial` / `AlefAuthLoading`: disabled busy button showing the localized checking label;
- `AlefUnauthenticated`: branded continue button with the ALEF mark drawn by `AlefMarkPainter` (no asset or SVG dependency);
- `AlefAuthenticated`: profile card with the ALEF mark and **ALEF ID** badge, avatar/initials, display name and email from `session.profile`, the localized signed-in line, continue action, and an optional sign-out action.

The widget supports English, Pashto, Dari, Russian, and Simplified Chinese. Pass `locale` as an `AlefLocale` or language tag to force a language (`'da'` is Dari). When `locale` is omitted, the widget uses `Localizations.maybeLocaleOf(context)` or the platform locale: `ps*` is Pashto, `fa-AF` and `prs*` are Dari, device `da`/`da-*` is Danish and maps to English, `ru*` is Russian, `zh`/`zh-Hans*`/`zh-CN` is Simplified Chinese, and other tags including `zh-Hant`, `zh-TW`, `zh-HK`, and `zh-MO` map to English. Pashto and Dari wrap the widget in RTL `Directionality`. Profile pictures are rendered only for `https` URLs with a host.

```dart
AlefLoginButton(
  client: client,
  locale: AlefLocale.da,
  showLogout: true,
  onContinue: (profile) => Navigator.of(context).pushReplacementNamed('/home'),
  onError: (error) => debugPrint(error.toString()),
)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `client` | `AlefIdClient` | required | Client whose state drives the widget. |
| `onContinue` | `void Function(AlefProfile?)?` | none | Adds the localized continue action. |
| `onError` | `void Function(Object)?` | none | Receives login/logout errors. |
| `theme` | `AlefLoginTheme` | `light` | `light` or `dark` palette. |
| `locale` | `AlefLocale` or `String` | device locale | Explicit language. `'da'` is Dari. |
| `label` | `String?` | localized continue label | Optional signed-out button label override. |
| `checkingLabel` | `String?` | localized checking label | Optional busy-state label override. |
| `showLogout` | `bool` | `false` | Shows the localized sign-out action and calls `client.logout()`. |

## Secure storage and UI state

`flutter_secure_storage` stores the complete SDK session, including refresh credentials, under Android Keystore-backed encryption and a non-synchronizing, this-device iOS Keychain accessibility class. No SDK token is written to `SharedPreferences` plaintext, ordinary local storage, or web storage. Token model `toString()` output is redacted; applications must still disable credential-bearing HTTP logs.

Use `AlefIdBuilder` to render `AlefAuthInitial`, `AlefAuthLoading`, `AlefUnauthenticated`, or `AlefAuthenticated`. See `example/lib/main.dart` for restoration, login, profile, and logout.

## Upgrading

Review `CHANGELOG.md`, update the constraint with `flutter pub upgrade alef_id`, then run the host app's Flutter and native checks. Version 0.1.0 is the initial release and has no earlier persisted-session migration. Keep the `alef_id` secure-storage namespace stable across upgrades so existing Keychain/Keystore sessions remain readable.

## Development verification

```sh
flutter pub get
dart format --output=none --set-exit-if-changed .
flutter analyze
flutter test
dart pub publish --dry-run
```

Unit/widget tests use fake AppAuth and HTTP boundaries. They do not prove interoperability with a real provider or a physical device. Native Android/iOS host builds must be run in the respective configured Flutter environments; the included native files are integration examples, not a standalone generated host project.

### Live integration — NOT RUN

Live integration requires a reachable environment and a provisioned public native client. It was **not run** for this release. When available, verify a fresh install from the package artifact on real Android and iOS devices: exact app/universal-link routing, cancellation, state/nonce/callback substitution rejection, refresh rotation and replay behavior, UserInfo subject binding, revocation, remote logout, process recreation, and absence of tokens in logs or ordinary storage. Record device OS, package and provider versions, and actual evidence; never treat fake-boundary tests as live success.

## License

MIT; see `LICENSE`.
