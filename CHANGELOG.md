# Changelog

All notable changes to `alef_id` are documented here. The format follows Keep a Changelog and the package uses semantic versioning.

## Unreleased

### Added

- `AlefLoginButton` widget with the ALEF logo mark (`AlefMarkPainter`), busy/signed-out/signed-in states, profile card, **Continue as {name}** callback and optional sign-out.
- Dart RS256 ID-token validation against the discovered `jwks_uri`, including issuer, audience, `azp`, expiry, `iat`, subject, and login/resume nonce checks.
- Five-language `AlefLoginButton` strings and `AlefLocale` (`en`, `ps`, `da`, `ru`, `zhCN`). Explicit `'da'` is Dari. Pashto and Dari use RTL layout.

### Changed

- Authorization-code exchange and refresh now run in Dart through `AlefIdHttpClient` with redirects disabled. AppAuth is used for the system-browser authorization request, pending callback recovery, and end-session.
- `resumePendingAuthorization()` completes an authorization-only AppAuth callback using the pending nonce and client binding stored before launch.
- Discovery requires `jwks_uri` and pins provider endpoints to the issuer scheme and host. Live ALEF ID metadata currently serves every endpoint from `https://id.api.alef.af`.
- UserInfo `sub` is always compared with the stored validated subject. A profile is rejected when no validated subject is known.
- Stored sessions persist the validated issuer and subject. Version 1 records remain readable.
- Login or resume with `offline_access` fails when the token response has no refresh token, and the previous stored session is kept.
- `fetchProfile()` drops a stale result if logout or a new sign-in changes the session while the request is in flight.
- Profile pictures are shown only for `https` URLs with a host.

### Fixed

- ID tokens are no longer accepted from an unverified claims payload.
- The package test suite compiles and the login-button widget tests wait for asynchronous restore and logout.
- `restore()` keeps a stored session when the ID token is expired but still correctly signed and a refresh token is present. Transient JWKS or discovery network failures no longer delete the stored session. Fresh login, resume, and refresh ID tokens are still rejected when expired.

## 0.1.0 - 2026-11-29

### Added

- Initial official Flutter SDK for ALEF ID public native clients.
- AppAuth system-browser Authorization Code flow with S256 PKCE and native state, nonce, callback, and ID-token validation.
- Typed immutable session, token, profile, authentication-state, login-option, and error models.
- Secure Android Keystore/iOS Keychain-backed session persistence and restoration.
- Login, Android pending-callback recovery, refresh, UserInfo, revocation, and local-plus-remote logout APIs.
- Strict HTTPS discovery metadata validation and bounded, non-redirecting HTTP requests.
- `AlefIdBuilder` widget, cancellation handling, and redacted token representations.
- Android App Link/custom-scheme and iOS universal-link/custom-scheme examples with association-file hosting examples.
- Unit and widget tests for authentication security boundaries and session lifecycle.

### Verification limits

- Live integration was not run.
- Tests and native builds require a Flutter toolchain and, for native host verification, Android/iOS build environments. Fake AppAuth tests are not device validation.
