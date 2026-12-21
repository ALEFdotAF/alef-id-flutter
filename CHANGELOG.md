# Changelog

All notable changes to `alef_id` are documented here. The format follows Keep a Changelog and the package uses semantic versioning.

## Unreleased

### Added

- `AlefLoginButton` widget with the ALEF logo mark (`AlefMarkPainter`), busy/signed-out/signed-in states, profile card, **Continue as {name}** callback and optional sign-out.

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
