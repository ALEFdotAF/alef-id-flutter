import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;

import 'app_auth_gateway.dart';
import 'configuration.dart';
import 'discovery.dart';
import 'errors.dart';
import 'http.dart';
import 'models.dart';
import 'secure_session_store.dart';

final class AlefIdClient extends ChangeNotifier {
  factory AlefIdClient(
    AlefIdConfig config, {
    FlutterSecureStorage? secureStorage,
    http.Client? httpClient,
  }) =>
      AlefIdClient._(
        config: config,
        appAuth: const FlutterAppAuthGateway(FlutterAppAuth()),
        store: SecureSessionStore(secureStorage),
        http: AlefIdHttpClient(
          httpClient ?? http.Client(),
          config.requestTimeout,
        ),
      );

  @visibleForTesting
  factory AlefIdClient.testing({
    required AlefIdConfig config,
    required AppAuthGateway appAuth,
    required SessionStore store,
    required http.Client httpClient,
  }) =>
      AlefIdClient._(
        config: config,
        appAuth: appAuth,
        store: store,
        http: AlefIdHttpClient(httpClient, config.requestTimeout),
      );

  AlefIdClient._({
    required this.config,
    required AppAuthGateway appAuth,
    required SessionStore store,
    required AlefIdHttpClient http,
  })  : _appAuth = appAuth,
        _store = store,
        _http = http;

  final AlefIdConfig config;
  final AppAuthGateway _appAuth;
  final SessionStore _store;
  final AlefIdHttpClient _http;

  AlefAuthState _state = const AlefAuthInitial();
  AlefSession? _session;
  AlefProviderMetadata? _metadata;
  bool _busy = false;
  bool _disposed = false;

  AlefAuthState get state => _state;
  AlefSession? get currentSession => _session;

  Future<AlefSession?> restore() async {
    _beginOperation();
    _setState(const AlefAuthLoading());
    try {
      final stored = await _store.read();
      _validateStoredSession(stored);
      _session = stored?.session;
      _setState(
        stored == null
            ? const AlefUnauthenticated()
            : AlefAuthenticated(stored.session),
      );
      return stored?.session;
    } on Object catch (error) {
      await _tryDeleteCorruptSession();
      _session = null;
      _setState(const AlefUnauthenticated());
      throw _mapError(
        error,
        AlefIdErrorCode.storageFailed,
        'The ALEF ID session could not be restored.',
      );
    } finally {
      _endOperation();
    }
  }

  Future<AlefSession> login({AlefLoginOptions? options}) async {
    final resolvedOptions = options ?? AlefLoginOptions();
    resolvedOptions.validate();
    _beginOperation();
    final previousState = _state;
    _setState(const AlefAuthLoading());
    try {
      final metadata = await _loadMetadata();
      final request = AuthorizationTokenRequest(
        config.clientId,
        config.redirectUri.toString(),
        serviceConfiguration: _serviceConfiguration(metadata),
        scopes: config.scopes,
        loginHint: resolvedOptions.loginHint,
        promptValues: resolvedOptions.promptValues,
        nonce: generateNonce(),
        additionalParameters: <String, String>{
          ...config.additionalAuthorizationParameters,
          ...resolvedOptions.additionalParameters,
        },
        allowInsecureConnections: config.allowInsecureConnections,
        externalUserAgent: ExternalUserAgent.asWebAuthenticationSession,
      );
      final response = await _appAuth.authorizeAndExchangeCode(request);
      final session = _sessionFromResponse(response, requireIdToken: true);
      await _persist(session);
      return session;
    } on Object catch (error) {
      _setState(
        previousState is AlefAuthenticated
            ? previousState
            : const AlefUnauthenticated(),
      );
      throw _mapError(
        error,
        AlefIdErrorCode.authorizationFailed,
        'ALEF ID authorization failed.',
      );
    } finally {
      _endOperation();
    }
  }

  Future<AlefSession?> resumePendingAuthorization() async {
    _beginOperation();
    final previousState = _state;
    _setState(const AlefAuthLoading());
    try {
      final resumed = await _appAuth.resumePendingAuthorization();
      if (resumed == null) {
        _setState(previousState);
        return null;
      }
      if (resumed is! AuthorizationResumeResponseToken) {
        throw const AlefIdCallbackException(
          AlefIdErrorCode.callbackMismatch,
          'The pending AppAuth response does not belong to code-plus-exchange login.',
        );
      }
      final session = _sessionFromResponse(
        resumed.response,
        requireIdToken: true,
      );
      await _persist(session);
      return session;
    } on Object catch (error) {
      _setState(
        previousState is AlefAuthenticated
            ? previousState
            : const AlefUnauthenticated(),
      );
      throw _mapError(
        error,
        AlefIdErrorCode.authorizationFailed,
        'The pending ALEF ID callback could not be completed.',
      );
    } finally {
      _endOperation();
    }
  }

  Future<AlefSession> refresh() async {
    _beginOperation();
    try {
      final stored = await _readStoredSession();
      final refreshToken = stored.session.tokens.refreshToken;
      if (refreshToken == null) {
        throw const AlefIdException(
          AlefIdErrorCode.refreshUnavailable,
          'No ALEF ID refresh token is available.',
        );
      }
      final metadata = await _loadMetadata();
      final response = await _appAuth.token(
        TokenRequest(
          config.clientId,
          config.redirectUri.toString(),
          serviceConfiguration: _serviceConfiguration(metadata),
          refreshToken: refreshToken,
          allowInsecureConnections: config.allowInsecureConnections,
        ),
      );
      final session = _sessionFromResponse(
        response,
        previous: stored.session.tokens,
      );
      await _persist(session);
      return session;
    } on Object catch (error) {
      throw _mapError(
        error,
        AlefIdErrorCode.refreshFailed,
        'ALEF ID token refresh failed.',
      );
    } finally {
      _endOperation();
    }
  }

  Future<AlefProfile> fetchProfile({bool refreshIfExpired = true}) async {
    var session = await _readSession();
    if (refreshIfExpired &&
        session.tokens.isExpired(DateTime.now()) &&
        session.tokens.refreshToken != null) {
      session = await refresh();
    }
    try {
      final metadata = await _loadMetadata();
      final response = await _http.request(
        'GET',
        metadata.userInfoEndpoint,
        headers: <String, String>{
          'Accept': 'application/json',
          'Authorization': 'Bearer ${session.tokens.accessToken}',
        },
      );
      if (response.statusCode < 200 || response.statusCode >= 300) {
        _http.throwOAuthError(
          response,
          AlefIdErrorCode.profileFailed,
          'ALEF ID UserInfo request failed.',
        );
      }
      final profile = AlefProfile.fromJson(_http.decodeJsonObject(response));
      final expectedSubject = _subjectFromValidatedIdToken(session.tokens.idToken);
      if (expectedSubject != null && profile.subject != expectedSubject) {
        throw const AlefIdException(
          AlefIdErrorCode.invalidResponse,
          'ALEF ID UserInfo subject does not match the validated ID token.',
        );
      }
      await _persist(session.withProfile(profile));
      return profile;
    } on Object catch (error) {
      throw _mapError(
        error,
        AlefIdErrorCode.profileFailed,
        'ALEF ID UserInfo request failed.',
      );
    }
  }

  Future<void> revoke({
    AlefTokenType tokenType = AlefTokenType.refreshToken,
  }) async {
    _beginOperation();
    try {
      final session = await _readSession();
      final token = switch (tokenType) {
        AlefTokenType.accessToken => session.tokens.accessToken,
        AlefTokenType.refreshToken => session.tokens.refreshToken,
      };
      if (token == null || token.isEmpty) {
        throw AlefIdException(
          AlefIdErrorCode.revocationFailed,
          'No ${tokenType.wireValue} is available to revoke.',
        );
      }
      final metadata = await _loadMetadata();
      await _revokeToken(token, tokenType, metadata);
    } on Object catch (error) {
      throw _mapError(
        error,
        AlefIdErrorCode.revocationFailed,
        'ALEF ID token revocation failed.',
      );
    } finally {
      _endOperation();
    }
  }

  Future<void> logout({
    bool revokeTokens = true,
    bool endSession = true,
  }) async {
    _beginOperation();
    AlefSession? session;
    AlefIdException? revocationError;
    AlefIdException? endSessionError;
    AlefIdException? storageError;
    try {
      session = _session ?? (await _readStoredSessionOrNull())?.session;
      AlefProviderMetadata? metadata;
      if (session != null && (revokeTokens || endSession)) {
        try {
          metadata = await _loadMetadata();
        } on Object catch (error) {
          revocationError = _mapError(
            error,
            AlefIdErrorCode.logoutFailed,
            'ALEF ID discovery failed during logout.',
          );
        }
      }
      final currentMetadata = metadata;
      if (session != null && currentMetadata != null) {
        if (revokeTokens) {
          final credentials = <(String, AlefTokenType)>[
            if (session.tokens.refreshToken != null)
              (session.tokens.refreshToken!, AlefTokenType.refreshToken),
            (session.tokens.accessToken, AlefTokenType.accessToken),
          ];
          for (final credential in credentials) {
            try {
              await _revokeToken(
                credential.$1,
                credential.$2,
                currentMetadata,
              );
            } on Object catch (error) {
              revocationError ??= _mapError(
                error,
                AlefIdErrorCode.revocationFailed,
                'ALEF ID token revocation failed during logout.',
              );
            }
          }
        }
        if (endSession &&
            currentMetadata.endSessionEndpoint != null &&
            session.tokens.idToken != null) {
          try {
            await _appAuth.endSession(
              EndSessionRequest(
                idTokenHint: session.tokens.idToken,
                postLogoutRedirectUrl: config.postLogoutRedirectUri?.toString(),
                serviceConfiguration: _serviceConfiguration(currentMetadata),
                allowInsecureConnections: config.allowInsecureConnections,
                externalUserAgent: ExternalUserAgent.asWebAuthenticationSession,
              ),
            );
          } on Object catch (error) {
            endSessionError = _mapError(
              error,
              AlefIdErrorCode.logoutFailed,
              'ALEF ID remote end-session failed.',
            );
          }
        }
      }
    } on Object catch (error) {
      storageError = _mapError(
        error,
        AlefIdErrorCode.storageFailed,
        'The local ALEF ID session could not be read for logout.',
      );
    } finally {
      try {
        await _store.delete();
      } on Object catch (error) {
        storageError = _mapError(
          error,
          AlefIdErrorCode.storageFailed,
          'The local ALEF ID session could not be cleared.',
        );
      }
      _session = null;
      _setState(const AlefUnauthenticated());
      _endOperation();
    }
    if (revocationError != null || endSessionError != null || storageError != null) {
      throw AlefIdLogoutException(
        revocationError: revocationError,
        endSessionError: endSessionError,
        storageError: storageError,
      );
    }
  }

  Future<AlefProviderMetadata> _loadMetadata() async =>
      _metadata ??= await AlefIdDiscovery(config, _http).load();

  AuthorizationServiceConfiguration _serviceConfiguration(
    AlefProviderMetadata metadata,
  ) =>
      AuthorizationServiceConfiguration(
        authorizationEndpoint: metadata.authorizationEndpoint.toString(),
        tokenEndpoint: metadata.tokenEndpoint.toString(),
        endSessionEndpoint: metadata.endSessionEndpoint?.toString(),
      );

  AlefSession _sessionFromResponse(
    TokenResponse response, {
    AlefTokens? previous,
    bool requireIdToken = false,
  }) {
    final accessToken = response.accessToken;
    final idToken = response.idToken ?? previous?.idToken;
    if (accessToken == null ||
        accessToken.isEmpty ||
        (requireIdToken && idToken == null)) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned an incomplete token response.',
      );
    }
    return AlefSession(
      tokens: AlefTokens(
        accessToken: accessToken,
        tokenType: response.tokenType ?? '',
        accessTokenExpirationDateTime: response.accessTokenExpirationDateTime,
        scopes: response.scopes ?? config.scopes,
        refreshToken: response.refreshToken ?? previous?.refreshToken,
        idToken: idToken,
      ),
    );
  }

  Future<void> _persist(AlefSession session) async {
    await _store.write(
      StoredAlefSession(
        session: session,
        issuer: config.issuer.toString(),
        clientId: config.clientId,
        redirectUri: config.redirectUri.toString(),
      ),
    );
    _session = session;
    _setState(AlefAuthenticated(session));
  }

  Future<AlefSession> _readSession() async {
    final stored = await _readStoredSession();
    return stored.session;
  }

  Future<StoredAlefSession> _readStoredSession() async {
    final current = _session;
    if (current != null) {
      return StoredAlefSession(
        session: current,
        issuer: config.issuer.toString(),
        clientId: config.clientId,
        redirectUri: config.redirectUri.toString(),
      );
    }
    final stored = await _readStoredSessionOrNull();
    if (stored == null) {
      throw const AlefIdException(
        AlefIdErrorCode.notAuthenticated,
        'No ALEF ID session is available.',
      );
    }
    _session = stored.session;
    return stored;
  }

  Future<StoredAlefSession?> _readStoredSessionOrNull() async {
    try {
      final stored = await _store.read();
      _validateStoredSession(stored);
      return stored;
    } on Object {
      await _tryDeleteCorruptSession();
      rethrow;
    }
  }

  void _validateStoredSession(StoredAlefSession? stored) {
    if (stored != null &&
        (stored.issuer != config.issuer.toString() ||
            stored.clientId != config.clientId ||
            stored.redirectUri != config.redirectUri.toString())) {
      throw const AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The stored ALEF ID session belongs to a different client configuration.',
      );
    }
  }

  Future<void> _tryDeleteCorruptSession() async {
    try {
      await _store.delete();
    } on Object {
      // Preserve the original read failure; logout reports deletion failures itself.
    }
  }

  Future<void> _revokeToken(
    String token,
    AlefTokenType tokenType,
    AlefProviderMetadata metadata,
  ) async {
    final response = await _http.request(
      'POST',
      metadata.revocationEndpoint,
      headers: const <String, String>{'Accept': 'application/json'},
      form: <String, String>{
        'client_id': config.clientId,
        'token': token,
        'token_type_hint': tokenType.wireValue,
      },
    );
    if (response.statusCode != 200) {
      _http.throwOAuthError(
        response,
        AlefIdErrorCode.revocationFailed,
        'ALEF ID token revocation failed.',
      );
    }
  }

  String? _subjectFromValidatedIdToken(String? token) {
    if (token == null) {
      return null;
    }
    try {
      final parts = token.split('.');
      if (parts.length != 3) {
        throw const FormatException();
      }
      final payload = jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))));
      if (payload is! Map<String, dynamic> || payload['sub'] is! String) {
        throw const FormatException();
      }
      return payload['sub'] as String;
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'The AppAuth-validated ID token has an invalid claims payload.',
        cause: error,
      );
    }
  }

  AlefIdException _mapError(
    Object error,
    AlefIdErrorCode fallbackCode,
    String fallbackMessage,
  ) {
    if (error is AlefIdException) {
      return error;
    }
    if (error is FlutterAppAuthUserCancelledException) {
      return const AlefIdCancelledException();
    }
    if (error is FlutterAppAuthPlatformException) {
      final details = error.platformErrorDetails;
      final diagnostic = <String?>[
        error.code,
        details.error,
        details.errorDescription,
        details.errorDebugDescription,
      ].whereType<String>().join(' ').toLowerCase();
      if (diagnostic.contains('state')) {
        return AlefIdCallbackException(
          AlefIdErrorCode.stateMismatch,
          'AppAuth rejected the authorization response state.',
          cause: error,
        );
      }
      if (diagnostic.contains('nonce')) {
        return AlefIdCallbackException(
          AlefIdErrorCode.nonceMismatch,
          'AppAuth rejected the ID token nonce.',
          cause: error,
        );
      }
      if (diagnostic.contains('redirect') || diagnostic.contains('callback')) {
        return AlefIdCallbackException(
          AlefIdErrorCode.callbackMismatch,
          'AppAuth rejected a substituted or invalid callback.',
          cause: error,
        );
      }
      return AlefIdException(
        fallbackCode,
        fallbackMessage,
        cause: error,
      );
    }
    return AlefIdException(fallbackCode, fallbackMessage, cause: error);
  }

  void _beginOperation() {
    if (_busy) {
      throw const AlefIdException(
        AlefIdErrorCode.operationInProgress,
        'Another ALEF ID credential operation is already in progress.',
      );
    }
    if (_disposed) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidConfiguration,
        'The ALEF ID client has been disposed.',
      );
    }
    _busy = true;
  }

  void _endOperation() {
    _busy = false;
  }

  void _setState(AlefAuthState state) {
    _state = state;
    if (!_disposed) {
      notifyListeners();
    }
  }

  @override
  void dispose() {
    if (!_disposed) {
      _disposed = true;
      _http.close();
      super.dispose();
    }
  }
}
