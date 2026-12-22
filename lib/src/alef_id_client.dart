import 'package:flutter/foundation.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;

import 'app_auth_gateway.dart';
import 'configuration.dart';
import 'discovery.dart';
import 'errors.dart';
import 'http.dart';
import 'id_token.dart';
import 'jwks.dart';
import 'models.dart';
import 'pending_authorization.dart';
import 'secure_session_store.dart';

final class AlefIdClient extends ChangeNotifier {
  factory AlefIdClient(
    AlefIdConfig config, {
    FlutterSecureStorage? secureStorage,
    http.Client? httpClient,
  }) => AlefIdClient._(
    config: config,
    appAuth: const FlutterAppAuthGateway(FlutterAppAuth()),
    store: SecureSessionStore(secureStorage),
    http: AlefIdHttpClient(httpClient ?? http.Client(), config.requestTimeout),
  );

  @visibleForTesting
  factory AlefIdClient.testing({
    required AlefIdConfig config,
    required AppAuthGateway appAuth,
    required SessionStore store,
    required http.Client httpClient,
  }) => AlefIdClient._(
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
  }) : _appAuth = appAuth,
       _store = store,
       _http = http,
       _jwks = AlefJwksClient(http) {
    _idTokens = AlefIdTokenValidator(
      jwks: _jwks,
      issuer: config.issuer,
      clientId: config.clientId,
    );
  }

  final AlefIdConfig config;
  final AppAuthGateway _appAuth;
  final SessionStore _store;
  final AlefIdHttpClient _http;
  final AlefJwksClient _jwks;
  late final AlefIdTokenValidator _idTokens;

  AlefAuthState _state = const AlefAuthInitial();
  AlefSession? _session;
  String? _validatedIssuer;
  String? _validatedSubject;
  AlefProviderMetadata? _metadata;
  bool _busy = false;
  bool _disposed = false;
  int _sessionGeneration = 0;

  AlefAuthState get state => _state;
  AlefSession? get currentSession => _session;

  Future<AlefSession?> restore() async {
    _beginOperation();
    _setState(const AlefAuthLoading());
    try {
      final stored = await _store.read();
      _validateStoredSession(stored);
      if (stored != null) {
        await _adoptStoredIdentity(stored);
      } else {
        _session = null;
        _validatedIssuer = null;
        _validatedSubject = null;
      }
      _setState(
        stored == null
            ? const AlefUnauthenticated()
            : AlefAuthenticated(stored.session),
      );
      return stored?.session;
    } on Object catch (error) {
      if (!_isTransientRestoreFailure(error)) {
        await _tryDeleteCorruptSession();
      }
      _session = null;
      _validatedIssuer = null;
      _validatedSubject = null;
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
      final nonce = generateNonce();
      await _store.writePending(
        PendingAlefAuthorization(
          nonce: nonce,
          issuer: config.issuer.toString(),
          clientId: config.clientId,
          redirectUri: config.redirectUri.toString(),
        ),
      );
      final request = AuthorizationRequest(
        config.clientId,
        config.redirectUri.toString(),
        serviceConfiguration: _serviceConfiguration(metadata),
        scopes: config.scopes,
        loginHint: resolvedOptions.loginHint,
        promptValues: resolvedOptions.promptValues,
        nonce: nonce,
        additionalParameters: <String, String>{
          ...config.additionalAuthorizationParameters,
          ...resolvedOptions.additionalParameters,
        },
        allowInsecureConnections: config.allowInsecureConnections,
        externalUserAgent: ExternalUserAgent.asWebAuthenticationSession,
      );
      final response = await _appAuth.authorize(request);
      final session = await _completeAuthorization(
        metadata: metadata,
        authorizationCode: response.authorizationCode,
        codeVerifier: response.codeVerifier,
        nonce: nonce,
        responseNonce: response.nonce,
      );
      await _persist(
        session.session,
        issuer: session.issuer,
        subject: session.subject,
        bumpGeneration: true,
      );
      await _tryDeletePending();
      return session.session;
    } on Object catch (error) {
      await _tryDeletePending();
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
      if (resumed is! AuthorizationResumeResponseAuthorize) {
        throw const AlefIdCallbackException(
          AlefIdErrorCode.callbackMismatch,
          'The pending AppAuth response is not an authorization callback.',
        );
      }
      final pending = await _store.readPending();
      if (pending == null ||
          pending.issuer != config.issuer.toString() ||
          pending.clientId != config.clientId ||
          pending.redirectUri != config.redirectUri.toString()) {
        throw const AlefIdCallbackException(
          AlefIdErrorCode.callbackMismatch,
          'The pending ALEF ID authorization is missing or bound to another client.',
        );
      }
      final metadata = await _loadMetadata();
      final session = await _completeAuthorization(
        metadata: metadata,
        authorizationCode: resumed.response.authorizationCode,
        codeVerifier: resumed.response.codeVerifier,
        nonce: pending.nonce,
        responseNonce: resumed.response.nonce,
      );
      await _persist(
        session.session,
        issuer: session.issuer,
        subject: session.subject,
        bumpGeneration: true,
      );
      await _tryDeletePending();
      return session.session;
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
    final generation = _sessionGeneration;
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
      final tokens = await _exchangeToken(
        metadata.tokenEndpoint,
        <String, String>{
          'grant_type': 'refresh_token',
          'refresh_token': refreshToken,
          'client_id': config.clientId,
        },
        AlefIdErrorCode.refreshFailed,
        'ALEF ID token refresh failed.',
      );
      final previous = stored.session.tokens;
      final idToken = tokens.idToken ?? previous.idToken;
      var issuer = stored.validatedIssuer ?? _validatedIssuer;
      var subject = stored.validatedSubject ?? _validatedSubject;
      if (tokens.idToken != null) {
        final validated = await _idTokens.validate(
          tokens.idToken!,
          jwksUri: metadata.jwksUri,
          expectedSubject: subject,
          expectedIssuer: issuer ?? config.issuer.toString(),
        );
        issuer = validated.issuer;
        subject = validated.subject;
      }
      final session = AlefSession(
        profile: stored.session.profile,
        tokens: AlefTokens(
          accessToken: tokens.accessToken,
          tokenType: tokens.tokenType,
          accessTokenExpirationDateTime: tokens.accessTokenExpirationDateTime,
          scopes: tokens.scopes ?? previous.scopes,
          refreshToken: tokens.refreshToken ?? previous.refreshToken,
          idToken: idToken,
        ),
      );
      if (generation != _sessionGeneration) {
        throw const AlefIdException(
          AlefIdErrorCode.refreshFailed,
          'ALEF ID token refresh was discarded because the session changed.',
        );
      }
      await _persist(session, issuer: issuer, subject: subject);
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
    final generation = _sessionGeneration;
    var session = await _readSession();
    var storedSubject = _validatedSubject;
    if (refreshIfExpired &&
        session.tokens.isExpired(DateTime.now()) &&
        session.tokens.refreshToken != null) {
      session = await refresh();
      storedSubject = _validatedSubject;
    }
    try {
      if (generation != _sessionGeneration) {
        throw const AlefIdException(
          AlefIdErrorCode.notAuthenticated,
          'The ALEF ID session changed before the profile could be stored.',
        );
      }
      final metadata = await _loadMetadata();
      final response = await _http.request(
        'GET',
        metadata.userInfoEndpoint,
        headers: <String, String>{
          'Accept': 'application/json',
          'Authorization': 'Bearer ${session.tokens.accessToken}',
        },
      );
      if (response.statusCode >= 300 && response.statusCode < 400) {
        throw AlefIdException(
          AlefIdErrorCode.profileFailed,
          'ALEF ID UserInfo request returned an HTTP redirect.',
          statusCode: response.statusCode,
        );
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        _http.throwOAuthError(
          response,
          AlefIdErrorCode.profileFailed,
          'ALEF ID UserInfo request failed.',
        );
      }
      final profile = AlefProfile.fromJson(_http.decodeJsonObject(response));
      final expectedSubject = storedSubject ?? _validatedSubject;
      if (expectedSubject == null || expectedSubject.isEmpty) {
        throw const AlefIdException(
          AlefIdErrorCode.invalidResponse,
          'ALEF ID UserInfo cannot be bound without a validated subject.',
        );
      }
      if (profile.subject != expectedSubject) {
        throw const AlefIdException(
          AlefIdErrorCode.invalidResponse,
          'ALEF ID UserInfo subject does not match the validated ID token.',
        );
      }
      if (generation != _sessionGeneration || _session == null) {
        throw const AlefIdException(
          AlefIdErrorCode.notAuthenticated,
          'The ALEF ID session changed before the profile could be stored.',
        );
      }
      await _persist(
        session.withProfile(profile),
        issuer: _validatedIssuer,
        subject: expectedSubject,
      );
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
              await _revokeToken(credential.$1, credential.$2, currentMetadata);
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
      _sessionGeneration += 1;
      try {
        await _store.delete();
      } on Object catch (error) {
        storageError = _mapError(
          error,
          AlefIdErrorCode.storageFailed,
          'The local ALEF ID session could not be cleared.',
        );
      }
      await _tryDeletePending();
      _session = null;
      _validatedIssuer = null;
      _validatedSubject = null;
      _setState(const AlefUnauthenticated());
      _endOperation();
    }
    if (revocationError != null ||
        endSessionError != null ||
        storageError != null) {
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
  ) => AuthorizationServiceConfiguration(
    authorizationEndpoint: metadata.authorizationEndpoint.toString(),
    tokenEndpoint: metadata.tokenEndpoint.toString(),
    endSessionEndpoint: metadata.endSessionEndpoint?.toString(),
  );

  Future<_CompletedAuthorization> _completeAuthorization({
    required AlefProviderMetadata metadata,
    required String? authorizationCode,
    required String? codeVerifier,
    required String nonce,
    required String? responseNonce,
  }) async {
    if (authorizationCode == null ||
        authorizationCode.isEmpty ||
        codeVerifier == null ||
        codeVerifier.isEmpty) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID authorization did not return a code and PKCE verifier.',
      );
    }
    if (responseNonce != null && responseNonce != nonce) {
      throw const AlefIdCallbackException(
        AlefIdErrorCode.nonceMismatch,
        'AppAuth returned a nonce that does not match the authorization request.',
      );
    }
    final tokens = await _exchangeToken(
      metadata.tokenEndpoint,
      <String, String>{
        'grant_type': 'authorization_code',
        'code': authorizationCode,
        'redirect_uri': config.redirectUri.toString(),
        'client_id': config.clientId,
        'code_verifier': codeVerifier,
      },
      AlefIdErrorCode.authorizationFailed,
      'ALEF ID token exchange failed.',
    );
    if (tokens.idToken == null) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned an incomplete token response.',
      );
    }
    if (config.scopes.contains('offline_access') &&
        (tokens.refreshToken == null || tokens.refreshToken!.isEmpty)) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID did not return a refresh token for offline_access.',
      );
    }
    final validated = await _idTokens.validate(
      tokens.idToken!,
      jwksUri: metadata.jwksUri,
      expectedNonce: nonce,
    );
    return _CompletedAuthorization(
      issuer: validated.issuer,
      subject: validated.subject,
      session: AlefSession(
        tokens: AlefTokens(
          accessToken: tokens.accessToken,
          tokenType: tokens.tokenType,
          accessTokenExpirationDateTime: tokens.accessTokenExpirationDateTime,
          scopes: tokens.scopes ?? config.scopes,
          refreshToken: tokens.refreshToken,
          idToken: tokens.idToken,
        ),
      ),
    );
  }

  Future<_TokenEndpointResponse> _exchangeToken(
    Uri tokenEndpoint,
    Map<String, String> form,
    AlefIdErrorCode fallbackCode,
    String fallbackMessage,
  ) async {
    final response = await _http.request(
      'POST',
      tokenEndpoint,
      headers: const <String, String>{'Accept': 'application/json'},
      form: form,
    );
    if (response.statusCode >= 300 && response.statusCode < 400) {
      throw AlefIdException(
        fallbackCode,
        'ALEF ID token request returned an HTTP redirect.',
        statusCode: response.statusCode,
      );
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      _http.throwOAuthError(response, fallbackCode, fallbackMessage);
    }
    final document = _http.decodeJsonObject(response);
    final accessToken = document['access_token'];
    final tokenType = document['token_type'];
    final refreshToken = document['refresh_token'];
    final idToken = document['id_token'];
    final expiresIn = document['expires_in'];
    final scope = document['scope'];
    if (accessToken is! String ||
        accessToken.isEmpty ||
        (tokenType != null && tokenType is! String) ||
        (refreshToken != null && refreshToken is! String) ||
        (idToken != null && idToken is! String) ||
        (scope != null && scope is! String)) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned an incomplete token response.',
      );
    }
    DateTime? expiry;
    if (expiresIn is int) {
      expiry = DateTime.now().toUtc().add(Duration(seconds: expiresIn));
    } else if (expiresIn is double && expiresIn == expiresIn.roundToDouble()) {
      expiry = DateTime.now().toUtc().add(Duration(seconds: expiresIn.toInt()));
    }
    final scopes = scope is String && scope.isNotEmpty
        ? scope.split(' ').where((value) => value.isNotEmpty).toList()
        : null;
    return _TokenEndpointResponse(
      accessToken: accessToken,
      tokenType: (tokenType as String?) ?? 'Bearer',
      refreshToken: refreshToken as String?,
      idToken: idToken as String?,
      accessTokenExpirationDateTime: expiry,
      scopes: scopes,
    );
  }

  Future<void> _persist(
    AlefSession session, {
    required String? issuer,
    required String? subject,
    bool bumpGeneration = false,
  }) async {
    await _store.write(
      StoredAlefSession(
        session: session,
        issuer: config.issuer.toString(),
        clientId: config.clientId,
        redirectUri: config.redirectUri.toString(),
        validatedIssuer: issuer,
        validatedSubject: subject,
      ),
    );
    if (bumpGeneration) {
      _sessionGeneration += 1;
    }
    _session = session;
    _validatedIssuer = issuer;
    _validatedSubject = subject;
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
        validatedIssuer: _validatedIssuer,
        validatedSubject: _validatedSubject,
      );
    }
    final stored = await _readStoredSessionOrNull();
    if (stored == null) {
      throw const AlefIdException(
        AlefIdErrorCode.notAuthenticated,
        'No ALEF ID session is available.',
      );
    }
    await _adoptStoredIdentity(stored);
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

  Future<void> _adoptStoredIdentity(StoredAlefSession stored) async {
    _session = stored.session;
    _validatedIssuer = stored.validatedIssuer;
    _validatedSubject = stored.validatedSubject;
    final idToken = stored.session.tokens.idToken;
    if (idToken == null) {
      return;
    }
    final metadata = await _loadMetadata();
    final validated = await _idTokens.validate(
      idToken,
      jwksUri: metadata.jwksUri,
      expectedSubject: stored.validatedSubject,
      expectedIssuer: stored.validatedIssuer ?? config.issuer.toString(),
      allowExpired: true,
    );
    _validatedIssuer = validated.issuer;
    _validatedSubject = validated.subject;
  }

  bool _isTransientRestoreFailure(Object error) {
    final mapped = error is AlefIdException ? error : null;
    return mapped?.code == AlefIdErrorCode.networkFailed ||
        mapped?.code == AlefIdErrorCode.discoveryFailed;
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

  Future<void> _tryDeletePending() async {
    try {
      await _store.deletePending();
    } on Object {
      // Pending cleanup must not hide the original authorization outcome.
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
    if (response.statusCode >= 300 && response.statusCode < 400) {
      throw AlefIdException(
        AlefIdErrorCode.revocationFailed,
        'ALEF ID token revocation returned an HTTP redirect.',
        statusCode: response.statusCode,
      );
    }
    if (response.statusCode != 200) {
      _http.throwOAuthError(
        response,
        AlefIdErrorCode.revocationFailed,
        'ALEF ID token revocation failed.',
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
      return AlefIdException(fallbackCode, fallbackMessage, cause: error);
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

final class _TokenEndpointResponse {
  const _TokenEndpointResponse({
    required this.accessToken,
    required this.tokenType,
    required this.accessTokenExpirationDateTime,
    required this.scopes,
    this.refreshToken,
    this.idToken,
  });

  final String accessToken;
  final String tokenType;
  final DateTime? accessTokenExpirationDateTime;
  final List<String>? scopes;
  final String? refreshToken;
  final String? idToken;
}

final class _CompletedAuthorization {
  const _CompletedAuthorization({
    required this.session,
    required this.issuer,
    required this.subject,
  });

  final AlefSession session;
  final String issuer;
  final String subject;
}
