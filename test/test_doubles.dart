import 'dart:async';
import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:alef_id/src/app_auth_gateway.dart';
import 'package:alef_id/src/pending_authorization.dart';
import 'package:alef_id/src/secure_session_store.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:jose/jose.dart';

final Uri issuer = Uri.parse('https://identity.example.com');

final JsonWebKey testSigningKey = JsonWebKey.generate('RS256');
final JsonWebKey otherSigningKey = JsonWebKey.generate('RS256');
const String testKeyId = 'test-key';
const String rotatedKeyId = 'rotated-key';

AlefIdConfig testConfig({
  Uri? redirectUri,
  Uri? postLogoutRedirectUri,
  List<String>? scopes,
}) => AlefIdConfig(
  issuer: issuer,
  clientId: 'native-client',
  redirectUri:
      redirectUri ?? Uri.parse('https://login.example.com/oauth/callback'),
  postLogoutRedirectUri:
      postLogoutRedirectUri ??
      Uri.parse('https://login.example.com/logout/callback'),
  scopes:
      scopes ?? const <String>['openid', 'profile', 'email', 'offline_access'],
);

Map<String, Object> validDiscovery() => <String, Object>{
  'issuer': issuer.toString(),
  'authorization_endpoint': 'https://identity.example.com/authorize',
  'token_endpoint': 'https://identity.example.com/token',
  'userinfo_endpoint': 'https://identity.example.com/userinfo',
  'revocation_endpoint': 'https://identity.example.com/revoke',
  'end_session_endpoint': 'https://identity.example.com/logout',
  'jwks_uri': 'https://identity.example.com/jwks',
  'response_types_supported': <String>['code'],
  'grant_types_supported': <String>['authorization_code', 'refresh_token'],
  'code_challenge_methods_supported': <String>['S256'],
  'id_token_signing_alg_values_supported': <String>['RS256'],
  'token_endpoint_auth_methods_supported': <String>['none'],
  'revocation_endpoint_auth_methods_supported': <String>['none'],
};

Map<String, Object?> publicJwk(JsonWebKey key, {String kid = testKeyId}) {
  final json = Map<String, Object?>.from(key.toPublicJson());
  json['kid'] = kid;
  json['use'] = 'sig';
  json['alg'] = 'RS256';
  json['kty'] = 'RSA';
  return json;
}

Map<String, Object?> jwksDocument({JsonWebKey? key, String kid = testKeyId}) =>
    <String, Object?>{
      'keys': <Object?>[publicJwk(key ?? testSigningKey, kid: kid)],
    };

String signIdToken({
  JsonWebKey? key,
  String kid = testKeyId,
  String algorithm = 'RS256',
  String subject = 'user-123',
  String? nonce = 'validated-nonce',
  String issuerValue = 'https://identity.example.com',
  Object audience = 'native-client',
  String? azp,
  DateTime? expiresAt,
  DateTime? issuedAt,
  Object? rawSubject,
  bool includeSubject = true,
  bool includeIssuedAt = true,
  bool includeExpiry = true,
}) {
  final now = DateTime.now().toUtc();
  final claims = <String, Object?>{
    'iss': issuerValue,
    'aud': audience,
    if (includeExpiry)
      'exp':
          (expiresAt ?? now.add(const Duration(hours: 1)))
              .millisecondsSinceEpoch ~/
          1000,
    if (includeIssuedAt)
      'iat': (issuedAt ?? now).millisecondsSinceEpoch ~/ 1000,
    if (nonce != null) 'nonce': nonce,
    if (azp != null) 'azp': azp,
  };
  if (includeSubject) {
    claims['sub'] = rawSubject ?? subject;
  }
  if (algorithm == 'none') {
    String encode(Map<String, Object?> value) =>
        base64Url.encode(utf8.encode(jsonEncode(value))).replaceAll('=', '');
    return '${encode(<String, Object?>{'alg': 'none', 'typ': 'JWT', 'kid': kid})}.'
        '${encode(claims)}.';
  }
  final builder = JsonWebSignatureBuilder()
    ..jsonContent = claims
    ..setProtectedHeader('typ', 'JWT')
    ..setProtectedHeader('kid', kid)
    ..addRecipient(key ?? testSigningKey, algorithm: algorithm);
  return builder.build().toCompactSerialization();
}

String idToken([String subject = 'user-123', String? nonce]) =>
    signIdToken(subject: subject, nonce: nonce);

http.Response jsonResponse(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: const <String, String>{'content-type': 'application/json'},
);

http.Response tokenSuccessResponse({
  String accessToken = 'access-one',
  String? refreshToken = 'refresh-one',
  String? idTokenValue,
  String? nonce,
  String subject = 'user-123',
}) => jsonResponse(<String, Object?>{
  'access_token': accessToken,
  'token_type': 'Bearer',
  'expires_in': 3600,
  if (refreshToken != null) 'refresh_token': refreshToken,
  'id_token': idTokenValue ?? idToken(subject, nonce),
  'scope': 'openid profile email offline_access',
});

MockClient discoveryClient({
  Map<String, Object>? discovery,
  Map<String, Object?>? jwks,
  Future<http.Response> Function(http.Request request)? handler,
}) => MockClient((request) async {
  if (request.url.path.endsWith('/.well-known/openid-configuration')) {
    return jsonResponse(discovery ?? validDiscovery());
  }
  if (request.url.path.endsWith('/jwks')) {
    return jsonResponse(jwks ?? jwksDocument());
  }
  if (handler != null) {
    return handler(request);
  }
  return http.Response('Not found', 404);
});

MockClient loginClient({
  required FakeAppAuthGateway appAuth,
  Map<String, Object>? discovery,
  Map<String, Object?>? jwks,
  Future<http.Response> Function(http.Request request)? handler,
  String? refreshToken = 'refresh-one',
  String? idTokenValue,
  String accessToken = 'access-one',
  int tokenStatus = 200,
}) => discoveryClient(
  discovery: discovery,
  jwks: jwks,
  handler: (request) async {
    if (request.url.path.endsWith('/token')) {
      if (tokenStatus != 200) {
        return http.Response('', tokenStatus);
      }
      return tokenSuccessResponse(
        accessToken: accessToken,
        refreshToken: refreshToken,
        idTokenValue: idTokenValue,
        nonce: appAuth.authorizationRequest?.nonce ?? appAuth.lastNonce,
      );
    }
    if (handler != null) {
      return handler(request);
    }
    return http.Response('Not found', 404);
  },
);

AuthorizationResponse authorizationResponse({
  String authorizationCode = 'auth-code',
  String codeVerifier = 'code-verifier',
  String? nonce,
}) => AuthorizationResponse(
  authorizationCode: authorizationCode,
  codeVerifier: codeVerifier,
  nonce: nonce,
);

StoredAlefSession storedSession({
  String accessToken = 'access-one',
  String? refreshToken = 'refresh-one',
  String? idTokenValue,
  String subject = 'user-123',
  AlefProfile? profile,
  DateTime? expiresAt,
  bool includeValidatedSubject = true,
}) => StoredAlefSession(
  issuer: issuer.toString(),
  clientId: 'native-client',
  redirectUri: 'https://login.example.com/oauth/callback',
  validatedIssuer: includeValidatedSubject ? issuer.toString() : null,
  validatedSubject: includeValidatedSubject ? subject : null,
  session: AlefSession(
    profile: profile,
    tokens: AlefTokens(
      accessToken: accessToken,
      tokenType: 'Bearer',
      accessTokenExpirationDateTime: expiresAt ?? DateTime.utc(2030),
      scopes: const <String>['openid', 'profile'],
      refreshToken: refreshToken,
      idToken: idTokenValue ?? idToken(subject),
    ),
  ),
);

final class FakeSessionStore implements SessionStore {
  FakeSessionStore([this.value]);

  StoredAlefSession? value;
  PendingAlefAuthorization? pending;
  Object? readError;
  Object? writeError;
  Object? deleteError;
  Completer<void>? readGate;
  int writes = 0;
  int deletes = 0;

  @override
  Future<StoredAlefSession?> read() async {
    final gate = readGate;
    if (gate != null) {
      await gate.future;
    }
    if (readError != null) {
      throw readError!;
    }
    return value;
  }

  @override
  Future<void> write(StoredAlefSession session) async {
    if (writeError != null) {
      throw writeError!;
    }
    writes += 1;
    value = session;
  }

  @override
  Future<void> delete() async {
    deletes += 1;
    if (deleteError != null) {
      throw deleteError!;
    }
    value = null;
  }

  @override
  Future<PendingAlefAuthorization?> readPending() async => pending;

  @override
  Future<void> writePending(PendingAlefAuthorization value) async {
    pending = value;
  }

  @override
  Future<void> deletePending() async {
    pending = null;
  }
}

final class FakeAppAuthGateway implements AppAuthGateway {
  AuthorizationRequest? authorizationRequest;
  EndSessionRequest? endSessionRequest;
  Object? authorizationError;
  Object? endSessionError;
  Object? resumeError;
  AuthorizationResponse? authorizationResult;
  EndSessionResponse endSessionResult = EndSessionResponse(null);
  AuthorizationResumeResponse? resumeResult;
  String? lastNonce;

  @override
  Future<AuthorizationResponse> authorize(AuthorizationRequest request) async {
    authorizationRequest = request;
    lastNonce = request.nonce;
    if (authorizationError != null) {
      throw authorizationError!;
    }
    return authorizationResult ?? authorizationResponse(nonce: request.nonce);
  }

  @override
  Future<EndSessionResponse> endSession(EndSessionRequest request) async {
    endSessionRequest = request;
    if (endSessionError != null) {
      throw endSessionError!;
    }
    return endSessionResult;
  }

  @override
  Future<AuthorizationResumeResponse?> resumePendingAuthorization() async {
    if (resumeError != null) {
      throw resumeError!;
    }
    return resumeResult;
  }
}

FlutterAppAuthPlatformException platformError(String diagnostic) =>
    FlutterAppAuthPlatformException(
      code: 'authorization_failed',
      platformErrorDetails: FlutterAppAuthPlatformErrorDetails(
        error: diagnostic,
        errorDescription: diagnostic,
      ),
    );
