import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:alef_id/src/app_auth_gateway.dart';
import 'package:alef_id/src/secure_session_store.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

final Uri issuer = Uri.parse('https://identity.example.com');

AlefIdConfig testConfig({
  Uri? redirectUri,
  Uri? postLogoutRedirectUri,
}) =>
    AlefIdConfig(
      issuer: issuer,
      clientId: 'native-client',
      redirectUri:
          redirectUri ?? Uri.parse('https://login.example.com/oauth/callback'),
      postLogoutRedirectUri: postLogoutRedirectUri ??
          Uri.parse('https://login.example.com/logout/callback'),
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

MockClient discoveryClient({
  Map<String, Object>? discovery,
  Future<http.Response> Function(http.Request request)? handler,
}) =>
    MockClient((request) async {
      if (request.url.path.endsWith('/.well-known/openid-configuration')) {
        return http.Response(
          jsonEncode(discovery ?? validDiscovery()),
          200,
          headers: const <String, String>{'content-type': 'application/json'},
        );
      }
      if (handler != null) {
        return handler(request);
      }
      return http.Response('Not found', 404);
    });

String idToken(String subject) {
  String encode(Map<String, Object> value) =>
      base64Url.encode(utf8.encode(jsonEncode(value))).replaceAll('=', '');
  return '${encode(<String, Object>{'alg': 'RS256', 'typ': 'JWT'})}.'
      '${encode(<String, Object>{'sub': subject, 'nonce': 'validated-by-appauth'})}.'
      'native-validated-signature';
}

AuthorizationTokenResponse authorizationResponse({
  String accessToken = 'access-one',
  String? refreshToken = 'refresh-one',
  String? idTokenValue = 'id-one',
}) =>
    AuthorizationTokenResponse(
      accessToken,
      refreshToken,
      DateTime.utc(2030),
      idTokenValue,
      'Bearer',
      <String>['openid', 'profile'],
      null,
      null,
    );

TokenResponse refreshResponse({
  String accessToken = 'access-two',
  String? refreshToken,
  String? idToken,
}) =>
    TokenResponse(
      accessToken,
      refreshToken,
      DateTime.utc(2031),
      idToken,
      'Bearer',
      <String>['openid', 'profile'],
      null,
    );

StoredAlefSession storedSession({
  String accessToken = 'access-one',
  String? refreshToken = 'refresh-one',
  String? idTokenValue = 'id-one',
  AlefProfile? profile,
}) =>
    StoredAlefSession(
      issuer: issuer.toString(),
      clientId: 'native-client',
      redirectUri: 'https://login.example.com/oauth/callback',
      session: AlefSession(
        profile: profile,
        tokens: AlefTokens(
          accessToken: accessToken,
          tokenType: 'Bearer',
          accessTokenExpirationDateTime: DateTime.utc(2030),
          scopes: const <String>['openid', 'profile'],
          refreshToken: refreshToken,
          idToken: idTokenValue,
        ),
      ),
    );

final class FakeSessionStore implements SessionStore {
  FakeSessionStore([this.value]);

  StoredAlefSession? value;
  Object? readError;
  Object? writeError;
  Object? deleteError;
  int writes = 0;
  int deletes = 0;

  @override
  Future<StoredAlefSession?> read() async {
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
}

final class FakeAppAuthGateway implements AppAuthGateway {
  AuthorizationTokenRequest? authorizationRequest;
  TokenRequest? tokenRequest;
  EndSessionRequest? endSessionRequest;
  Object? authorizationError;
  Object? tokenError;
  Object? endSessionError;
  Object? resumeError;
  AuthorizationTokenResponse authorizationResult = authorizationResponse();
  TokenResponse tokenResult = refreshResponse();
  EndSessionResponse endSessionResult = EndSessionResponse(null);
  AuthorizationResumeResponse? resumeResult;

  @override
  Future<AuthorizationTokenResponse> authorizeAndExchangeCode(
    AuthorizationTokenRequest request,
  ) async {
    authorizationRequest = request;
    if (authorizationError != null) {
      throw authorizationError!;
    }
    return authorizationResult;
  }

  @override
  Future<TokenResponse> token(TokenRequest request) async {
    tokenRequest = request;
    if (tokenError != null) {
      throw tokenError!;
    }
    return tokenResult;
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

FlutterAppAuthPlatformException platformError(
  String diagnostic,
) =>
    FlutterAppAuthPlatformException(
      code: 'authorization_failed',
      platformErrorDetails: FlutterAppAuthPlatformErrorDetails(
        error: diagnostic,
        errorDescription: diagnostic,
      ),
    );
