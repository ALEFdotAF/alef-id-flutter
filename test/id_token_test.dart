import 'dart:async';

import 'package:alef_id/alef_id.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:jose/jose.dart';

import 'test_doubles.dart';

void main() {
  Future<void> loginWithToken(
    String Function(String? nonce) token, {
    Map<String, Object?> Function()? jwks,
  }) async {
    final appAuth = FakeAppAuthGateway();
    final store = FakeSessionStore();
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: appAuth,
      store: store,
      httpClient: discoveryClient(
        jwks: jwks?.call(),
        handler: (request) async {
          if (request.url.path.endsWith('/token')) {
            return tokenSuccessResponse(idTokenValue: token(appAuth.lastNonce));
          }
          return http.Response('Not found', 404);
        },
      ),
    );
    try {
      await client.login();
      fail('login should have rejected the ID token');
    } on AlefIdException {
      expect(store.value, isNull);
    } finally {
      client.dispose();
    }
  }

  test('accepts a valid RS256 ID token', () async {
    final appAuth = FakeAppAuthGateway();
    final store = FakeSessionStore();
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: appAuth,
      store: store,
      httpClient: loginClient(appAuth: appAuth),
    );

    final session = await client.login();
    expect(session.tokens.idToken, isNotNull);
    expect(store.value?.validatedSubject, 'user-123');
    expect(store.value?.validatedIssuer, issuer.toString());
    client.dispose();
  });

  test('rejects an ID token signed with the wrong key', () async {
    await loginWithToken(
      (nonce) => signIdToken(key: otherSigningKey, nonce: nonce),
    );
  });

  test('rejects alg none', () async {
    await loginWithToken(
      (nonce) => signIdToken(algorithm: 'none', nonce: nonce),
    );
  });

  test('rejects HS256', () async {
    final hmac = JsonWebKey.generate('HS256');
    await loginWithToken(
      (nonce) => signIdToken(key: hmac, algorithm: 'HS256', nonce: nonce),
    );
  });

  test('rejects the wrong issuer', () async {
    await loginWithToken(
      (nonce) => signIdToken(
        issuerValue: 'https://attacker.example.com',
        nonce: nonce,
      ),
    );
  });

  test('rejects the wrong audience', () async {
    await loginWithToken(
      (nonce) => signIdToken(audience: 'other-client', nonce: nonce),
    );
  });

  test('rejects a bad azp', () async {
    await loginWithToken(
      (nonce) => signIdToken(
        audience: <String>['native-client', 'other-client'],
        azp: 'other-client',
        nonce: nonce,
      ),
    );
  });

  test('rejects an expired ID token', () async {
    await loginWithToken(
      (nonce) => signIdToken(
        nonce: nonce,
        expiresAt: DateTime.now().toUtc().subtract(const Duration(minutes: 5)),
        issuedAt: DateTime.now().toUtc().subtract(const Duration(minutes: 10)),
      ),
    );
  });

  test('rejects a missing nonce', () async {
    final appAuth = FakeAppAuthGateway();
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: appAuth,
      store: FakeSessionStore(),
      httpClient: discoveryClient(
        handler: (request) async =>
            tokenSuccessResponse(idTokenValue: signIdToken(nonce: null)),
      ),
    );
    await expectLater(
      client.login(),
      throwsA(
        isA<AlefIdCallbackException>().having(
          (error) => error.code,
          'code',
          AlefIdErrorCode.nonceMismatch,
        ),
      ),
    );
    client.dispose();
  });

  test('rejects a wrong nonce', () async {
    await expectLater(
      () async {
        final appAuth = FakeAppAuthGateway();
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: appAuth,
          store: FakeSessionStore(),
          httpClient: discoveryClient(
            handler: (request) async => tokenSuccessResponse(
              idTokenValue: signIdToken(nonce: 'wrong-nonce'),
            ),
          ),
        );
        try {
          await client.login();
        } finally {
          client.dispose();
        }
      }(),
      throwsA(
        isA<AlefIdCallbackException>().having(
          (error) => error.code,
          'code',
          AlefIdErrorCode.nonceMismatch,
        ),
      ),
    );
  });

  test('rejects missing, empty, and non-string sub', () async {
    await loginWithToken(
      (nonce) => signIdToken(includeSubject: false, nonce: nonce),
    );
    await loginWithToken((nonce) => signIdToken(rawSubject: '', nonce: nonce));
    await loginWithToken((nonce) => signIdToken(rawSubject: 12, nonce: nonce));
  });

  test('unknown kid triggers one JWKS refetch', () async {
    var jwksFetches = 0;
    final appAuth = FakeAppAuthGateway();
    final store = FakeSessionStore();
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: appAuth,
      store: store,
      httpClient: _JwksSequenceClient(
        onJwks: () {
          jwksFetches += 1;
          if (jwksFetches == 1) {
            return jwksDocument();
          }
          return jwksDocument(kid: rotatedKeyId);
        },
        onToken: () => tokenSuccessResponse(
          idTokenValue: signIdToken(
            kid: rotatedKeyId,
            nonce: appAuth.lastNonce,
          ),
        ),
      ),
    );

    await client.login();
    expect(jwksFetches, 2);
    expect(store.value?.validatedSubject, 'user-123');
    client.dispose();
  });
}

final class _JwksSequenceClient extends http.BaseClient {
  _JwksSequenceClient({required this.onJwks, required this.onToken});

  final Map<String, Object?> Function() onJwks;
  final http.Response Function() onToken;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    late final http.Response response;
    if (request.url.path.endsWith('/.well-known/openid-configuration')) {
      response = jsonResponse(validDiscovery());
    } else if (request.url.path.endsWith('/jwks')) {
      expect(request.followRedirects, isFalse);
      response = jsonResponse(onJwks());
    } else if (request.url.path.endsWith('/token')) {
      response = onToken();
    } else {
      response = http.Response('Not found', 404);
    }
    return http.StreamedResponse(
      Stream<List<int>>.fromIterable(<List<int>>[response.bodyBytes]),
      response.statusCode,
      headers: response.headers,
      request: request,
    );
  }
}
