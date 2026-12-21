import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import 'test_doubles.dart';

void main() {
  group('discovery', () {
    test('rejects issuer substitution', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(
          discovery: <String, Object>{
            ...validDiscovery(),
            'issuer': 'https://attacker.example.com',
          },
        ),
      );

      await expectLater(
        client.login(),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      client.dispose();
    });

    test('rejects plain PKCE downgrade', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(
          discovery: <String, Object>{
            ...validDiscovery(),
            'code_challenge_methods_supported': <String>['plain', 'S256'],
          },
        ),
      );

      await expectLater(
        client.login(),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      client.dispose();
    });

    test('rejects insecure discovered endpoints', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(
          discovery: <String, Object>{
            ...validDiscovery(),
            'token_endpoint': 'http://identity.example.com/token',
          },
        ),
      );

      await expectLater(
        client.login(),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      client.dispose();
    });

    test('rejects confidential-only token endpoint metadata', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(
          discovery: <String, Object>{
            ...validDiscovery(),
            'token_endpoint_auth_methods_supported': <String>[
              'client_secret_basic',
            ],
          },
        ),
      );

      await expectLater(
        client.login(),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      client.dispose();
    });
  });

  group('profile', () {
    test('parses typed claims and binds subject to validated ID token', () async {
      final store = FakeSessionStore(
        storedSession(idTokenValue: idToken('user-123')),
      );
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(
          handler: (request) async {
            expect(request.headers['Authorization'], 'Bearer access-one');
            expect(request.followRedirects, isFalse);
            return http.Response(
              jsonEncode(<String, Object>{
                'sub': 'user-123',
                'email': 'person@example.com',
                'email_verified': true,
              }),
              200,
            );
          },
        ),
      );

      final profile = await client.fetchProfile();
      expect(profile.subject, 'user-123');
      expect(profile.email, 'person@example.com');
      expect(profile.emailVerified, isTrue);
      expect(store.value?.session.profile?.subject, 'user-123');
      client.dispose();
    });

    test('rejects UserInfo subject substitution', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(
          storedSession(idTokenValue: idToken('user-123')),
        ),
        httpClient: discoveryClient(
          handler: (request) async => http.Response(
            jsonEncode(<String, String>{'sub': 'attacker'}),
            200,
          ),
        ),
      );

      await expectLater(
        client.fetchProfile(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.invalidResponse,
          ),
        ),
      );
      client.dispose();
    });

    test('does not echo provider error bodies', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(storedSession()),
        httpClient: discoveryClient(
          handler: (request) async => http.Response(
            jsonEncode(<String, String>{
              'error': 'invalid_token',
              'error_description': 'sensitive-token-value',
            }),
            401,
          ),
        ),
      );

      await expectLater(
        client.fetchProfile(),
        throwsA(
          isA<AlefIdException>()
              .having((error) => error.code, 'code', AlefIdErrorCode.profileFailed)
              .having((error) => error.oauthCode, 'OAuth code', 'invalid_token')
              .having(
                (error) => error.toString(),
                'redacted',
                isNot(contains('sensitive-token-value')),
              ),
        ),
      );
      client.dispose();
    });

    test('refreshes an expired token before UserInfo', () async {
      final expired = StoredAlefSession(
        issuer: issuer.toString(),
        clientId: 'native-client',
        redirectUri: 'https://login.example.com/oauth/callback',
        session: AlefSession(
          tokens: AlefTokens(
            accessToken: 'expired-access',
            tokenType: 'Bearer',
            accessTokenExpirationDateTime: DateTime.utc(2020),
            scopes: const <String>['openid'],
            refreshToken: 'refresh-one',
            idToken: idToken('user-123'),
          ),
        ),
      );
      final appAuth = FakeAppAuthGateway()
        ..tokenResult = refreshResponse(idToken: idToken('user-123'));
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: FakeSessionStore(expired),
        httpClient: discoveryClient(
          handler: (request) async {
            expect(request.headers['Authorization'], 'Bearer access-two');
            return http.Response(
              jsonEncode(<String, String>{'sub': 'user-123'}),
              200,
            );
          },
        ),
      );

      expect((await client.fetchProfile()).subject, 'user-123');
      expect(appAuth.tokenRequest?.refreshToken, 'refresh-one');
      client.dispose();
    });

    test('bounds oversized responses', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(storedSession()),
        httpClient: MockClient(
          (request) async => http.Response.bytes(
            List<int>.filled(1024 * 1024 + 1, 65),
            200,
          ),
        ),
      );

      await expectLater(
        client.fetchProfile(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.invalidResponse,
          ),
        ),
      );
      client.dispose();
    });
  });
}
