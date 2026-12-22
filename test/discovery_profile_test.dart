import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:alef_id/src/secure_session_store.dart';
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

    test('requires jwks_uri on the issuer origin', () async {
      final missing = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(
          discovery: <String, Object>{...validDiscovery()..remove('jwks_uri')},
        ),
      );
      await expectLater(
        missing.login(),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      missing.dispose();

      final foreign = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(
          discovery: <String, Object>{
            ...validDiscovery(),
            'jwks_uri': 'https://cdn.example.com/jwks',
          },
        ),
      );
      await expectLater(
        foreign.login(),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      foreign.dispose();
    });

    test('rejects a JWKS HTTP redirect', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(storedSession()),
        httpClient: MockClient((request) async {
          if (request.url.path.endsWith('/.well-known/openid-configuration')) {
            return jsonResponse(validDiscovery());
          }
          if (request.url.path.endsWith('/jwks')) {
            expect(request.followRedirects, isFalse);
            return http.Response(
              '',
              302,
              headers: const <String, String>{
                'location': 'https://attacker.example.com/jwks',
              },
            );
          }
          return http.Response('Not found', 404);
        }),
      );

      await expectLater(client.fetchProfile(), throwsA(isA<AlefIdException>()));
      client.dispose();
    });
  });

  group('profile', () {
    test(
      'parses typed claims and binds subject to validated ID token',
      () async {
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
      },
    );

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

    test(
      'rejects UserInfo when a stored subject exists without an ID token',
      () async {
        final stored = StoredAlefSession(
          issuer: issuer.toString(),
          clientId: 'native-client',
          redirectUri: 'https://login.example.com/oauth/callback',
          validatedIssuer: issuer.toString(),
          validatedSubject: 'user-123',
          session: AlefSession(
            tokens: AlefTokens(
              accessToken: 'access-one',
              tokenType: 'Bearer',
              accessTokenExpirationDateTime: DateTime.utc(2030),
              scopes: const <String>['openid'],
              refreshToken: 'refresh-one',
            ),
          ),
        );
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: FakeAppAuthGateway(),
          store: FakeSessionStore(stored),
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
      },
    );

    test('rejects UserInfo when no validated subject is known', () async {
      final stored = StoredAlefSession(
        issuer: issuer.toString(),
        clientId: 'native-client',
        redirectUri: 'https://login.example.com/oauth/callback',
        session: AlefSession(
          tokens: AlefTokens(
            accessToken: 'access-one',
            tokenType: 'Bearer',
            accessTokenExpirationDateTime: DateTime.utc(2030),
            scopes: const <String>['openid'],
          ),
        ),
      );
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(stored),
        httpClient: discoveryClient(
          handler: (request) async => http.Response(
            jsonEncode(<String, String>{'sub': 'user-123'}),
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
              .having(
                (error) => error.code,
                'code',
                AlefIdErrorCode.profileFailed,
              )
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
      final expired = storedSession(
        accessToken: 'expired-access',
        expiresAt: DateTime.utc(2020),
        idTokenValue: idToken('user-123'),
      );
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(expired),
        httpClient: discoveryClient(
          handler: (request) async {
            if (request.url.path.endsWith('/token')) {
              expect(request.followRedirects, isFalse);
              expect(request.bodyFields['refresh_token'], 'refresh-one');
              return jsonResponse(<String, Object?>{
                'access_token': 'access-two',
                'token_type': 'Bearer',
                'expires_in': 3600,
                'id_token': idToken('user-123'),
              });
            }
            expect(request.headers['Authorization'], 'Bearer access-two');
            return http.Response(
              jsonEncode(<String, String>{'sub': 'user-123'}),
              200,
            );
          },
        ),
      );

      expect((await client.fetchProfile()).subject, 'user-123');
      client.dispose();
    });

    test('bounds oversized responses', () async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(storedSession()),
        httpClient: MockClient((request) async {
          if (request.url.path.endsWith('/.well-known/openid-configuration')) {
            return jsonResponse(validDiscovery());
          }
          if (request.url.path.endsWith('/jwks')) {
            return jsonResponse(jwksDocument());
          }
          return http.Response.bytes(
            List<int>.filled(1024 * 1024 + 1, 65),
            200,
          );
        }),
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
