import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

import 'test_doubles.dart';

void main() {
  group('refresh', () {
    test(
      'posts through the Dart HTTP client and preserves unrotated credentials',
      () async {
        http.Request? tokenRequest;
        final store = FakeSessionStore(storedSession());
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: FakeAppAuthGateway(),
          store: store,
          httpClient: discoveryClient(
            handler: (request) async {
              tokenRequest = request;
              expect(request.followRedirects, isFalse);
              expect(request.method, 'POST');
              expect(request.url.path, '/token');
              expect(request.bodyFields['grant_type'], 'refresh_token');
              expect(request.bodyFields['refresh_token'], 'refresh-one');
              expect(request.bodyFields['client_id'], 'native-client');
              expect(request.bodyFields, isNot(contains('client_secret')));
              return jsonResponse(<String, Object?>{
                'access_token': 'access-two',
                'token_type': 'Bearer',
                'expires_in': 3600,
              });
            },
          ),
        );

        final session = await client.refresh();
        expect(tokenRequest, isNotNull);
        expect(session.tokens.accessToken, 'access-two');
        expect(session.tokens.refreshToken, 'refresh-one');
        expect(session.tokens.idToken, store.value?.session.tokens.idToken);
        expect(store.value?.validatedSubject, 'user-123');
        expect(store.value?.session.tokens.accessToken, 'access-two');
        client.dispose();
      },
    );

    test(
      'stores a rotated refresh token and validates a new ID token',
      () async {
        final store = FakeSessionStore(storedSession());
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: FakeAppAuthGateway(),
          store: store,
          httpClient: discoveryClient(
            handler: (request) async => jsonResponse(<String, Object?>{
              'access_token': 'access-two',
              'token_type': 'Bearer',
              'expires_in': 3600,
              'refresh_token': 'refresh-two',
              'id_token': idToken('user-123'),
            }),
          ),
        );

        final session = await client.refresh();
        expect(session.tokens.refreshToken, 'refresh-two');
        expect(store.value?.session.tokens.refreshToken, 'refresh-two');
        expect(store.value?.validatedSubject, 'user-123');
        client.dispose();
      },
    );

    test('rejects a newly issued expired ID token', () async {
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(
          handler: (request) async => jsonResponse(<String, Object?>{
            'access_token': 'access-two',
            'token_type': 'Bearer',
            'refresh_token': 'refresh-two',
            'id_token': signIdToken(
              expiresAt: DateTime.now().toUtc().subtract(
                const Duration(hours: 2),
              ),
              issuedAt: DateTime.now().toUtc().subtract(
                const Duration(hours: 3),
              ),
            ),
          }),
        ),
      );

      await expectLater(
        client.refresh(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.message,
            'message',
            contains('expired'),
          ),
        ),
      );
      expect(store.value?.session.tokens.accessToken, 'access-one');
      client.dispose();
    });

    test('rejects a refreshed ID token with a different subject', () async {
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(
          handler: (request) async => jsonResponse(<String, Object?>{
            'access_token': 'access-two',
            'token_type': 'Bearer',
            'refresh_token': 'refresh-two',
            'id_token': idToken('other-user'),
          }),
        ),
      );

      await expectLater(client.refresh(), throwsA(isA<AlefIdException>()));
      expect(store.value?.session.tokens.accessToken, 'access-one');
      expect(store.value?.validatedSubject, 'user-123');
      client.dispose();
    });

    test('fails cleanly when refresh is unavailable', () async {
      final store = FakeSessionStore(storedSession(refreshToken: null));
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(),
      );

      await expectLater(
        client.refresh(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.refreshUnavailable,
          ),
        ),
      );
      client.dispose();
    });

    test('maps invalid_grant without persisting replacement tokens', () async {
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(
          handler: (request) async =>
              jsonResponse(<String, String>{'error': 'invalid_grant'}, 400),
        ),
      );

      await expectLater(
        client.refresh(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.refreshFailed,
          ),
        ),
      );
      expect(store.value?.session.tokens.accessToken, 'access-one');
      client.dispose();
    });

    test('a 3xx refresh response fails without persisting', () async {
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(
          handler: (request) async {
            expect(request.followRedirects, isFalse);
            return http.Response('', 307);
          },
        ),
      );

      await expectLater(client.refresh(), throwsA(isA<AlefIdException>()));
      expect(store.value?.session.tokens.accessToken, 'access-one');
      client.dispose();
    });
  });

  group('revocation and logout', () {
    test('revokes a public-client token in a form without a secret', () async {
      final requests = <http.Request>[];
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(storedSession()),
        httpClient: discoveryClient(
          handler: (request) async {
            requests.add(request);
            return http.Response('', 200);
          },
        ),
      );

      await client.revoke(tokenType: AlefTokenType.accessToken);
      expect(requests, hasLength(1));
      expect(requests.single.method, 'POST');
      expect(requests.single.url.path, '/revoke');
      expect(requests.single.bodyFields, <String, String>{
        'client_id': 'native-client',
        'token': 'access-one',
        'token_type_hint': 'access_token',
      });
      expect(requests.single.bodyFields, isNot(contains('client_secret')));
      expect(requests.single.headers, isNot(contains('authorization')));
      client.dispose();
    });

    test(
      'logout revokes both credentials, ends browser session, and clears',
      () async {
        final revocations = <http.Request>[];
        final appAuth = FakeAppAuthGateway();
        final store = FakeSessionStore(storedSession());
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: appAuth,
          store: store,
          httpClient: discoveryClient(
            handler: (request) async {
              revocations.add(request);
              return http.Response('', 200);
            },
          ),
        );
        await client.restore();
        final idTokenHint = client.currentSession?.tokens.idToken;

        await client.logout();
        expect(
          revocations.map((request) => request.bodyFields['token_type_hint']),
          <String>['refresh_token', 'access_token'],
        );
        expect(appAuth.endSessionRequest?.idTokenHint, idTokenHint);
        expect(
          appAuth.endSessionRequest?.postLogoutRedirectUrl,
          'https://login.example.com/logout/callback',
        );
        expect(store.value, isNull);
        expect(client.currentSession, isNull);
        expect(client.state, isA<AlefUnauthenticated>());
        client.dispose();
      },
    );

    test(
      'logout clears locally even when revocation and end-session fail',
      () async {
        final appAuth = FakeAppAuthGateway()
          ..endSessionError = FlutterAppAuthUserCancelledException(
            code: 'user_cancelled',
            platformErrorDetails: FlutterAppAuthPlatformErrorDetails(),
          );
        final store = FakeSessionStore(storedSession());
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: appAuth,
          store: store,
          httpClient: discoveryClient(
            handler: (request) async => http.Response(
              jsonEncode(<String, String>{
                'error': 'server_error',
                'error_description': 'secret database details',
              }),
              500,
            ),
          ),
        );
        await client.restore();

        await expectLater(
          client.logout(),
          throwsA(
            isA<AlefIdLogoutException>()
                .having(
                  (error) => error.revocationError,
                  'revocation',
                  isNotNull,
                )
                .having(
                  (error) => error.endSessionError,
                  'endSession',
                  isNotNull,
                )
                .having(
                  (error) => error.toString(),
                  'redacted message',
                  isNot(contains('secret database details')),
                ),
          ),
        );
        expect(store.value, isNull);
        expect(client.currentSession, isNull);
        expect(client.state, isA<AlefUnauthenticated>());
        client.dispose();
      },
    );

    test(
      'logout reports secure deletion failure and still clears memory',
      () async {
        final store = FakeSessionStore(storedSession())
          ..deleteError = StateError('keychain unavailable');
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: FakeAppAuthGateway(),
          store: store,
          httpClient: discoveryClient(),
        );
        await client.restore();
        store.deleteError = StateError('keychain unavailable');

        await expectLater(
          client.logout(),
          throwsA(
            isA<AlefIdLogoutException>().having(
              (error) => error.storageError?.code,
              'storage',
              AlefIdErrorCode.storageFailed,
            ),
          ),
        );
        expect(client.currentSession, isNull);
        expect(client.state, isA<AlefUnauthenticated>());
        client.dispose();
      },
    );
  });
}
