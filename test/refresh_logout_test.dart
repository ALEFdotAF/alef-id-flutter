import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

import 'test_doubles.dart';

void main() {
  group('refresh', () {
    test('uses AppAuth and preserves unrotated credentials', () async {
      final appAuth = FakeAppAuthGateway();
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
      );

      final session = await client.refresh();
      expect(appAuth.tokenRequest?.refreshToken, 'refresh-one');
      expect(appAuth.tokenRequest?.clientSecret, isNull);
      expect(appAuth.tokenRequest?.scopes, isNull);
      expect(session.tokens.accessToken, 'access-two');
      expect(session.tokens.refreshToken, 'refresh-one');
      expect(session.tokens.idToken, 'id-one');
      expect(store.value?.session.tokens.accessToken, 'access-two');
      client.dispose();
    });

    test('stores a rotated refresh token', () async {
      final appAuth = FakeAppAuthGateway()
        ..tokenResult = refreshResponse(
          refreshToken: 'refresh-two',
          idToken: 'id-two',
        );
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
      );

      final session = await client.refresh();
      expect(session.tokens.refreshToken, 'refresh-two');
      expect(session.tokens.idToken, 'id-two');
      expect(store.value?.session.tokens.refreshToken, 'refresh-two');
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

    test('maps native invalid_grant without persisting replacement tokens', () async {
      final appAuth = FakeAppAuthGateway()
        ..tokenError = FlutterAppAuthPlatformException(
          code: 'token_failed',
          platformErrorDetails: FlutterAppAuthPlatformErrorDetails(
            error: 'invalid_grant',
          ),
        );
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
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

    test('logout revokes both credentials, ends browser session, and clears', () async {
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

      await client.logout();
      expect(
        revocations.map((request) => request.bodyFields['token_type_hint']),
        <String>['refresh_token', 'access_token'],
      );
      expect(appAuth.endSessionRequest?.idTokenHint, 'id-one');
      expect(
        appAuth.endSessionRequest?.postLogoutRedirectUrl,
        'https://login.example.com/logout/callback',
      );
      expect(store.value, isNull);
      expect(client.currentSession, isNull);
      expect(client.state, isA<AlefUnauthenticated>());
      client.dispose();
    });

    test('logout clears locally even when revocation and end-session fail', () async {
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
              .having((error) => error.revocationError, 'revocation', isNotNull)
              .having((error) => error.endSessionError, 'endSession', isNotNull)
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
    });

    test('logout reports secure deletion failure and still clears memory', () async {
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
    });
  });
}
