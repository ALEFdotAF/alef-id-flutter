import 'package:alef_id/alef_id.dart';
import 'package:alef_id/src/pending_authorization.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

import 'test_doubles.dart';

void main() {
  group('login', () {
    test(
      'authorizes with AppAuth then exchanges the code in Dart without a secret',
      () async {
        final appAuth = FakeAppAuthGateway();
        final store = FakeSessionStore();
        http.Request? tokenRequest;
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: appAuth,
          store: store,
          httpClient: discoveryClient(
            handler: (request) async {
              if (request.url.path.endsWith('/token')) {
                tokenRequest = request;
                expect(request.followRedirects, isFalse);
                expect(request.method, 'POST');
                expect(request.bodyFields['grant_type'], 'authorization_code');
                expect(request.bodyFields['code'], 'auth-code');
                expect(request.bodyFields['code_verifier'], 'code-verifier');
                expect(request.bodyFields['client_id'], 'native-client');
                expect(request.bodyFields, isNot(contains('client_secret')));
                return tokenSuccessResponse(nonce: appAuth.lastNonce);
              }
              return http.Response('Not found', 404);
            },
          ),
        );

        final session = await client.login(
          options: AlefLoginOptions(
            loginHint: 'person@example.com',
            additionalParameters: <String, String>{'audience': 'alef-api'},
          ),
        );

        final request = appAuth.authorizationRequest;
        expect(request, isNotNull);
        expect(request!.clientId, 'native-client');
        expect(
          request.externalUserAgent,
          ExternalUserAgent.asWebAuthenticationSession,
        );
        expect(request.nonce, isNotNull);
        expect(request.nonce, hasLength(43));
        expect(request.additionalParameters, isNot(contains('state')));
        expect(request.additionalParameters, isNot(contains('code_challenge')));
        expect(request.additionalParameters?['audience'], 'alef-api');
        expect(
          request.serviceConfiguration?.authorizationEndpoint,
          'https://identity.example.com/authorize',
        );
        expect(tokenRequest, isNotNull);
        expect(session.tokens.accessToken, 'access-one');
        expect(store.value?.session.tokens.refreshToken, 'refresh-one');
        expect(store.value?.validatedSubject, 'user-123');
        expect(store.writes, 1);
        expect(client.state, isA<AlefAuthenticated>());
        expect(session.toString(), isNot(contains('access-one')));
        client.dispose();
      },
    );

    test('cancellation is typed and never persists credentials', () async {
      final appAuth = FakeAppAuthGateway()
        ..authorizationError = FlutterAppAuthUserCancelledException(
          code: 'user_cancelled',
          platformErrorDetails: FlutterAppAuthPlatformErrorDetails(),
        );
      final store = FakeSessionStore();
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: loginClient(appAuth: appAuth),
      );

      await expectLater(
        client.login(),
        throwsA(isA<AlefIdCancelledException>()),
      );
      expect(store.value, isNull);
      expect(store.writes, 0);
      expect(client.state, isA<AlefUnauthenticated>());
      client.dispose();
    });

    test('state mismatch reported by AppAuth fails closed', () async {
      await expectCallbackFailure(
        platformError('state_mismatch'),
        AlefIdErrorCode.stateMismatch,
      );
    });

    test('nonce mismatch reported by AppAuth fails closed', () async {
      await expectCallbackFailure(
        platformError('ID token nonce mismatch'),
        AlefIdErrorCode.nonceMismatch,
      );
    });

    test('callback substitution reported by AppAuth fails closed', () async {
      await expectCallbackFailure(
        platformError('redirect URI callback substitution rejected'),
        AlefIdErrorCode.callbackMismatch,
      );
    });

    test('an authorization response without an ID token is rejected', () async {
      final appAuth = FakeAppAuthGateway();
      final store = FakeSessionStore();
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(
          handler: (request) async {
            if (request.url.path.endsWith('/token')) {
              return jsonResponse(<String, Object?>{
                'access_token': 'access-one',
                'token_type': 'Bearer',
                'refresh_token': 'refresh-one',
              });
            }
            return http.Response('Not found', 404);
          },
        ),
      );

      await expectLater(
        client.login(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.invalidResponse,
          ),
        ),
      );
      expect(store.value, isNull);
      client.dispose();
    });

    test('a 3xx token response fails without persisting', () async {
      final appAuth = FakeAppAuthGateway();
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(
          handler: (request) async {
            expect(request.followRedirects, isFalse);
            return http.Response(
              '',
              302,
              headers: const <String, String>{
                'location': 'https://attacker.example.com/token',
              },
            );
          },
        ),
      );

      await expectLater(client.login(), throwsA(isA<AlefIdException>()));
      expect(store.value?.session.tokens.accessToken, 'access-one');
      client.dispose();
    });

    test(
      'offline_access without a refresh token fails and keeps the previous session',
      () async {
        final previous = storedSession();
        final appAuth = FakeAppAuthGateway();
        final store = FakeSessionStore(previous);
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: appAuth,
          store: store,
          httpClient: loginClient(appAuth: appAuth, refreshToken: null),
        );

        await expectLater(
          client.login(),
          throwsA(
            isA<AlefIdException>().having(
              (error) => error.code,
              'code',
              AlefIdErrorCode.invalidResponse,
            ),
          ),
        );
        expect(store.value?.session.tokens.accessToken, 'access-one');
        expect(store.value?.session.tokens.refreshToken, 'refresh-one');
        client.dispose();
      },
    );

    test('a failed re-login keeps the previous stored session', () async {
      final appAuth = FakeAppAuthGateway()
        ..authorizationError = platformError('state_mismatch');
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: loginClient(appAuth: appAuth),
      );
      await client.restore();

      await expectLater(
        client.login(),
        throwsA(isA<AlefIdCallbackException>()),
      );
      expect(store.value?.session.tokens.accessToken, 'access-one');
      expect(store.deletes, 0);
      expect(client.state, isA<AlefAuthenticated>());
      client.dispose();
    });
  });

  group('pending callback recovery', () {
    test('exchanges an authorization-only resumed callback', () async {
      final appAuth = FakeAppAuthGateway()
        ..resumeResult = AuthorizationResumeResponse.authorize(
          authorizationResponse(nonce: 'resume-nonce'),
        );
      final store = FakeSessionStore()
        ..pending = PendingAlefAuthorization(
          nonce: 'resume-nonce',
          issuer: issuer.toString(),
          clientId: 'native-client',
          redirectUri: 'https://login.example.com/oauth/callback',
        );
      appAuth.lastNonce = 'resume-nonce';
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: loginClient(appAuth: appAuth),
      );

      final session = await client.resumePendingAuthorization();
      expect(session?.tokens.accessToken, 'access-one');
      expect(store.value, isNotNull);
      expect(store.value?.validatedSubject, 'user-123');
      expect(client.state, isA<AlefAuthenticated>());
      client.dispose();
    });

    test('returns null without changing an established session', () async {
      final appAuth = FakeAppAuthGateway();
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
      );
      await client.restore();

      expect(await client.resumePendingAuthorization(), isNull);
      expect(client.state, isA<AlefAuthenticated>());
      client.dispose();
    });

    test('rejects resumed callback substitution without storage', () async {
      final appAuth = FakeAppAuthGateway()
        ..resumeError = platformError('callback redirect mismatch');
      final store = FakeSessionStore();
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
      );

      await expectLater(
        client.resumePendingAuthorization(),
        throwsA(
          isA<AlefIdCallbackException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.callbackMismatch,
          ),
        ),
      );
      expect(store.value, isNull);
      client.dispose();
    });

    test(
      'rejects a token resume result from the old code-plus-exchange flow',
      () async {
        final appAuth = FakeAppAuthGateway()
          ..resumeResult = AuthorizationResumeResponse.token(
            AuthorizationTokenResponse(
              'access-one',
              'refresh-one',
              DateTime.utc(2030),
              idToken(),
              'Bearer',
              <String>['openid'],
              null,
              null,
            ),
          );
        final store = FakeSessionStore();
        final client = AlefIdClient.testing(
          config: testConfig(),
          appAuth: appAuth,
          store: store,
          httpClient: discoveryClient(),
        );

        await expectLater(
          client.resumePendingAuthorization(),
          throwsA(isA<AlefIdCallbackException>()),
        );
        expect(store.value, isNull);
        client.dispose();
      },
    );
  });
}

Future<void> expectCallbackFailure(
  Object platformException,
  AlefIdErrorCode code,
) async {
  final appAuth = FakeAppAuthGateway()..authorizationError = platformException;
  final store = FakeSessionStore();
  final client = AlefIdClient.testing(
    config: testConfig(),
    appAuth: appAuth,
    store: store,
    httpClient: loginClient(appAuth: appAuth),
  );

  await expectLater(
    client.login(),
    throwsA(
      isA<AlefIdCallbackException>().having(
        (error) => error.code,
        'code',
        code,
      ),
    ),
  );
  expect(store.value, isNull);
  expect(store.writes, 0);
  expect(client.state, isA<AlefUnauthenticated>());
  client.dispose();
}
