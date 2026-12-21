import 'package:alef_id/alef_id.dart';
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_test/flutter_test.dart';

import 'test_doubles.dart';

void main() {
  group('login', () {
    test('delegates code exchange to AppAuth with nonce and no secret', () async {
      final appAuth = FakeAppAuthGateway();
      final store = FakeSessionStore();
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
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
      expect(request.clientSecret, isNull);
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
      expect(session.tokens.accessToken, 'access-one');
      expect(store.value?.session.tokens.refreshToken, 'refresh-one');
      expect(store.writes, 1);
      expect(client.state, isA<AlefAuthenticated>());
      expect(session.toString(), isNot(contains('access-one')));
      client.dispose();
    });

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
        httpClient: discoveryClient(),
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
      final appAuth = FakeAppAuthGateway()
        ..authorizationResult = authorizationResponse(idTokenValue: null);
      final store = FakeSessionStore();
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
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
  });

  group('pending callback recovery', () {
    test('persists AppAuth code-plus-exchange result', () async {
      final appAuth = FakeAppAuthGateway()
        ..resumeResult = AuthorizationResumeResponse.token(authorizationResponse());
      final store = FakeSessionStore();
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(),
      );

      final session = await client.resumePendingAuthorization();
      expect(session?.tokens.accessToken, 'access-one');
      expect(store.value, isNotNull);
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

    test('rejects an incompatible authorization-only pending result', () async {
      final appAuth = FakeAppAuthGateway()
        ..resumeResult = AuthorizationResumeResponse.authorize(
          const AuthorizationResponse(authorizationCode: 'untrusted-code'),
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
    });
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
    httpClient: discoveryClient(),
  );

  await expectLater(
    client.login(),
    throwsA(
      isA<AlefIdCallbackException>().having((error) => error.code, 'code', code),
    ),
  );
  expect(store.value, isNull);
  expect(store.writes, 0);
  expect(client.state, isA<AlefUnauthenticated>());
  client.dispose();
}
