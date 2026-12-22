import 'package:alef_id/alef_id.dart';
import 'package:alef_id/src/secure_session_store.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/testing.dart';

import 'test_doubles.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('secure storage adapter round-trips and deletes a session', () async {
    FlutterSecureStorage.setMockInitialValues(<String, String>{});
    final store = SecureSessionStore(const FlutterSecureStorage());

    await store.write(storedSession());
    expect((await store.read())?.session.tokens.refreshToken, 'refresh-one');
    await store.delete();
    expect(await store.read(), isNull);
  });

  test('restore returns a securely stored session', () async {
    final store = FakeSessionStore(storedSession());
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: store,
      httpClient: discoveryClient(),
    );

    final session = await client.restore();
    expect(session?.tokens.accessToken, 'access-one');
    expect(client.state, isA<AlefAuthenticated>());
    client.dispose();
  });

  test('restore without credentials is unauthenticated', () async {
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(),
      httpClient: discoveryClient(),
    );

    expect(await client.restore(), isNull);
    expect(client.state, isA<AlefUnauthenticated>());
    client.dispose();
  });

  test('corrupt or unreadable storage fails closed and clears', () async {
    final store = FakeSessionStore()
      ..readError = const FormatException('corrupt secure value');
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: store,
      httpClient: discoveryClient(),
    );

    await expectLater(
      client.restore(),
      throwsA(
        isA<AlefIdException>().having(
          (error) => error.code,
          'code',
          AlefIdErrorCode.storageFailed,
        ),
      ),
    );
    expect(store.deletes, 1);
    expect(client.currentSession, isNull);
    expect(client.state, isA<AlefUnauthenticated>());
    client.dispose();
  });

  test(
    'stored session cannot be substituted across client configurations',
    () async {
      final substituted = StoredAlefSession(
        issuer: issuer.toString(),
        clientId: 'another-client',
        redirectUri: 'https://attacker.example.com/callback',
        session: storedSession().session,
      );
      final store = FakeSessionStore(substituted);
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(),
      );

      await expectLater(client.refresh(), throwsA(isA<AlefIdException>()));
      expect(store.deletes, 1);
      client.dispose();
    },
  );

  test('persisted session rejects malformed token metadata', () {
    final json = storedSession().toJson();
    final tokens = Map<String, dynamic>.from(
      json['tokens']! as Map<String, Object?>,
    );
    tokens['accessTokenExpirationDateTime'] = 123;
    json['tokens'] = tokens;

    expect(() => StoredAlefSession.fromJson(json), throwsFormatException);
  });

  test('persisted session includes secure credentials and redacts display', () {
    final stored = storedSession();
    final json = stored.toJson();
    final restored = StoredAlefSession.fromJson(json);

    expect(restored.session.tokens.refreshToken, 'refresh-one');
    expect(restored.issuer, issuer.toString());
    expect(restored.validatedSubject, 'user-123');
    expect(stored.session.toString(), isNot(contains('refresh-one')));
    expect(stored.session.toString(), isNot(contains('access-one')));
    expect(
      stored.session.toString(),
      isNot(contains(stored.session.tokens.idToken)),
    );
  });

  test('reads a version 1 session without validated identity fields', () {
    final json = storedSession().toJson();
    json['version'] = 1;
    json.remove('validatedIssuer');
    json.remove('validatedSubject');
    final restored = StoredAlefSession.fromJson(json);
    expect(restored.session.tokens.accessToken, 'access-one');
    expect(restored.validatedSubject, isNull);
  });

  test(
    'restore keeps an expired but correctly signed ID token when a refresh token exists',
    () async {
      final expired = signIdToken(
        expiresAt: DateTime.now().toUtc().subtract(const Duration(hours: 2)),
        issuedAt: DateTime.now().toUtc().subtract(const Duration(hours: 3)),
      );
      final store = FakeSessionStore(
        storedSession(idTokenValue: expired, refreshToken: 'refresh-one'),
      );
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(),
      );

      final session = await client.restore();
      expect(session?.tokens.refreshToken, 'refresh-one');
      expect(session?.tokens.idToken, expired);
      expect(store.deletes, 0);
      expect(store.value, isNotNull);
      expect(client.state, isA<AlefAuthenticated>());
      client.dispose();
    },
  );

  test(
    'restore recovers a version 1 subject from an expired stored ID token',
    () async {
      final expired = signIdToken(
        expiresAt: DateTime.now().toUtc().subtract(const Duration(hours: 2)),
        issuedAt: DateTime.now().toUtc().subtract(const Duration(hours: 3)),
      );
      final store = FakeSessionStore(
        storedSession(idTokenValue: expired, includeValidatedSubject: false),
      );
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(),
      );

      expect(await client.restore(), isNotNull);
      expect(store.deletes, 0);
      expect(client.state, isA<AlefAuthenticated>());
      client.dispose();
    },
  );

  test(
    'restore with an expired ID token and invalid signature fails and clears',
    () async {
      final expired = signIdToken(
        key: otherSigningKey,
        expiresAt: DateTime.now().toUtc().subtract(const Duration(hours: 2)),
        issuedAt: DateTime.now().toUtc().subtract(const Duration(hours: 3)),
      );
      final store = FakeSessionStore(storedSession(idTokenValue: expired));
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(),
      );

      await expectLater(client.restore(), throwsA(isA<AlefIdException>()));
      expect(store.deletes, 1);
      expect(store.value, isNull);
      expect(client.state, isA<AlefUnauthenticated>());
      client.dispose();
    },
  );

  test(
    'restore with an expired ID token whose subject differs from storage fails',
    () async {
      final expired = signIdToken(
        subject: 'other-user',
        expiresAt: DateTime.now().toUtc().subtract(const Duration(hours: 2)),
        issuedAt: DateTime.now().toUtc().subtract(const Duration(hours: 3)),
      );
      final store = FakeSessionStore(
        storedSession(idTokenValue: expired, subject: 'user-123'),
      );
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: discoveryClient(),
      );

      await expectLater(client.restore(), throwsA(isA<AlefIdException>()));
      expect(store.deletes, 1);
      expect(store.value, isNull);
      expect(client.currentSession, isNull);
      client.dispose();
    },
  );

  test(
    'a JWKS network failure during restore does not delete storage',
    () async {
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: store,
        httpClient: MockClient((request) async {
          if (request.url.path.endsWith('/.well-known/openid-configuration')) {
            return jsonResponse(validDiscovery());
          }
          if (request.url.path.endsWith('/jwks')) {
            throw Exception('jwks network down');
          }
          return jsonResponse(<String, String>{}, 404);
        }),
      );

      await expectLater(
        client.restore(),
        throwsA(
          isA<AlefIdException>().having(
            (error) => error.code,
            'code',
            AlefIdErrorCode.networkFailed,
          ),
        ),
      );
      expect(store.deletes, 0);
      expect(store.value?.session.tokens.refreshToken, 'refresh-one');
      client.dispose();
    },
  );
}
