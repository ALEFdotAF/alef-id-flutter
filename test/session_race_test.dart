import 'dart:async';
import 'dart:convert';

import 'package:alef_id/alef_id.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

import 'test_doubles.dart';

void main() {
  test('logout during fetchProfile does not persist a stale profile', () async {
    final profileGate = Completer<void>();
    final store = FakeSessionStore(storedSession());
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: store,
      httpClient: discoveryClient(
        handler: (request) async {
          if (request.url.path.endsWith('/userinfo')) {
            await profileGate.future;
            return http.Response(
              jsonEncode(<String, String>{
                'sub': 'user-123',
                'name': 'Stale User',
              }),
              200,
            );
          }
          return http.Response('', 200);
        },
      ),
    );
    await client.restore();

    final pending = client.fetchProfile();
    await Future<void>.delayed(Duration.zero);
    await client.logout(revokeTokens: false, endSession: false);
    profileGate.complete();

    await expectLater(pending, throwsA(isA<AlefIdException>()));
    expect(store.value, isNull);
    expect(client.currentSession, isNull);
    expect(client.state, isA<AlefUnauthenticated>());
    client.dispose();
  });

  test(
    'a new login during fetchProfile does not persist the stale profile',
    () async {
      final profileGate = Completer<void>();
      var userInfoCalls = 0;
      final appAuth = FakeAppAuthGateway();
      final store = FakeSessionStore(storedSession());
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: appAuth,
        store: store,
        httpClient: discoveryClient(
          handler: (request) async {
            if (request.url.path.endsWith('/userinfo')) {
              userInfoCalls += 1;
              if (userInfoCalls == 1) {
                await profileGate.future;
                return http.Response(
                  jsonEncode(<String, String>{
                    'sub': 'user-123',
                    'name': 'Stale User',
                  }),
                  200,
                );
              }
            }
            if (request.url.path.endsWith('/token')) {
              return tokenSuccessResponse(
                accessToken: 'access-new',
                refreshToken: 'refresh-new',
                nonce: appAuth.lastNonce,
                subject: 'user-456',
              );
            }
            return http.Response('Not found', 404);
          },
        ),
      );
      await client.restore();

      final pending = client.fetchProfile();
      await Future<void>.delayed(const Duration(milliseconds: 10));
      await client.login();
      profileGate.complete();
      await expectLater(pending, throwsA(isA<AlefIdException>()));
      expect(store.value?.session.tokens.accessToken, 'access-new');
      expect(store.value?.session.profile?.name, isNot('Stale User'));
      expect(store.value?.validatedSubject, 'user-456');
      client.dispose();
    },
  );
}
