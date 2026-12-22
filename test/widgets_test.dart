import 'dart:async';

import 'package:alef_id/alef_id.dart';
import 'package:http/http.dart' as http;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'test_doubles.dart';

void main() {
  testWidgets('AlefIdBuilder renders restoration and authenticated state', (
    tester,
  ) async {
    final store = FakeSessionStore(storedSession())
      ..readGate = Completer<void>();
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: store,
      httpClient: discoveryClient(),
    );
    addTearDown(client.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: AlefIdBuilder(
          client: client,
          builder: (context, state) => switch (state) {
            AlefAuthInitial() => const Text('Initial'),
            AlefAuthLoading() => const Text('Loading'),
            AlefUnauthenticated() => const Text('Signed out'),
            AlefAuthenticated(:final session) => Text(
              'Signed in: ${session.tokens.tokenType}',
            ),
          },
        ),
      ),
    );
    expect(find.text('Initial'), findsOneWidget);

    final restore = tester.runAsync(client.restore);
    await tester.pump();
    expect(find.text('Loading'), findsOneWidget);
    store.readGate!.complete();
    await restore;
    await tester.pump();
    expect(find.text('Signed in: Bearer'), findsOneWidget);

    await tester.runAsync(
      () => client.logout(endSession: false, revokeTokens: false),
    );
    await tester.pump();
    expect(find.text('Signed out'), findsOneWidget);
  });

  testWidgets('AlefIdBuilder renders a signed-out state', (tester) async {
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(),
      httpClient: discoveryClient(),
    );
    addTearDown(client.dispose);
    await tester.runAsync(client.restore);

    await tester.pumpWidget(
      MaterialApp(
        home: AlefIdBuilder(
          client: client,
          builder: (context, state) => Text(state.runtimeType.toString()),
        ),
      ),
    );
    expect(find.text('AlefUnauthenticated'), findsOneWidget);
  });

  testWidgets('AlefLoginButton shows the branded button when signed out', (
    tester,
  ) async {
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(),
      httpClient: discoveryClient(),
    );
    addTearDown(client.dispose);
    await tester.runAsync(client.restore);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: AlefLoginButton(client: client)),
      ),
    );
    expect(find.text('Continue with ALEF'), findsOneWidget);
    expect(find.byKey(const Key('alef-login-button')), findsOneWidget);
  });

  testWidgets('AlefLoginButton shows the ALEF ID profile and continue action', (
    tester,
  ) async {
    final profile = AlefProfile.fromJson(<String, dynamic>{
      'sub': 'user-123',
      'name': 'Alef User',
      'email': 'user@example.com',
    });
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(storedSession(profile: profile)),
      httpClient: discoveryClient(
        handler: (request) async => http.Response('', 200),
      ),
    );
    addTearDown(client.dispose);
    await tester.runAsync(client.restore);
    AlefProfile? continued;

    Object? logoutError;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AlefLoginButton(
            client: client,
            showLogout: true,
            onContinue: (profile) => continued = profile,
            onError: (error) => logoutError = error,
          ),
        ),
      ),
    );
    await tester.pump();

    expect(find.byKey(const Key('alef-profile-card')), findsOneWidget);
    expect(find.text('Alef User'), findsOneWidget);
    expect(find.textContaining('user@example.com'), findsOneWidget);
    expect(find.textContaining('Signed in with ALEF ID'), findsOneWidget);

    await tester.tap(find.text('Continue as Alef User'));
    expect(continued?.name, 'Alef User');

    await tester.tap(find.byKey(const Key('alef-login-logout')));
    await tester.pump();
    await tester.runAsync(() async {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    });
    await tester.pumpAndSettle();
    expect(logoutError, isNull, reason: '$logoutError');
    expect(find.text('Continue with ALEF'), findsOneWidget);
  });

  testWidgets(
    'AlefLoginButton uses translated labels and RTL for Pashto and Dari',
    (tester) async {
      final client = AlefIdClient.testing(
        config: testConfig(),
        appAuth: FakeAppAuthGateway(),
        store: FakeSessionStore(),
        httpClient: discoveryClient(),
      );
      addTearDown(client.dispose);
      await tester.runAsync(client.restore);

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: AlefLoginButton(client: client, locale: AlefLocale.ps),
          ),
        ),
      );
      expect(find.text('له ALEF سره دوام ورکړئ'), findsOneWidget);
      expect(
        tester
            .widget<Directionality>(find.byType(Directionality).last)
            .textDirection,
        TextDirection.rtl,
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: AlefLoginButton(client: client, locale: 'da'),
          ),
        ),
      );
      expect(find.text('ادامه با ALEF'), findsOneWidget);
      expect(
        tester
            .widget<Directionality>(find.byType(Directionality).last)
            .textDirection,
        TextDirection.rtl,
      );
    },
  );

  testWidgets('a non-https picture falls back to initials', (tester) async {
    final profile = AlefProfile.fromJson(<String, dynamic>{
      'sub': 'user-123',
      'name': 'Alef User',
      'picture': 'http://cdn.example.com/avatar.png',
    });
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(storedSession(profile: profile)),
      httpClient: discoveryClient(),
    );
    addTearDown(client.dispose);
    await tester.runAsync(client.restore);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: AlefLoginButton(client: client)),
      ),
    );
    await tester.pump();

    final avatar = tester.widget<CircleAvatar>(find.byType(CircleAvatar));
    expect(avatar.backgroundImage, isNull);
    expect(find.text('AU'), findsOneWidget);
  });
}
