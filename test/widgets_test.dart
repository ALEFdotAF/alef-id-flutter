import 'package:alef_id/alef_id.dart';
import 'package:http/http.dart' as http;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'test_doubles.dart';

void main() {
  testWidgets('AlefIdBuilder renders restoration and authenticated state', (tester) async {
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(storedSession()),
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
            AlefAuthenticated(:final session) =>
              Text('Signed in: ${session.tokens.tokenType}'),
          },
        ),
      ),
    );
    expect(find.text('Initial'), findsOneWidget);

    final restore = client.restore();
    await tester.pump();
    expect(find.text('Loading'), findsOneWidget);
    await restore;
    await tester.pump();
    expect(find.text('Signed in: Bearer'), findsOneWidget);

    await client.logout(endSession: false, revokeTokens: false);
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
    await client.restore();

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

  testWidgets('AlefLoginButton shows the branded button when signed out', (tester) async {
    final client = AlefIdClient.testing(
      config: testConfig(),
      appAuth: FakeAppAuthGateway(),
      store: FakeSessionStore(),
      httpClient: discoveryClient(),
    );
    addTearDown(client.dispose);
    await client.restore();

    await tester.pumpWidget(
      MaterialApp(home: Scaffold(body: AlefLoginButton(client: client))),
    );
    expect(find.text('Continue with ALEF'), findsOneWidget);
    expect(find.byKey(const Key('alef-login-button')), findsOneWidget);
  });

  testWidgets('AlefLoginButton shows the ALEF ID profile and continue action', (tester) async {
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
    await client.restore();
    AlefProfile? continued;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AlefLoginButton(
            client: client,
            showLogout: true,
            onContinue: (profile) => continued = profile,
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

    await tester.tap(find.text('Sign out'));
    await tester.pumpAndSettle();
    expect(find.text('Continue with ALEF'), findsOneWidget);
  });
}
