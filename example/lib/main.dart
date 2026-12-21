import 'package:alef_id/alef_id.dart';
import 'package:flutter/material.dart';

void main() {
  runApp(const ExampleApp());
}

final class ExampleApp extends StatefulWidget {
  const ExampleApp({super.key});

  @override
  State<ExampleApp> createState() => _ExampleAppState();
}

final class _ExampleAppState extends State<ExampleApp> {
  late final AlefIdClient _client;

  @override
  void initState() {
    super.initState();
    _client = AlefIdClient(
      AlefIdConfig(
        issuer: Uri.parse('https://id.api.alef.af'),
        clientId: 'replace-with-public-native-client-id',
        redirectUri: Uri.parse('https://alef.af/oauth/callback'),
        postLogoutRedirectUri:
            Uri.parse('https://alef.af/logout/callback'),
      ),
    );
    _initialize();
  }

  Future<void> _initialize() async {
    try {
      await _client.restore();
      await _client.resumePendingAuthorization();
    } on AlefIdException catch (error) {
      _showError(error);
    }
  }

  Future<void> _run(Future<void> Function() operation) async {
    try {
      await operation();
    } on AlefIdCancelledException {
      // The user closed the system browser.
    } on AlefIdException catch (error) {
      _showError(error);
    }
  }

  void _showError(AlefIdException error) {
    if (!mounted) {
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('ALEF ID: ${error.code.name}')),
    );
  }

  @override
  void dispose() {
    _client.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
        home: Scaffold(
          appBar: AppBar(title: const Text('ALEF ID example')),
          body: AlefIdBuilder(
            client: _client,
            builder: (context, state) {
              if (state is AlefAuthInitial || state is AlefAuthLoading) {
                return const Center(child: CircularProgressIndicator());
              }
              if (state is AlefAuthenticated) {
                final profile = state.session.profile;
                return Center(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(profile?.email ?? 'Signed in'),
                      FilledButton(
                        onPressed: () => _run(() async {
                          await _client.fetchProfile();
                        }),
                        child: const Text('Load profile'),
                      ),
                      OutlinedButton(
                        onPressed: () => _run(_client.logout),
                        child: const Text('Sign out'),
                      ),
                    ],
                  ),
                );
              }
              return Center(
                child: FilledButton(
                  onPressed: () => _run(() async {
                    await _client.login();
                  }),
                  child: const Text('Sign in with ALEF ID'),
                ),
              );
            },
          ),
        ),
      );
}
