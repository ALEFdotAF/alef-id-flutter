import 'package:alef_id/alef_id.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('AlefIdConfig', () {
    test('uses public-client OIDC scopes and exact discovery URL', () {
      final config = AlefIdConfig(
        issuer: Uri.parse('https://identity.example.com/tenant'),
        clientId: 'native-client',
        redirectUri: Uri.parse('com.example.app:/oauth2redirect'),
      );

      expect(config.scopes, containsAll(<String>['openid', 'offline_access']));
      expect(
        config.discoveryUri.toString(),
        'https://identity.example.com/tenant/.well-known/openid-configuration',
      );
      expect(() => config.scopes.add('admin'), throwsUnsupportedError);
    });

    test('rejects insecure non-loopback endpoints and URL credentials', () {
      expect(
        () => AlefIdConfig(
          issuer: Uri.parse('http://identity.example.com'),
          clientId: 'client',
          redirectUri: Uri.parse('com.example.app:/oauth2redirect'),
        ),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      expect(
        () => AlefIdConfig(
          issuer: Uri.parse('https://user@identity.example.com'),
          clientId: 'client',
          redirectUri: Uri.parse('com.example.app:/oauth2redirect'),
        ),
        throwsA(isA<AlefIdConfigurationException>()),
      );
    });

    test('allows explicit loopback HTTP only for development', () {
      final config = AlefIdConfig(
        issuer: Uri.parse('http://127.0.0.1:8080'),
        clientId: 'client',
        redirectUri: Uri.parse('http://127.0.0.1:3000/callback'),
        allowInsecureConnections: true,
      );
      expect(config.allowInsecureConnections, isTrue);
    });

    test('requires openid and a usable redirect', () {
      expect(
        () => AlefIdConfig(
          issuer: Uri.parse('https://identity.example.com'),
          clientId: 'client',
          redirectUri: Uri.parse('javascript:callback'),
        ),
        throwsA(isA<AlefIdConfigurationException>()),
      );
      expect(
        () => AlefIdConfig(
          issuer: Uri.parse('https://identity.example.com'),
          clientId: 'client',
          redirectUri: Uri.parse('com.example.app:/callback'),
          scopes: <String>['profile'],
        ),
        throwsA(isA<AlefIdConfigurationException>()),
      );
    });

    for (final reserved in <String>[
      'state',
      'nonce',
      'code_challenge',
      'code_challenge_method',
      'code_verifier',
      'client_secret',
      'access_token',
    ]) {
      test('rejects caller override of $reserved', () {
        expect(
          () => AlefIdConfig(
            issuer: Uri.parse('https://identity.example.com'),
            clientId: 'client',
            redirectUri: Uri.parse('com.example.app:/callback'),
            additionalAuthorizationParameters: <String, String>{
              reserved: 'substituted',
            },
          ),
          throwsA(isA<AlefIdConfigurationException>()),
        );
      });
    }
  });

  test('nonce generation is high entropy and unique', () {
    final first = generateNonce();
    final second = generateNonce();
    expect(first, hasLength(43));
    expect(second, hasLength(43));
    expect(first, isNot(second));
    expect(first, isNot(contains('=')));
  });

  test('login options reject prompt and protocol substitution', () {
    expect(
      () => AlefLoginOptions(
        promptValues: <String>['none', 'login'],
      ).validate(),
      throwsA(isA<AlefIdConfigurationException>()),
    );
    expect(
      () => AlefLoginOptions(
        additionalParameters: <String, String>{'state': 'attacker-state'},
      ).validate(),
      throwsA(isA<AlefIdConfigurationException>()),
    );
  });
}
