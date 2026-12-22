import 'dart:convert';
import 'dart:math';

import 'errors.dart';

const _reservedAuthorizationParameters = <String>{
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'code_verifier',
  'client_secret',
};

final class AlefIdConfig {
  AlefIdConfig({
    required this.issuer,
    required this.clientId,
    required this.redirectUri,
    this.postLogoutRedirectUri,
    List<String> scopes = const <String>[
      'openid',
      'profile',
      'email',
      'offline_access',
    ],
    Map<String, String> additionalAuthorizationParameters =
        const <String, String>{},
    this.allowInsecureConnections = false,
    this.requestTimeout = const Duration(seconds: 15),
  }) : scopes = List<String>.unmodifiable(scopes),
       additionalAuthorizationParameters = Map<String, String>.unmodifiable(
         additionalAuthorizationParameters,
       ) {
    _validateEndpoint(
      issuer,
      name: 'issuer',
      allowInsecure: allowInsecureConnections,
    );
    if (issuer.hasQuery || issuer.hasFragment) {
      throw const AlefIdConfigurationException(
        'The issuer must not contain a query or fragment.',
      );
    }
    _validateRedirect(
      redirectUri,
      name: 'redirectUri',
      allowInsecure: allowInsecureConnections,
    );
    final postLogout = postLogoutRedirectUri;
    if (postLogout != null) {
      _validateRedirect(
        postLogout,
        name: 'postLogoutRedirectUri',
        allowInsecure: allowInsecureConnections,
      );
    }
    if (clientId.isEmpty ||
        clientId.trim() != clientId ||
        clientId.contains(RegExp(r'\s'))) {
      throw const AlefIdConfigurationException(
        'clientId must be non-empty and contain no whitespace.',
      );
    }
    if (scopes.isEmpty || !scopes.contains('openid')) {
      throw const AlefIdConfigurationException('The openid scope is required.');
    }
    if (scopes.any((scope) => scope.isEmpty || scope.trim() != scope) ||
        scopes.toSet().length != scopes.length) {
      throw const AlefIdConfigurationException(
        'Scopes must be unique, non-empty, and contain no surrounding whitespace.',
      );
    }
    validateAuthorizationParameters(additionalAuthorizationParameters);
    if (requestTimeout <= Duration.zero) {
      throw const AlefIdConfigurationException(
        'requestTimeout must be positive.',
      );
    }
  }

  final Uri issuer;
  final String clientId;
  final Uri redirectUri;
  final Uri? postLogoutRedirectUri;
  final List<String> scopes;
  final Map<String, String> additionalAuthorizationParameters;
  final bool allowInsecureConnections;
  final Duration requestTimeout;

  Uri get discoveryUri => Uri.parse(
    '${issuer.toString().replaceFirst(RegExp(r'/$'), '')}'
    '/.well-known/openid-configuration',
  );
}

final class AlefLoginOptions {
  AlefLoginOptions({
    this.loginHint,
    List<String> promptValues = const <String>[],
    Map<String, String> additionalParameters = const <String, String>{},
  }) : promptValues = List<String>.unmodifiable(promptValues),
       additionalParameters = Map<String, String>.unmodifiable(
         additionalParameters,
       );

  final String? loginHint;
  final List<String> promptValues;
  final Map<String, String> additionalParameters;

  void validate() {
    if (loginHint != null && loginHint!.isEmpty) {
      throw const AlefIdConfigurationException('loginHint must not be empty.');
    }
    if (promptValues.any((prompt) => prompt.isEmpty) ||
        promptValues.toSet().length != promptValues.length ||
        (promptValues.contains('none') && promptValues.length > 1)) {
      throw const AlefIdConfigurationException(
        'Prompt values must be unique and non-empty; none cannot be combined.',
      );
    }
    validateAuthorizationParameters(additionalParameters);
  }
}

void validateAuthorizationParameters(Map<String, String> parameters) {
  for (final entry in parameters.entries) {
    final name = entry.key.toLowerCase();
    if (name.isEmpty ||
        entry.value.isEmpty ||
        _reservedAuthorizationParameters.contains(name) ||
        name.contains('secret') ||
        name.contains('token')) {
      throw AlefIdConfigurationException(
        'Authorization parameter "${entry.key}" is reserved or invalid.',
      );
    }
  }
}

void validateProviderEndpoint(
  Uri uri, {
  required String name,
  required bool allowInsecure,
}) {
  _validateEndpoint(uri, name: name, allowInsecure: allowInsecure);
}

String generateNonce() {
  final random = Random.secure();
  final bytes = List<int>.generate(32, (_) => random.nextInt(256));
  return base64Url.encode(bytes).replaceAll('=', '');
}

void _validateEndpoint(
  Uri uri, {
  required String name,
  required bool allowInsecure,
}) {
  if (!uri.isAbsolute ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      uri.hasFragment) {
    throw AlefIdConfigurationException(
      '$name must be an absolute URL without credentials or a fragment.',
    );
  }
  final scheme = uri.scheme.toLowerCase();
  if (scheme != 'https' && scheme != 'http') {
    throw AlefIdConfigurationException('$name must use HTTP or HTTPS.');
  }
  final loopback =
      uri.host == 'localhost' || uri.host == '127.0.0.1' || uri.host == '::1';
  if (scheme != 'https' && !(allowInsecure && loopback)) {
    throw AlefIdConfigurationException(
      '$name must use HTTPS; insecure HTTP is limited to explicit loopback development.',
    );
  }
}

void _validateRedirect(
  Uri uri, {
  required String name,
  required bool allowInsecure,
}) {
  if (!uri.isAbsolute ||
      uri.userInfo.isNotEmpty ||
      uri.hasFragment ||
      uri.scheme.isEmpty) {
    throw AlefIdConfigurationException(
      '$name must be absolute and must not contain credentials or a fragment.',
    );
  }
  final scheme = uri.scheme.toLowerCase();
  if (scheme == 'http' || scheme == 'https') {
    _validateEndpoint(uri, name: name, allowInsecure: allowInsecure);
    return;
  }
  if (const <String>{'data', 'file', 'javascript'}.contains(scheme) ||
      (uri.host.isEmpty && uri.path.isEmpty)) {
    throw AlefIdConfigurationException('$name has an unsupported scheme.');
  }
}
