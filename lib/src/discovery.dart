import 'configuration.dart';
import 'errors.dart';
import 'http.dart';

final class AlefProviderMetadata {
  const AlefProviderMetadata({
    required this.issuer,
    required this.authorizationEndpoint,
    required this.tokenEndpoint,
    required this.userInfoEndpoint,
    required this.revocationEndpoint,
    required this.jwksUri,
    this.endSessionEndpoint,
  });

  final Uri issuer;
  final Uri authorizationEndpoint;
  final Uri tokenEndpoint;
  final Uri userInfoEndpoint;
  final Uri revocationEndpoint;
  final Uri jwksUri;
  final Uri? endSessionEndpoint;
}

final class AlefIdDiscovery {
  AlefIdDiscovery(this._config, this._http);

  final AlefIdConfig _config;
  final AlefIdHttpClient _http;

  Future<AlefProviderMetadata> load() async {
    try {
      final response = await _http.request(
        'GET',
        _config.discoveryUri,
        headers: const <String, String>{'Accept': 'application/json'},
      );
      if (response.statusCode >= 300 && response.statusCode < 400) {
        throw AlefIdException(
          AlefIdErrorCode.discoveryFailed,
          'ALEF ID discovery returned an HTTP redirect.',
          statusCode: response.statusCode,
        );
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        _http.throwOAuthError(
          response,
          AlefIdErrorCode.discoveryFailed,
          'ALEF ID discovery failed.',
        );
      }
      return _parse(_http.decodeJsonObject(response));
    } on AlefIdConfigurationException {
      rethrow;
    } on AlefIdException catch (error) {
      if (error.code == AlefIdErrorCode.invalidResponse ||
          error.code == AlefIdErrorCode.discoveryFailed) {
        rethrow;
      }
      throw AlefIdException(
        AlefIdErrorCode.discoveryFailed,
        'ALEF ID discovery failed.',
        cause: error,
      );
    }
  }

  AlefProviderMetadata _parse(Map<String, dynamic> document) {
    if (document['issuer'] != _config.issuer.toString()) {
      throw const AlefIdConfigurationException(
        'Discovery issuer does not exactly match the configured issuer.',
      );
    }
    final authorizationEndpoint = _endpoint(document, 'authorization_endpoint');
    final tokenEndpoint = _endpoint(document, 'token_endpoint');
    final userInfoEndpoint = _endpoint(document, 'userinfo_endpoint');
    final revocationEndpoint = _endpoint(document, 'revocation_endpoint');
    final jwksUri = _endpoint(document, 'jwks_uri');
    final endSessionValue = document['end_session_endpoint'];
    final endSessionEndpoint = endSessionValue == null
        ? null
        : _endpoint(document, 'end_session_endpoint');

    final responseTypes = _stringList(document['response_types_supported']);
    final grantTypes = _stringList(document['grant_types_supported']);
    final challengeMethods = _stringList(
      document['code_challenge_methods_supported'],
    );
    final signingAlgorithms = _stringList(
      document['id_token_signing_alg_values_supported'],
    );
    if (!responseTypes.contains('code') ||
        !grantTypes.contains('authorization_code') ||
        !grantTypes.contains('refresh_token')) {
      throw const AlefIdConfigurationException(
        'ALEF ID metadata does not support the required code and refresh grants.',
      );
    }
    if (challengeMethods.length != 1 || challengeMethods.single != 'S256') {
      throw const AlefIdConfigurationException(
        'ALEF ID must advertise S256 PKCE without a plain downgrade.',
      );
    }
    if (!signingAlgorithms.contains('RS256') ||
        signingAlgorithms.contains('none')) {
      throw const AlefIdConfigurationException(
        'ALEF ID metadata must support signed RS256 ID tokens.',
      );
    }
    _requirePublicClient(document, 'token_endpoint_auth_methods_supported');
    _requirePublicClient(
      document,
      'revocation_endpoint_auth_methods_supported',
    );

    return AlefProviderMetadata(
      issuer: _config.issuer,
      authorizationEndpoint: authorizationEndpoint,
      tokenEndpoint: tokenEndpoint,
      userInfoEndpoint: userInfoEndpoint,
      revocationEndpoint: revocationEndpoint,
      jwksUri: jwksUri,
      endSessionEndpoint: endSessionEndpoint,
    );
  }

  Uri _endpoint(Map<String, dynamic> document, String name) {
    final value = document[name];
    if (value is! String) {
      throw AlefIdConfigurationException(
        'Discovery metadata $name is required.',
      );
    }
    final uri = Uri.tryParse(value);
    if (uri == null) {
      throw AlefIdConfigurationException(
        'Discovery metadata $name is invalid.',
      );
    }
    validateProviderEndpoint(
      uri,
      name: name,
      allowInsecure: _config.allowInsecureConnections,
    );
    _requireIssuerOrigin(uri, name);
    return uri;
  }

  void _requireIssuerOrigin(Uri uri, String name) {
    final issuer = _config.issuer;
    if (uri.scheme.toLowerCase() != issuer.scheme.toLowerCase() ||
        uri.host.toLowerCase() != issuer.host.toLowerCase() ||
        uri.port != issuer.port) {
      throw AlefIdConfigurationException(
        'Discovery metadata $name must use the issuer scheme and host.',
      );
    }
  }

  List<String> _stringList(Object? value) {
    if (value is! List<dynamic> || value.any((item) => item is! String)) {
      throw const AlefIdConfigurationException(
        'Discovery metadata contains an invalid string list.',
      );
    }
    return List<String>.unmodifiable(value.cast<String>());
  }

  void _requirePublicClient(Map<String, dynamic> document, String name) {
    final value = document[name];
    if (value == null) {
      return;
    }
    if (!_stringList(value).contains('none')) {
      throw AlefIdConfigurationException(
        'Discovery metadata $name does not allow public clients.',
      );
    }
  }
}
