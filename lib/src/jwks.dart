import 'errors.dart';
import 'http.dart';

/// Cached JWKS fetched through [AlefIdHttpClient] without following redirects.
final class AlefJwksClient {
  AlefJwksClient(this._http);

  final AlefIdHttpClient _http;
  Uri? _jwksUri;
  List<Map<String, dynamic>>? _keys;

  Future<List<Map<String, dynamic>>> keysFor(
    Uri jwksUri, {
    bool forceRefresh = false,
  }) async {
    if (!forceRefresh && _keys != null && _jwksUri == jwksUri) {
      return _keys!;
    }
    final keys = await _fetch(jwksUri);
    _jwksUri = jwksUri;
    _keys = keys;
    return keys;
  }

  Future<List<Map<String, dynamic>>> _fetch(Uri jwksUri) async {
    final response = await _http.request(
      'GET',
      jwksUri,
      headers: const <String, String>{'Accept': 'application/json'},
    );
    if (response.statusCode >= 300 && response.statusCode < 400) {
      throw AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID JWKS request returned an HTTP redirect.',
        statusCode: response.statusCode,
      );
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      _http.throwOAuthError(
        response,
        AlefIdErrorCode.discoveryFailed,
        'ALEF ID JWKS request failed.',
      );
    }
    final document = _http.decodeJsonObject(response);
    final rawKeys = document['keys'];
    if (rawKeys is! List<dynamic> || rawKeys.isEmpty) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID JWKS did not contain any keys.',
      );
    }
    final keys = <Map<String, dynamic>>[];
    for (final item in rawKeys) {
      if (item is Map<String, dynamic>) {
        keys.add(item);
      } else if (item is Map) {
        keys.add(Map<String, dynamic>.from(item));
      }
    }
    if (keys.isEmpty) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID JWKS did not contain any usable keys.',
      );
    }
    return keys;
  }
}
