import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'errors.dart';

const _maximumResponseBytes = 1024 * 1024;
final _oauthErrorCode = RegExp(r'^[A-Za-z0-9_-]+$');

final class AlefIdHttpClient {
  AlefIdHttpClient(this._client, this._timeout);

  final http.Client _client;
  final Duration _timeout;

  Future<http.Response> request(
    String method,
    Uri uri, {
    Map<String, String>? headers,
    Map<String, String>? form,
  }) async {
    try {
      final request = http.Request(method, uri)
        ..followRedirects = false
        ..maxRedirects = 0
        ..headers.addAll(headers ?? const <String, String>{});
      if (form != null) {
        request.bodyFields = form;
      }
      final streamed = await _client.send(request).timeout(_timeout);
      final bytes = await _readBounded(streamed.stream).timeout(_timeout);
      return http.Response.bytes(
        bytes,
        streamed.statusCode,
        request: streamed.request,
        headers: streamed.headers,
        isRedirect: streamed.isRedirect,
        persistentConnection: streamed.persistentConnection,
        reasonPhrase: streamed.reasonPhrase,
      );
    } on AlefIdException {
      rethrow;
    } on TimeoutException catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.networkFailed,
        'ALEF ID request timed out.',
        cause: error,
      );
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.networkFailed,
        'ALEF ID network request failed.',
        cause: error,
      );
    }
  }

  Future<List<int>> _readBounded(Stream<List<int>> stream) async {
    final bytes = <int>[];
    await for (final chunk in stream) {
      if (bytes.length + chunk.length > _maximumResponseBytes) {
        throw const AlefIdException(
          AlefIdErrorCode.invalidResponse,
          'ALEF ID response exceeded the size limit.',
        );
      }
      bytes.addAll(chunk);
    }
    return bytes;
  }

  Map<String, dynamic> decodeJsonObject(http.Response response) {
    try {
      final document = jsonDecode(utf8.decode(response.bodyBytes));
      if (document is! Map<String, dynamic>) {
        throw const FormatException();
      }
      return document;
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned an invalid JSON object.',
        statusCode: response.statusCode,
        cause: error,
      );
    }
  }

  Never throwOAuthError(
    http.Response response,
    AlefIdErrorCode fallbackCode,
    String fallbackMessage,
  ) {
    String? serverCode;
    try {
      final document = jsonDecode(utf8.decode(response.bodyBytes));
      if (document is Map<String, dynamic>) {
        final candidate = document['error'];
        if (candidate is String && _oauthErrorCode.hasMatch(candidate)) {
          serverCode = candidate;
        }
      }
    } on Object {
      // OAuth error bodies are deliberately not echoed into exceptions.
    }
    throw AlefIdException(
      fallbackCode,
      serverCode == null
          ? fallbackMessage
          : 'ALEF ID returned OAuth error "$serverCode".',
      statusCode: response.statusCode,
      oauthCode: serverCode,
    );
  }

  void close() => _client.close();
}
