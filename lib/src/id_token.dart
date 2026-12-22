import 'dart:convert';

import 'package:jose/jose.dart';

import 'errors.dart';
import 'jwks.dart';

const alefIdTokenClockSkew = Duration(seconds: 60);

final class ValidatedIdToken {
  const ValidatedIdToken({
    required this.issuer,
    required this.subject,
    required this.claims,
  });

  final String issuer;
  final String subject;
  final Map<String, dynamic> claims;
}

/// Validates RS256 ID tokens against the issuer JWKS and OIDC claims.
final class AlefIdTokenValidator {
  AlefIdTokenValidator({
    required this.jwks,
    required this.issuer,
    required this.clientId,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  final AlefJwksClient jwks;
  final Uri issuer;
  final String clientId;
  final DateTime Function() _clock;

  Future<ValidatedIdToken> validate(
    String token, {
    required Uri jwksUri,
    String? expectedNonce,
    String? expectedSubject,
    String? expectedIssuer,
    bool allowExpired = false,
  }) async {
    final header = _decodeHeader(token);
    final algorithm = header['alg'];
    if (algorithm != 'RS256') {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID tokens must be signed with RS256.',
      );
    }
    final kid = header['kid'];
    if (kid != null && kid is! String) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token key id is invalid.',
      );
    }
    final kidValue = kid as String?;

    var keys = await jwks.keysFor(jwksUri);
    var verified = await _verify(token, keys, kidValue);
    if (verified == null) {
      keys = await jwks.keysFor(jwksUri, forceRefresh: true);
      verified = await _verify(token, keys, kidValue);
    }
    if (verified == null) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token signature could not be verified.',
      );
    }

    _validateClaims(
      verified,
      expectedNonce: expectedNonce,
      expectedSubject: expectedSubject,
      expectedIssuer: expectedIssuer ?? issuer.toString(),
      allowExpired: allowExpired,
    );
    return ValidatedIdToken(
      issuer: verified['iss'] as String,
      subject: verified['sub'] as String,
      claims: verified,
    );
  }

  Future<Map<String, dynamic>?> _verify(
    String token,
    List<Map<String, dynamic>> keys,
    String? kid,
  ) async {
    final candidates = _candidateKeys(keys, kid);
    if (candidates.isEmpty) {
      return null;
    }
    JsonWebSignature jws;
    try {
      jws = JsonWebSignature.fromCompactSerialization(token);
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned a malformed ID token.',
        cause: error,
      );
    }
    for (final jwkJson in candidates) {
      try {
        final keyStore = JsonWebKeyStore()
          ..addKey(JsonWebKey.fromJson(jwkJson));
        final verified = await jws.verify(keyStore);
        if (!verified) {
          continue;
        }
        final payload = jsonDecode(jws.unverifiedPayload.stringContent);
        if (payload is Map<String, dynamic>) {
          return payload;
        }
        if (payload is Map) {
          return Map<String, dynamic>.from(payload);
        }
      } on AlefIdException {
        rethrow;
      } on Object {
        continue;
      }
    }
    return null;
  }

  List<Map<String, dynamic>> _candidateKeys(
    List<Map<String, dynamic>> keys,
    String? kid,
  ) {
    final rsaKeys = keys.where(_isRsaSigningKey).toList(growable: false);
    if (kid != null && kid.isNotEmpty) {
      return rsaKeys.where((key) => key['kid'] == kid).toList(growable: false);
    }
    return rsaKeys;
  }

  bool _isRsaSigningKey(Map<String, dynamic> key) {
    if (key['kty'] != 'RSA') {
      return false;
    }
    final use = key['use'];
    if (use != null && use != 'sig') {
      return false;
    }
    final alg = key['alg'];
    if (alg != null && alg != 'RS256') {
      return false;
    }
    return key['n'] is String && key['e'] is String;
  }

  void _validateClaims(
    Map<String, dynamic> claims, {
    required String? expectedNonce,
    required String? expectedSubject,
    required String expectedIssuer,
    required bool allowExpired,
  }) {
    if (claims['iss'] != expectedIssuer) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token issuer does not match the configured issuer.',
      );
    }
    final audiences = _audiences(claims['aud']);
    if (!audiences.contains(clientId)) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token audience does not include this client.',
      );
    }
    final azp = claims['azp'];
    if (audiences.length > 1 || azp != null) {
      if (azp is! String || azp != clientId) {
        throw const AlefIdException(
          AlefIdErrorCode.invalidResponse,
          'ALEF ID ID token authorized party is invalid.',
        );
      }
    }
    final subject = claims['sub'];
    if (subject is! String || subject.isEmpty) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token subject is missing or invalid.',
      );
    }
    if (expectedSubject != null && subject != expectedSubject) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token subject does not match the signed-in identity.',
      );
    }

    final now = _clock().toUtc();
    final expiry = _numericDate(claims['exp'], 'exp');
    if (expiry == null) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token is missing exp.',
      );
    }
    if (!allowExpired && !expiry.add(alefIdTokenClockSkew).isAfter(now)) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token is expired.',
      );
    }
    final issuedAt = _numericDate(claims['iat'], 'iat');
    if (issuedAt == null) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token is missing iat.',
      );
    }
    if (issuedAt.isAfter(now.add(alefIdTokenClockSkew)) ||
        issuedAt.isAfter(expiry.add(alefIdTokenClockSkew))) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token issued-at time is invalid.',
      );
    }
    final notBefore = claims['nbf'] == null
        ? null
        : _numericDate(claims['nbf'], 'nbf');
    if (claims['nbf'] != null && notBefore == null) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token nbf is invalid.',
      );
    }
    if (!allowExpired &&
        notBefore != null &&
        notBefore.isAfter(now.add(alefIdTokenClockSkew))) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID ID token is not yet valid.',
      );
    }

    if (expectedNonce != null) {
      final nonce = claims['nonce'];
      if (nonce is! String || nonce != expectedNonce) {
        throw const AlefIdCallbackException(
          AlefIdErrorCode.nonceMismatch,
          'ALEF ID ID token nonce does not match the authorization request.',
        );
      }
    }
  }

  List<String> _audiences(Object? aud) {
    if (aud is String && aud.isNotEmpty) {
      return <String>[aud];
    }
    if (aud is List<dynamic> &&
        aud.isNotEmpty &&
        aud.every((value) => value is String && value.isNotEmpty)) {
      return aud.cast<String>();
    }
    throw const AlefIdException(
      AlefIdErrorCode.invalidResponse,
      'ALEF ID ID token audience is missing or invalid.',
    );
  }

  DateTime? _numericDate(Object? value, String name) {
    if (value is int) {
      return DateTime.fromMillisecondsSinceEpoch(value * 1000, isUtc: true);
    }
    if (value is double && value == value.roundToDouble()) {
      return DateTime.fromMillisecondsSinceEpoch(
        value.toInt() * 1000,
        isUtc: true,
      );
    }
    if (value == null) {
      return null;
    }
    throw AlefIdException(
      AlefIdErrorCode.invalidResponse,
      'ALEF ID ID token $name is invalid.',
    );
  }

  Map<String, dynamic> _decodeHeader(String token) {
    final parts = token.split('.');
    if (parts.length != 3) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned a malformed ID token.',
      );
    }
    try {
      final decoded = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[0]))),
      );
      if (decoded is Map<String, dynamic>) {
        return decoded;
      }
      if (decoded is Map) {
        return Map<String, dynamic>.from(decoded);
      }
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned a malformed ID token.',
        cause: error,
      );
    }
    throw const AlefIdException(
      AlefIdErrorCode.invalidResponse,
      'ALEF ID returned a malformed ID token.',
    );
  }
}
