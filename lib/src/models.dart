import 'dart:collection';

import 'errors.dart';

final class AlefTokens {
  AlefTokens({
    required this.accessToken,
    required this.tokenType,
    required this.accessTokenExpirationDateTime,
    required List<String> scopes,
    this.refreshToken,
    this.idToken,
  }) : scopes = List<String>.unmodifiable(scopes) {
    if (accessToken.isEmpty || tokenType.toLowerCase() != 'bearer') {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned an invalid access token or token type.',
      );
    }
    if ((refreshToken != null && refreshToken!.isEmpty) ||
        (idToken != null && idToken!.isEmpty)) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID returned an empty credential.',
      );
    }
  }

  final String accessToken;
  final String tokenType;
  final DateTime? accessTokenExpirationDateTime;
  final List<String> scopes;
  final String? refreshToken;
  final String? idToken;

  bool isExpired(
    DateTime now, {
    Duration clockSkew = const Duration(minutes: 1),
  }) {
    final expiry = accessTokenExpirationDateTime;
    return expiry != null &&
        !now.toUtc().add(clockSkew).isBefore(expiry.toUtc());
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'accessToken': accessToken,
    'tokenType': tokenType,
    'accessTokenExpirationDateTime': accessTokenExpirationDateTime
        ?.toUtc()
        .toIso8601String(),
    'scopes': scopes,
    'refreshToken': refreshToken,
    'idToken': idToken,
  };

  factory AlefTokens.fromJson(Map<String, dynamic> json) {
    final expiry = json['accessTokenExpirationDateTime'];
    final rawScopes = json['scopes'];
    if (expiry != null && expiry is! String) {
      throw const FormatException('Invalid ALEF ID token expiry.');
    }
    if (rawScopes is! List<dynamic>) {
      throw const FormatException('Invalid ALEF ID token scopes.');
    }
    if (rawScopes.any((scope) => scope is! String)) {
      throw const FormatException('Invalid ALEF ID token scope value.');
    }
    return AlefTokens(
      accessToken: json['accessToken'] as String? ?? '',
      tokenType: json['tokenType'] as String? ?? '',
      accessTokenExpirationDateTime: expiry is String
          ? DateTime.parse(expiry).toUtc()
          : null,
      scopes: rawScopes.map((scope) => scope as String).toList(growable: false),
      refreshToken: json['refreshToken'] as String?,
      idToken: json['idToken'] as String?,
    );
  }

  @override
  String toString() =>
      'AlefTokens(accessToken: [REDACTED], '
      'refreshToken: [REDACTED], idToken: [REDACTED], '
      'expiresAt: $accessTokenExpirationDateTime, scopes: $scopes)';
}

final class AlefProfile {
  AlefProfile._(Map<String, dynamic> claims)
    : claims = UnmodifiableMapView<String, dynamic>(claims);

  factory AlefProfile.fromJson(Map<String, dynamic> json) {
    final subject = json['sub'];
    if (subject is! String || subject.isEmpty) {
      throw const AlefIdException(
        AlefIdErrorCode.invalidResponse,
        'ALEF ID UserInfo did not contain a valid subject.',
      );
    }
    return AlefProfile._(Map<String, dynamic>.from(json));
  }

  final Map<String, dynamic> claims;

  String get subject => claims['sub'] as String;
  String? get name =>
      claims['name'] is String ? claims['name'] as String : null;
  String? get email =>
      claims['email'] is String ? claims['email'] as String : null;
  bool? get emailVerified => claims['email_verified'] is bool
      ? claims['email_verified'] as bool
      : null;
  String? get picture =>
      claims['picture'] is String ? claims['picture'] as String : null;

  Map<String, dynamic> toJson() => Map<String, dynamic>.from(claims);

  @override
  String toString() => 'AlefProfile(subject: $subject)';
}

final class AlefSession {
  const AlefSession({required this.tokens, this.profile});

  final AlefTokens tokens;
  final AlefProfile? profile;

  AlefSession withProfile(AlefProfile profile) =>
      AlefSession(tokens: tokens, profile: profile);

  @override
  String toString() => 'AlefSession(tokens: $tokens, profile: $profile)';
}

enum AlefTokenType {
  accessToken('access_token'),
  refreshToken('refresh_token');

  const AlefTokenType(this.wireValue);
  final String wireValue;
}

sealed class AlefAuthState {
  const AlefAuthState();
}

final class AlefAuthInitial extends AlefAuthState {
  const AlefAuthInitial();
}

final class AlefAuthLoading extends AlefAuthState {
  const AlefAuthLoading();
}

final class AlefUnauthenticated extends AlefAuthState {
  const AlefUnauthenticated();
}

final class AlefAuthenticated extends AlefAuthState {
  const AlefAuthenticated(this.session);
  final AlefSession session;
}
