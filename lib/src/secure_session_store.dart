import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'errors.dart';
import 'models.dart';

final class StoredAlefSession {
  const StoredAlefSession({
    required this.session,
    required this.issuer,
    required this.clientId,
    required this.redirectUri,
  });

  final AlefSession session;
  final String issuer;
  final String clientId;
  final String redirectUri;

  Map<String, Object?> toJson() => <String, Object?>{
        'version': 1,
        'issuer': issuer,
        'clientId': clientId,
        'redirectUri': redirectUri,
        'tokens': session.tokens.toJson(),
        'profile': session.profile?.toJson(),
      };

  factory StoredAlefSession.fromJson(Map<String, dynamic> json) {
    if (json['version'] != 1) {
      throw const FormatException('Unsupported ALEF ID session version.');
    }
    final tokens = json['tokens'];
    final profile = json['profile'];
    final issuer = json['issuer'];
    final clientId = json['clientId'];
    final redirectUri = json['redirectUri'];
    if (tokens is! Map<String, dynamic> ||
        (profile != null && profile is! Map<String, dynamic>) ||
        issuer is! String ||
        clientId is! String ||
        redirectUri is! String) {
      throw const FormatException('Invalid ALEF ID session.');
    }
    return StoredAlefSession(
      issuer: issuer,
      clientId: clientId,
      redirectUri: redirectUri,
      session: AlefSession(
        tokens: AlefTokens.fromJson(tokens),
        profile: profile is Map<String, dynamic>
            ? AlefProfile.fromJson(profile)
            : null,
      ),
    );
  }
}

abstract interface class SessionStore {
  Future<StoredAlefSession?> read();
  Future<void> write(StoredAlefSession session);
  Future<void> delete();
}

final class SecureSessionStore implements SessionStore {
  SecureSessionStore([FlutterSecureStorage? storage])
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(storageNamespace: 'alef_id'),
              iOptions: IOSOptions(
                accessibility: KeychainAccessibility.first_unlock_this_device,
                synchronizable: false,
              ),
            );

  static const _key = 'alef_id.session.v1';
  final FlutterSecureStorage _storage;

  @override
  Future<StoredAlefSession?> read() async {
    try {
      final value = await _storage.read(key: _key);
      if (value == null) {
        return null;
      }
      final document = jsonDecode(value);
      if (document is! Map<String, dynamic>) {
        throw const FormatException('Invalid ALEF ID session.');
      }
      return StoredAlefSession.fromJson(document);
    } on AlefIdException {
      rethrow;
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The securely stored ALEF ID session could not be read.',
        cause: error,
      );
    }
  }

  @override
  Future<void> write(StoredAlefSession session) async {
    try {
      await _storage.write(key: _key, value: jsonEncode(session.toJson()));
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The ALEF ID session could not be stored securely.',
        cause: error,
      );
    }
  }

  @override
  Future<void> delete() async {
    try {
      await _storage.delete(key: _key);
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The securely stored ALEF ID session could not be cleared.',
        cause: error,
      );
    }
  }
}
