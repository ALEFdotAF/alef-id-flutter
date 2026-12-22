import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'errors.dart';
import 'models.dart';
import 'pending_authorization.dart';

final class StoredAlefSession {
  const StoredAlefSession({
    required this.session,
    required this.issuer,
    required this.clientId,
    required this.redirectUri,
    this.validatedIssuer,
    this.validatedSubject,
  });

  final AlefSession session;
  final String issuer;
  final String clientId;
  final String redirectUri;
  final String? validatedIssuer;
  final String? validatedSubject;

  Map<String, Object?> toJson() => <String, Object?>{
    'version': 2,
    'issuer': issuer,
    'clientId': clientId,
    'redirectUri': redirectUri,
    'validatedIssuer': validatedIssuer,
    'validatedSubject': validatedSubject,
    'tokens': session.tokens.toJson(),
    'profile': session.profile?.toJson(),
  };

  factory StoredAlefSession.fromJson(Map<String, dynamic> json) {
    final version = json['version'];
    if (version != 1 && version != 2) {
      throw const FormatException('Unsupported ALEF ID session version.');
    }
    final tokens = json['tokens'];
    final profile = json['profile'];
    final issuer = json['issuer'];
    final clientId = json['clientId'];
    final redirectUri = json['redirectUri'];
    final validatedIssuer = json['validatedIssuer'];
    final validatedSubject = json['validatedSubject'];
    if (tokens is! Map<String, dynamic> ||
        (profile != null && profile is! Map<String, dynamic>) ||
        issuer is! String ||
        clientId is! String ||
        redirectUri is! String ||
        (validatedIssuer != null && validatedIssuer is! String) ||
        (validatedSubject != null && validatedSubject is! String)) {
      throw const FormatException('Invalid ALEF ID session.');
    }
    return StoredAlefSession(
      issuer: issuer,
      clientId: clientId,
      redirectUri: redirectUri,
      validatedIssuer: validatedIssuer as String?,
      validatedSubject: validatedSubject as String?,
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
  Future<PendingAlefAuthorization?> readPending();
  Future<void> writePending(PendingAlefAuthorization pending);
  Future<void> deletePending();
}

final class SecureSessionStore implements SessionStore {
  SecureSessionStore([FlutterSecureStorage? storage])
    : _storage =
          storage ??
          const FlutterSecureStorage(
            aOptions: AndroidOptions(storageNamespace: 'alef_id'),
            iOptions: IOSOptions(
              accessibility: KeychainAccessibility.first_unlock_this_device,
              synchronizable: false,
            ),
          );

  static const _key = 'alef_id.session.v1';
  static const _pendingKey = 'alef_id.pending.v1';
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

  @override
  Future<PendingAlefAuthorization?> readPending() async {
    try {
      final value = await _storage.read(key: _pendingKey);
      if (value == null) {
        return null;
      }
      final document = jsonDecode(value);
      if (document is! Map<String, dynamic>) {
        throw const FormatException('Invalid ALEF ID pending authorization.');
      }
      return PendingAlefAuthorization.fromJson(document);
    } on AlefIdException {
      rethrow;
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The pending ALEF ID authorization could not be read.',
        cause: error,
      );
    }
  }

  @override
  Future<void> writePending(PendingAlefAuthorization pending) async {
    try {
      await _storage.write(
        key: _pendingKey,
        value: jsonEncode(pending.toJson()),
      );
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The pending ALEF ID authorization could not be stored securely.',
        cause: error,
      );
    }
  }

  @override
  Future<void> deletePending() async {
    try {
      await _storage.delete(key: _pendingKey);
    } on Object catch (error) {
      throw AlefIdException(
        AlefIdErrorCode.storageFailed,
        'The pending ALEF ID authorization could not be cleared.',
        cause: error,
      );
    }
  }
}
