enum AlefIdErrorCode {
  invalidConfiguration,
  cancelled,
  stateMismatch,
  nonceMismatch,
  callbackMismatch,
  operationInProgress,
  discoveryFailed,
  authorizationFailed,
  notAuthenticated,
  refreshUnavailable,
  refreshFailed,
  storageFailed,
  profileFailed,
  revocationFailed,
  logoutFailed,
  networkFailed,
  invalidResponse,
}

class AlefIdException implements Exception {
  const AlefIdException(
    this.code,
    this.message, {
    this.statusCode,
    this.oauthCode,
    this.cause,
  });

  final AlefIdErrorCode code;
  final String message;
  final int? statusCode;
  final String? oauthCode;
  final Object? cause;

  @override
  String toString() => 'AlefIdException(${code.name}): $message';
}

final class AlefIdConfigurationException extends AlefIdException {
  const AlefIdConfigurationException(String message, {Object? cause})
      : super(AlefIdErrorCode.invalidConfiguration, message, cause: cause);
}

final class AlefIdCancelledException extends AlefIdException {
  const AlefIdCancelledException([String message = 'The user cancelled sign-in.'])
      : super(AlefIdErrorCode.cancelled, message);
}

final class AlefIdCallbackException extends AlefIdException {
  const AlefIdCallbackException(
    AlefIdErrorCode code,
    String message, {
    Object? cause,
  }) : super(code, message, cause: cause);
}

final class AlefIdLogoutException extends AlefIdException {
  const AlefIdLogoutException({
    this.revocationError,
    this.endSessionError,
    this.storageError,
  }) : super(
          AlefIdErrorCode.logoutFailed,
          'ALEF ID logout cleared its in-memory session, but one or more secure-storage or remote cleanup steps failed.',
        );

  final AlefIdException? revocationError;
  final AlefIdException? endSessionError;
  final AlefIdException? storageError;
}
