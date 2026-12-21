import 'package:flutter_appauth/flutter_appauth.dart';

abstract interface class AppAuthGateway {
  Future<AuthorizationTokenResponse> authorizeAndExchangeCode(
    AuthorizationTokenRequest request,
  );

  Future<TokenResponse> token(TokenRequest request);

  Future<EndSessionResponse> endSession(EndSessionRequest request);

  Future<AuthorizationResumeResponse?> resumePendingAuthorization();
}

final class FlutterAppAuthGateway implements AppAuthGateway {
  const FlutterAppAuthGateway(this._appAuth);

  final FlutterAppAuth _appAuth;

  @override
  Future<AuthorizationTokenResponse> authorizeAndExchangeCode(
    AuthorizationTokenRequest request,
  ) =>
      _appAuth.authorizeAndExchangeCode(request);

  @override
  Future<TokenResponse> token(TokenRequest request) => _appAuth.token(request);

  @override
  Future<EndSessionResponse> endSession(EndSessionRequest request) =>
      _appAuth.endSession(request);

  @override
  Future<AuthorizationResumeResponse?> resumePendingAuthorization() =>
      _appAuth.resumePendingAuthorization();
}
