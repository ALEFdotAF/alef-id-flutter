/// In-flight AppAuth authorization transaction persisted before the browser
/// launch so a resumed callback can finish the Dart token exchange.
final class PendingAlefAuthorization {
  const PendingAlefAuthorization({
    required this.nonce,
    required this.issuer,
    required this.clientId,
    required this.redirectUri,
    this.state,
  });

  final String nonce;
  final String? state;
  final String issuer;
  final String clientId;
  final String redirectUri;

  Map<String, Object?> toJson() => <String, Object?>{
    'version': 1,
    'nonce': nonce,
    'state': state,
    'issuer': issuer,
    'clientId': clientId,
    'redirectUri': redirectUri,
  };

  factory PendingAlefAuthorization.fromJson(Map<String, dynamic> json) {
    if (json['version'] != 1) {
      throw const FormatException('Unsupported ALEF ID pending authorization.');
    }
    final nonce = json['nonce'];
    final issuer = json['issuer'];
    final clientId = json['clientId'];
    final redirectUri = json['redirectUri'];
    final state = json['state'];
    if (nonce is! String ||
        nonce.isEmpty ||
        issuer is! String ||
        clientId is! String ||
        redirectUri is! String ||
        (state != null && state is! String)) {
      throw const FormatException('Invalid ALEF ID pending authorization.');
    }
    return PendingAlefAuthorization(
      nonce: nonce,
      state: state as String?,
      issuer: issuer,
      clientId: clientId,
      redirectUri: redirectUri,
    );
  }
}
