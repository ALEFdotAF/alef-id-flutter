import 'dart:ui';

import 'package:flutter/material.dart';

import 'alef_id_client.dart';
import 'locale.dart';
import 'messages.dart';
import 'models.dart';

const Color _brandGreen = Color(0xFF4CA36C);
const Color _brandGreenDark = Color(0xFF3D8A59);
const Color _brandGold = Color(0xFFE3AB41);
const Color _ink = Color(0xFF17142B);
const Color _border = Color(0xFFCBC6D9);

enum AlefLoginTheme { light, dark }

/// Draws the ALEF brand mark (green rounded square, white hook, gold dot).
class AlefMarkPainter extends CustomPainter {
  const AlefMarkPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.shortestSide;
    final field = RRect.fromRectAndRadius(
      Rect.fromLTWH(0, 0, s, s),
      Radius.circular(s * 100 / 512),
    );
    canvas.drawRRect(field, Paint()..color = _brandGreen);

    final stroke = Paint()
      ..color = Colors.white
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 36 / 512
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    final x = s * 306 / 512;
    canvas.drawLine(Offset(x, s * 120 / 512), Offset(x, s * 394 / 512), stroke);
    final hook = Path()
      ..moveTo(x, s * 157 / 512)
      ..lineTo(s * 333 / 512, s * 157 / 512)
      ..cubicTo(
        s * 354 / 512,
        s * 157 / 512,
        s * 368 / 512,
        s * 171 / 512,
        s * 368 / 512,
        s * 195 / 512,
      );
    canvas.drawPath(hook, stroke);
    canvas.drawCircle(
      Offset(s * 209 / 512, s * 361 / 512),
      s * 25 / 512,
      Paint()..color = _brandGold,
    );
  }

  @override
  bool shouldRepaint(covariant AlefMarkPainter oldDelegate) => false;
}

final class AlefIdBuilder extends StatelessWidget {
  const AlefIdBuilder({required this.client, required this.builder, super.key});

  final AlefIdClient client;
  final Widget Function(BuildContext context, AlefAuthState state) builder;

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
    animation: client,
    builder: (context, _) => builder(context, client.state),
  );
}

String _displayName(AlefProfile? profile, AlefMessages messages) {
  if (profile == null) return messages.fallbackUser;
  final name = profile.name?.trim();
  if (name != null && name.isNotEmpty) return name;
  final email = profile.email?.trim();
  if (email != null && email.isNotEmpty) return email;
  return profile.subject;
}

String? _secondaryName(AlefProfile? profile, String name) {
  if (profile == null) return null;
  final email = profile.email?.trim();
  if (email != null && email.isNotEmpty && email != name) return email;
  return null;
}

String _initials(String name) {
  final parts = name
      .trim()
      .split(RegExp(r'\s+'))
      .where((part) => part.isNotEmpty)
      .toList();
  if (parts.isEmpty) return 'A';
  if (parts.length == 1) {
    return parts.first
        .substring(0, parts.first.length >= 2 ? 2 : 1)
        .toUpperCase();
  }
  return '${parts.first[0]}${parts.last[0]}'.toUpperCase();
}

bool isSafeProfilePictureUrl(String? picture) {
  if (picture == null || picture.isEmpty) {
    return false;
  }
  final uri = Uri.tryParse(picture);
  return uri != null &&
      uri.scheme.toLowerCase() == 'https' &&
      uri.host.isNotEmpty;
}

/// Branded ALEF ID login element.
///
/// Renders the localized continue label when signed out, a busy state while
/// restoring the session, and the ALEF ID profile when signed in.
class AlefLoginButton extends StatelessWidget {
  const AlefLoginButton({
    required this.client,
    this.onContinue,
    this.onError,
    this.theme = AlefLoginTheme.light,
    this.label,
    this.checkingLabel,
    this.locale,
    this.showLogout = false,
    super.key,
  });

  final AlefIdClient client;
  final void Function(AlefProfile? profile)? onContinue;
  final void Function(Object error)? onError;
  final AlefLoginTheme theme;
  final String? label;
  final String? checkingLabel;

  /// Explicit [AlefLocale] or language tag. `'da'` is Dari.
  ///
  /// When omitted, the widget uses `Localizations.maybeLocaleOf(context)` or
  /// the platform locale and applies the device-locale rules.
  final Object? locale;
  final bool showLogout;

  bool get _dark => theme == AlefLoginTheme.dark;

  Future<void> _login() async {
    try {
      await client.login();
    } on Object catch (error) {
      onError?.call(error);
    }
  }

  Future<void> _logout() async {
    try {
      await client.logout();
    } on Object catch (error) {
      onError?.call(error);
    }
  }

  AlefLocale _resolveLocale(BuildContext context) {
    final explicit = locale;
    if (explicit != null) {
      return resolveExplicitAlefLocale(explicit);
    }
    final device =
        Localizations.maybeLocaleOf(context) ??
        PlatformDispatcher.instance.locale;
    return resolveDeviceAlefLocale(device);
  }

  @override
  Widget build(BuildContext context) {
    final resolved = _resolveLocale(context);
    final messages = AlefMessages.of(resolved);
    return Directionality(
      textDirection: resolved.textDirection,
      child: AlefIdBuilder(
        client: client,
        builder: (context, state) {
          if (state is AlefAuthenticated) {
            return _profileCard(state.session.profile, messages);
          }
          final busy = state is AlefAuthInitial || state is AlefAuthLoading;
          return _button(busy: busy, messages: messages);
        },
      ),
    );
  }

  Widget _button({required bool busy, required AlefMessages messages}) {
    final foreground = _dark ? Colors.white : _ink;
    return FilledButton(
      key: const Key('alef-login-button'),
      onPressed: busy ? null : _login,
      style: FilledButton.styleFrom(
        backgroundColor: _dark ? _ink : Colors.white,
        foregroundColor: foreground,
        disabledBackgroundColor: _dark ? _ink : Colors.white,
        disabledForegroundColor: foreground.withValues(alpha: 0.7),
        minimumSize: const Size(44, 48),
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: _dark ? _ink : _border),
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          if (busy)
            SizedBox(
              width: 20,
              height: 20,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: foreground,
              ),
            )
          else
            const CustomPaint(size: Size(24, 24), painter: AlefMarkPainter()),
          const SizedBox(width: 10),
          Text(
            busy
                ? (checkingLabel ?? messages.checkingAlefId)
                : (label ?? messages.continueWithAlef),
            style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
          ),
        ],
      ),
    );
  }

  Widget _profileCard(AlefProfile? profile, AlefMessages messages) {
    final name = _displayName(profile, messages);
    final secondary = _secondaryName(profile, name);
    final picture = profile?.picture;
    final textColor = _dark ? Colors.white : _ink;
    final muted = _dark ? const Color(0xFFC9C4DD) : const Color(0xFF5B5670);
    final avatarColor = _dark
        ? const Color(0xFF244437)
        : const Color(0xFFEAF5EF);
    final avatarText = _dark ? Colors.white : _brandGreenDark;
    final hasPicture = isSafeProfilePictureUrl(picture);

    return Container(
      key: const Key('alef-profile-card'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      decoration: BoxDecoration(
        color: _dark ? _ink : Colors.white,
        border: Border.all(color: _dark ? const Color(0xFF2A2547) : _border),
        borderRadius: BorderRadius.circular(16),
      ),
      child: Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 12,
        runSpacing: 8,
        children: <Widget>[
          Row(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              CircleAvatar(
                radius: 20,
                backgroundColor: avatarColor,
                backgroundImage: hasPicture ? NetworkImage(picture!) : null,
                child: hasPicture
                    ? null
                    : Text(
                        _initials(name),
                        style: TextStyle(
                          color: avatarText,
                          fontSize: 14,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
              ),
              const SizedBox(width: 10),
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Text(
                        name,
                        key: const Key('alef-profile-name'),
                        style: TextStyle(
                          color: textColor,
                          fontSize: 15,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(width: 6),
                      const CustomPaint(
                        size: Size(14, 14),
                        painter: AlefMarkPainter(),
                      ),
                      const SizedBox(width: 3),
                      const Text(
                        'ALEF ID',
                        style: TextStyle(
                          color: _brandGreen,
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          letterSpacing: 0.4,
                        ),
                      ),
                    ],
                  ),
                  Text(
                    secondary == null
                        ? messages.signedInWithAlef
                        : '$secondary · ${messages.signedInWithAlef}',
                    style: TextStyle(color: muted, fontSize: 12),
                  ),
                ],
              ),
            ],
          ),
          if (onContinue != null || showLogout)
            Wrap(
              spacing: 8,
              runSpacing: 4,
              children: <Widget>[
                if (onContinue != null)
                  FilledButton(
                    key: const Key('alef-login-continue'),
                    onPressed: () => onContinue!(profile),
                    style: FilledButton.styleFrom(
                      backgroundColor: _brandGreen,
                      foregroundColor: Colors.white,
                      minimumSize: const Size(36, 36),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 8,
                      ),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(10),
                      ),
                    ),
                    child: Text(
                      messages.continueAs(name),
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                if (showLogout)
                  OutlinedButton(
                    key: const Key('alef-login-logout'),
                    onPressed: _logout,
                    style: OutlinedButton.styleFrom(
                      foregroundColor: muted,
                      side: BorderSide(
                        color: _dark ? const Color(0xFF3A355C) : _border,
                      ),
                      minimumSize: const Size(36, 36),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 8,
                      ),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(10),
                      ),
                    ),
                    child: Text(
                      messages.signOut,
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
              ],
            ),
        ],
      ),
    );
  }
}
