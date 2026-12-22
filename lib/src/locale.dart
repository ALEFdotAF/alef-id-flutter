import 'dart:ui';

/// Supported ALEF ID UI languages.
///
/// [AlefLocale.da] is Dari. Device locale `da` is Danish and resolves to
/// English; pass [AlefLocale.da] or the explicit tag `'da'` for Dari.
enum AlefLocale { en, ps, da, ru, zhCN }

extension AlefLocaleDirection on AlefLocale {
  /// Pashto and Dari are right-to-left.
  bool get isRtl => this == AlefLocale.ps || this == AlefLocale.da;

  TextDirection get textDirection =>
      isRtl ? TextDirection.rtl : TextDirection.ltr;
}

/// Resolves an explicit [AlefLocale] or BCP-47 tag.
///
/// Explicit `'da'` is Dari. Unknown tags resolve to English.
AlefLocale resolveExplicitAlefLocale(Object locale) {
  if (locale is AlefLocale) {
    return locale;
  }
  if (locale is String) {
    return _resolveTag(locale, explicit: true);
  }
  throw ArgumentError.value(
    locale,
    'locale',
    'locale must be an AlefLocale or a language tag.',
  );
}

/// Resolves a device [Locale] using the ALEF five-language rules.
AlefLocale resolveDeviceAlefLocale(Locale locale) =>
    _resolveTag(locale.toLanguageTag(), explicit: false);

AlefLocale _resolveTag(String raw, {required bool explicit}) {
  final normalized = raw.trim().replaceAll('_', '-');
  if (normalized.isEmpty) {
    return AlefLocale.en;
  }
  final parts = normalized.split('-').where((part) => part.isNotEmpty).toList();
  final language = parts.first.toLowerCase();
  String? script;
  String? region;
  for (final part in parts.skip(1)) {
    final value = part.toLowerCase();
    if (value.length == 4 && script == null) {
      script = value;
    } else if ((value.length == 2 || value.length == 3) && region == null) {
      region = value;
    }
  }

  if (language == 'ps') {
    return AlefLocale.ps;
  }
  if (language == 'prs' || (language == 'fa' && region == 'af')) {
    return AlefLocale.da;
  }
  if (language == 'da') {
    return explicit ? AlefLocale.da : AlefLocale.en;
  }
  if (language == 'ru') {
    return AlefLocale.ru;
  }
  if (language == 'zh') {
    if (script == 'hant' ||
        region == 'tw' ||
        region == 'hk' ||
        region == 'mo') {
      return AlefLocale.en;
    }
    if (language == 'zh' &&
        (script == 'hans' ||
            region == 'cn' ||
            (script == null && region == null))) {
      return AlefLocale.zhCN;
    }
    return AlefLocale.en;
  }
  if (language == 'en') {
    return AlefLocale.en;
  }
  return AlefLocale.en;
}
