import 'locale.dart';

/// Localized ALEF ID login-widget strings.
final class AlefMessages {
  const AlefMessages._(this.locale);

  factory AlefMessages.of(AlefLocale locale) => AlefMessages._(locale);

  final AlefLocale locale;

  String get continueWithAlef => _table['continueWithAlef']!;
  String get fallbackUser => _table['fallbackUser']!;
  String get signedInWithAlef => _table['signedInWithAlef']!;
  String get signOut => _table['signOut']!;
  String get checkingAlefId => _table['checkingAlefId']!;

  String continueAs(String name) =>
      _table['continueAs']!.replaceAll('{name}', name);

  Map<String, String> get _table => _strings[locale]!;
}

const Map<AlefLocale, Map<String, String>> _strings =
    <AlefLocale, Map<String, String>>{
      AlefLocale.en: <String, String>{
        'continueWithAlef': 'Continue with ALEF',
        'fallbackUser': 'ALEF ID user',
        'signedInWithAlef': 'Signed in with ALEF ID',
        'continueAs': 'Continue as {name}',
        'signOut': 'Sign out',
        'checkingAlefId': 'Checking ALEF ID…',
      },
      AlefLocale.ps: <String, String>{
        'continueWithAlef': 'له ALEF سره دوام ورکړئ',
        'fallbackUser': 'د ALEF ID کارن',
        'signedInWithAlef': 'د ALEF ID سره ننوتلي یاست',
        'continueAs': 'د {name} په توګه دوام ورکړئ',
        'signOut': 'وتل',
        'checkingAlefId': 'د ALEF ID کتنه روانه ده…',
      },
      AlefLocale.da: <String, String>{
        'continueWithAlef': 'ادامه با ALEF',
        'fallbackUser': 'کاربر ALEF ID',
        'signedInWithAlef': 'با ALEF ID وارد شده‌اید',
        'continueAs': 'ادامه به‌عنوان {name}',
        'signOut': 'خروج',
        'checkingAlefId': 'در حال بررسی ALEF ID…',
      },
      AlefLocale.ru: <String, String>{
        'continueWithAlef': 'Продолжить с ALEF',
        'fallbackUser': 'Пользователь ALEF ID',
        'signedInWithAlef': 'Вы вошли через ALEF ID',
        'continueAs': 'Продолжить как {name}',
        'signOut': 'Выйти',
        'checkingAlefId': 'Проверка ALEF ID…',
      },
      AlefLocale.zhCN: <String, String>{
        'continueWithAlef': '使用 ALEF 继续',
        'fallbackUser': 'ALEF ID 用户',
        'signedInWithAlef': '已通过 ALEF ID 登录',
        'continueAs': '以 {name} 的身份继续',
        'signOut': '退出登录',
        'checkingAlefId': '正在检查 ALEF ID…',
      },
    };
