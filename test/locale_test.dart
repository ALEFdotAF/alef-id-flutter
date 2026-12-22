import 'dart:ui';

import 'package:alef_id/alef_id.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('explicit da is Dari', () {
    expect(resolveExplicitAlefLocale('da'), AlefLocale.da);
    expect(resolveExplicitAlefLocale(AlefLocale.da), AlefLocale.da);
  });

  test('device locale resolution table', () {
    expect(resolveDeviceAlefLocale(const Locale('da')), AlefLocale.en);
    expect(resolveDeviceAlefLocale(const Locale('da', 'DK')), AlefLocale.en);
    expect(resolveDeviceAlefLocale(const Locale('fa', 'AF')), AlefLocale.da);
    expect(resolveDeviceAlefLocale(const Locale('prs')), AlefLocale.da);
    expect(
      resolveDeviceAlefLocale(
        const Locale.fromSubtags(languageCode: 'ps', countryCode: 'AF'),
      ),
      AlefLocale.ps,
    );
    expect(resolveDeviceAlefLocale(const Locale('zh', 'TW')), AlefLocale.en);
    expect(
      resolveDeviceAlefLocale(
        const Locale.fromSubtags(languageCode: 'zh', scriptCode: 'Hans'),
      ),
      AlefLocale.zhCN,
    );
    expect(resolveDeviceAlefLocale(const Locale('sv')), AlefLocale.en);
  });
}
