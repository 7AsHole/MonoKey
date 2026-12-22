import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:authentication_2fa/main.dart';
import 'package:authentication_2fa/totp.dart';
import 'package:authentication_2fa/vault.dart';
import 'package:cryptography/cryptography.dart';

void main() {
  const key = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  final a = Account(issuer: 'GitHub', label: 'example', secret: key);
  test('RFC 6238 SHA256 and SHA512 at 59 seconds', () {
    expect(
      totp(
        'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA',
        59,
        digits: 8,
        algorithm: TotpAlgorithm.sha256,
      ),
      '46119246',
    );
    expect(
      totp(
        'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA',
        59,
        digits: 8,
        algorithm: TotpAlgorithm.sha512,
      ),
      '90693936',
    );
  });
  test('RFC 6238 SHA1 vectors and rollover', () {
    for (final (time, expected) in [
      (59, '94287082'),
      (1111111109, '07081804'),
      (1111111111, '14050471'),
      (1234567890, '89005924'),
      (2000000000, '69279037'),
      (20000000000, '65353130'),
    ]) {
      expect(totp(key, time, digits: 8), expected);
    }
    expect(a.code(29), '755224');
    expect(a.code(30), '287082');
  });
  test('HOTP counter, QR and category', () {
    final h = Account.fromUri(
      'otpauth://hotp/GitHub%3Atest?counter=2&secret=$key',
    );
    expect(h.code(0), '359152');
    expect(h.category, Category.work);
    expect(
      Account.fromUri('otpauth://totp/Riot%20Games:user?secret=$key').category,
      Category.gaming,
    );
    expect(() => decodeBase32('BAD!'), throwsFormatException);
  });
  test('encrypted round trip rejects wrong password', () async {
    final bytes = await VaultBackup.encrypt([a], 'test password 123');
    expect(
      (await VaultBackup.decrypt(bytes, 'test password 123')).single.toJson(),
      a.toJson(),
    );
    await expectLater(
      VaultBackup.decrypt(bytes, 'wrong'),
      throwsA(isA<SecretBoxAuthenticationError>()),
    );
  }, timeout: const Timeout(Duration(minutes: 4)));
  testWidgets('card fits 320 logical pixels and copies on tap', (tester) async {
    var copied = false;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SizedBox(
            width: 320,
            child: TokenCard(
              a: a,
              gray: Colors.white,
              viewer: false,
              copy: () => copied = true,
              edit: () {},
              remove: () {},
              advance: () {},
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('GitHub'));
    expect(copied, true);
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets('Windows restores accounts and theme, and remembers clearing', (
    tester,
  ) async {
    FlutterSecureStorage.setMockInitialValues({});
    await Vault().save([a]);
    Future<void> restart() async {
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(const SafeAuth());
      await tester.pumpAndSettle();
    }

    await restart();
    expect(find.text('GitHub'), findsOneWidget);
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('OLED dark mode'));
    await tester.pumpAndSettle();
    await restart();
    expect(find.text('GitHub'), findsOneWidget);
    expect(
      Theme.of(tester.element(find.text('GitHub'))).brightness,
      Brightness.dark,
    );
    await tester.tap(find.text('Backup').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clear accounts on this PC'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clear'));
    await tester.pumpAndSettle();
    await restart();
    expect(find.text('Your vault is empty'), findsOneWidget);
  }, skip: !Platform.isWindows);
  testWidgets('vault starts empty', (tester) async {
    FlutterSecureStorage.setMockInitialValues({});
    await tester.pumpWidget(const SafeAuth());
    await tester.pumpAndSettle();
    expect(find.text('Your vault is empty'), findsOneWidget);
    expect(find.byType(MonoKeyLogo), findsOneWidget);
  });
}
