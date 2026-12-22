import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'totp.dart';

class Vault {
  static const storage = FlutterSecureStorage(
    aOptions: AndroidOptions(resetOnError: false),
  );
  Future<List<Account>> load() async {
    final raw = await storage.read(key: 'accounts');
    if (raw == null) return [];
    return (jsonDecode(raw) as List)
        .map((e) => Account.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
  }

  Future<void> save(List<Account> accounts) => storage.write(
    key: 'accounts',
    value: jsonEncode(accounts.map((a) => a.toJson()).toList()),
  );
  Future<bool> lockEnabled() async => await storage.read(key: 'lock') == 'true';
  Future<void> setLock(bool value) =>
      storage.write(key: 'lock', value: value.toString());
}

class VaultBackup {
  static const iterations = 600000;
  static final _cipher = AesGcm.with256bits();
  static Future<SecretKey> _key(String password, List<int> salt) => Pbkdf2(
    macAlgorithm: Hmac.sha256(),
    iterations: iterations,
    bits: 256,
  ).deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);
  static Future<Uint8List> encrypt(
    List<Account> accounts,
    String password,
  ) async {
    if (password.length < 12) {
      throw const FormatException('Use at least 12 characters.');
    }
    final random = Random.secure();
    final salt = List<int>.generate(16, (_) => random.nextInt(256));
    final nonce = List<int>.generate(12, (_) => random.nextInt(256));
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(accounts.map((a) => a.toJson()).toList())),
      secretKey: await _key(password, salt),
      nonce: nonce,
      aad: utf8.encode('SafeAuth-v1'),
    );
    return Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'version': 1,
          'kdf': 'PBKDF2-SHA256',
          'iterations': iterations,
          'salt': base64Encode(salt),
          'nonce': base64Encode(nonce),
          'ciphertext': base64Encode(box.cipherText),
          'tag': base64Encode(box.mac.bytes),
        }),
      ),
    );
  }

  static Future<List<Account>> decrypt(Uint8List bytes, String password) async {
    if (bytes.length > 10 * 1024 * 1024) {
      throw const FormatException('Backup is too large.');
    }
    final json = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    if (json['version'] != 1 ||
        json['kdf'] != 'PBKDF2-SHA256' ||
        json['iterations'] != iterations) {
      throw const FormatException('Unsupported backup format.');
    }
    final salt = base64Decode(json['salt'] as String);
    final nonce = base64Decode(json['nonce'] as String);
    final tag = base64Decode(json['tag'] as String);
    if (salt.length != 16 || nonce.length != 12 || tag.length != 16) {
      throw const FormatException('Invalid backup.');
    }
    final clear = await _cipher.decrypt(
      SecretBox(
        base64Decode(json['ciphertext'] as String),
        nonce: nonce,
        mac: Mac(tag),
      ),
      secretKey: await _key(password, salt),
      aad: utf8.encode('SafeAuth-v1'),
    );
    return (jsonDecode(utf8.decode(clear)) as List)
        .map((e) => Account.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
  }
}
