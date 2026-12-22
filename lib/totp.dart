import 'dart:typed_data';

import 'package:crypto/crypto.dart';

enum Kind { totp, hotp, steam }

enum TotpAlgorithm { sha1, sha256, sha512 }

enum Category { work, gaming, finance, social, other }

String normalizeSecret(String input) {
  final secret = input.toUpperCase().replaceAll(RegExp(r'[\s-]'), '');
  if (!RegExp(r'^[A-Z2-7]+={0,6}$').hasMatch(secret)) {
    throw const FormatException('Enter a valid Base32 secret.');
  }
  final raw = secret.replaceAll('=', '');
  if (![0, 2, 4, 5, 7].contains(raw.length % 8) ||
      (secret.contains('=') && secret.length % 8 != 0)) {
    throw const FormatException('Invalid Base32 length.');
  }
  return raw;
}

Uint8List decodeBase32(String input) {
  final secret = normalizeSecret(input);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  var buffer = 0;
  var bits = 0;
  final bytes = <int>[];
  for (final char in secret.split('')) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.add((buffer >> bits) & 255);
      buffer &= (1 << bits) - 1;
    }
  }
  if (buffer != 0) throw const FormatException('Invalid Base32 padding bits.');
  return Uint8List.fromList(bytes);
}

String totp(
  String secret,
  int unixSeconds, {
  int digits = 6,
  int period = 30,
  bool steam = false,
  TotpAlgorithm algorithm = TotpAlgorithm.sha1,
}) {
  if ((digits != 6 && digits != 8) || period <= 0 || unixSeconds < 0) {
    throw ArgumentError('Invalid TOTP parameters');
  }
  final counter = ByteData(8)..setUint64(0, unixSeconds ~/ period, Endian.big);
  final hash = switch (algorithm) {
    TotpAlgorithm.sha1 => sha1,
    TotpAlgorithm.sha256 => sha256,
    TotpAlgorithm.sha512 => sha512,
  };
  final digest = Hmac(
    hash,
    decodeBase32(secret),
  ).convert(counter.buffer.asUint8List()).bytes;
  final offset = digest.last & 15;
  final value =
      ((digest[offset] & 127) << 24) |
      (digest[offset + 1] << 16) |
      (digest[offset + 2] << 8) |
      digest[offset + 3];
  if (steam) {
    const chars = "23456789BCDFGHJKMNPQRTVWXY";
    var n = value;
    return List.generate(5, (_) {
      final c = chars[n % chars.length];
      n ~/= chars.length;
      return c;
    }).join();
  }
  return (value % (digits == 6 ? 1000000 : 100000000)).toString().padLeft(
    digits,
    '0',
  );
}

Category autoCategory(String issuer) {
  final name = issuer.toLowerCase();
  for (final entry in {
    Category.gaming: [
      'riot',
      'steam',
      'battle.net',
      'epic games',
      'playstation',
      'xbox',
    ],
    Category.work: [
      'github',
      'vercel',
      'gitlab',
      'google cloud',
      'microsoft',
      'slack',
      'aws',
    ],
    Category.finance: ['bank', 'paypal', 'coinbase', 'stripe', 'wise'],
    Category.social: [
      'instagram',
      'facebook',
      'discord',
      'twitter',
      'reddit',
      'tiktok',
    ],
  }.entries) {
    if (entry.value.any(name.contains)) return entry.key;
  }
  return Category.other;
}

class Account {
  final String issuer, label, secret;
  final Category category;
  final TotpAlgorithm algorithm;
  final int digits, period, counter;
  final Kind kind;
  Account({
    required this.issuer,
    required this.label,
    required String secret,
    Category? category,
    this.kind = Kind.totp,
    this.counter = 0,
    this.algorithm = TotpAlgorithm.sha1,
    this.digits = 6,
    this.period = 30,
  }) : secret = normalizeSecret(secret),
       category = category ?? autoCategory(issuer) {
    decodeBase32(this.secret);
    if (issuer.trim().isEmpty ||
        label.trim().isEmpty ||
        ![6, 8].contains(digits) ||
        counter < 0 ||
        period < 15 ||
        period > 120) {
      throw const FormatException('Invalid account details.');
    }
  }
  Map<String, dynamic> toJson() => {
    'kind': kind.name,
    'counter': counter,
    'issuer': issuer,
    'label': label,
    'secret': secret,
    'category': category.name,
    'algorithm': algorithm.name,
    'digits': digits,
    'period': period,
  };
  factory Account.fromJson(Map<String, dynamic> json) => Account(
    kind: Kind.values.byName(json['kind'] as String),
    counter: json['counter'] as int,
    issuer: json['issuer'] as String,
    label: json['label'] as String,
    secret: json['secret'] as String,
    category: Category.values.byName(json['category'] as String),
    algorithm: TotpAlgorithm.values.byName(json['algorithm'] as String),
    digits: json['digits'] as int,
    period: json['period'] as int,
  );
  factory Account.fromUri(String input) {
    final uri = Uri.parse(input.trim());
    if (uri.scheme != 'otpauth' ||
        !['totp', 'hotp'].contains(uri.host) ||
        uri.pathSegments.length != 1) {
      throw const FormatException('Expected an otpauth://totp URI.');
    }
    final parts = uri.pathSegments.single.split(':');
    final issuer =
        uri.queryParameters['issuer'] ??
        (parts.length > 1 ? parts.first : 'Account');
    final label = parts.length > 1
        ? parts.sublist(1).join(':').trim()
        : parts.first.trim();
    final algo = switch ((uri.queryParameters['algorithm'] ?? 'SHA1')
        .toUpperCase()) {
      'SHA1' => TotpAlgorithm.sha1,
      'SHA256' => TotpAlgorithm.sha256,
      'SHA512' => TotpAlgorithm.sha512,
      _ => throw const FormatException('Unsupported algorithm.'),
    };
    return Account(
      kind: Kind.values.byName(uri.host),
      counter: uri.host == "hotp"
          ? int.parse(uri.queryParameters["counter"] ?? "")
          : 0,
      issuer: issuer,
      label: label,
      secret: uri.queryParameters['secret'] ?? '',
      algorithm: algo,
      digits: int.tryParse(uri.queryParameters['digits'] ?? '6') ?? 0,
      period: int.tryParse(uri.queryParameters['period'] ?? '30') ?? 0,
    );
  }
  String code(int seconds) => totp(
    secret,
    kind == Kind.hotp ? counter : seconds,
    steam: kind == Kind.steam,
    digits: digits,
    period: kind == Kind.hotp ? 1 : period,
    algorithm: algorithm,
  );
}
