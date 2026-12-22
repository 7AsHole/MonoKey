import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import 'totp.dart';

String title(String name) => name[0].toUpperCase() + name.substring(1);

class Entry extends StatefulWidget {
  const Entry({super.key, this.account});
  final Account? account;
  @override
  State<Entry> createState() => _EntryState();
}

class _EntryState extends State<Entry> {
  late final a = widget.account;
  late final issuer = TextEditingController(text: a?.issuer);
  late final label = TextEditingController(text: a?.label);
  late final secret = TextEditingController(text: a?.secret);
  late final counter = TextEditingController(
    text: (a?.counter ?? 0).toString(),
  );
  late Category? category = a?.category;
  late Kind kind = a?.kind ?? Kind.totp;
  late int digits = a?.digits ?? 6;
  late TotpAlgorithm algorithm = a?.algorithm ?? TotpAlgorithm.sha1;
  String error = '';
  @override
  void dispose() {
    for (final c in [issuer, label, secret, counter]) {
      c.dispose();
    }
    super.dispose();
  }

  void save() {
    try {
      final item = Account(
        issuer: issuer.text.trim(),
        label: label.text.trim(),
        secret: secret.text,
        category: category,
        kind: kind,
        digits: kind == Kind.steam ? 6 : digits,
        algorithm: kind == Kind.steam ? TotpAlgorithm.sha1 : algorithm,
        period: kind == Kind.totp ? a?.period ?? 30 : 30,
        counter: kind == Kind.hotp ? int.parse(counter.text) : 0,
      );
      Navigator.pop(context, item);
    } on FormatException {
      setState(
        () => error = 'Check the issuer, label, Base32 key and token settings.',
      );
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(a == null ? 'Add account' : 'Account details')),
    body: ListView(
      padding: const EdgeInsets.all(22),
      children: [
        for (final (c, name) in [
          (issuer, 'Issuer'),
          (label, 'Account label'),
          (secret, 'Secret key (Base32)'),
        ])
          Padding(
            padding: const EdgeInsets.only(bottom: 16),
            child: TextField(
              controller: c,
              decoration: InputDecoration(labelText: name),
              obscureText: c == secret,
              enableSuggestions: false,
              autocorrect: false,
            ),
          ),
        DropdownButtonFormField<Category>(
          initialValue: category,
          decoration: const InputDecoration(labelText: 'Category'),
          hint: const Text('Automatic'),
          items: [
            for (final v in Category.values)
              DropdownMenuItem(value: v, child: Text(title(v.name))),
          ],
          onChanged: (v) => category = v,
        ),
        const SizedBox(height: 16),
        DropdownButtonFormField<Kind>(
          initialValue: kind,
          decoration: const InputDecoration(labelText: 'Token type'),
          items: [
            for (final v in Kind.values)
              DropdownMenuItem(
                value: v,
                child: Text(
                  v == Kind.steam ? 'Steam Guard' : v.name.toUpperCase(),
                ),
              ),
          ],
          onChanged: (v) => setState(() => kind = v!),
        ),
        if (kind == Kind.hotp)
          TextField(
            controller: counter,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(labelText: 'Counter'),
          ),
        if (kind != Kind.steam)
          ExpansionTile(
            title: const Text('Advanced settings'),
            children: [
              DropdownButton<int>(
                value: digits,
                items: [
                  for (final d in [6, 8])
                    DropdownMenuItem(value: d, child: Text('$d digits')),
                ],
                onChanged: (v) => setState(() => digits = v!),
              ),
              DropdownButton<TotpAlgorithm>(
                value: algorithm,
                items: [
                  for (final v in TotpAlgorithm.values)
                    DropdownMenuItem(
                      value: v,
                      child: Text(v.name.toUpperCase()),
                    ),
                ],
                onChanged: (v) => setState(() => algorithm = v!),
              ),
            ],
          ),
        if (error.isNotEmpty) Text(error),
        const SizedBox(height: 24),
        FilledButton(onPressed: save, child: const Text('Save account')),
      ],
    ),
  );
}

class Scan extends StatefulWidget {
  const Scan({super.key});
  @override
  State<Scan> createState() => _ScanState();
}

class _ScanState extends State<Scan> {
  bool done = false;
  String hint = 'Center the setup QR code in the camera.';
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Scan QR code')),
    body: Column(
      children: [
        Expanded(
          child: MobileScanner(
            onDetect: (capture) {
              if (done) return;
              for (final b in capture.barcodes) {
                try {
                  final a = Account.fromUri(b.rawValue ?? '');
                  done = true;
                  Navigator.pop(context, a);
                  return;
                } catch (_) {
                  setState(
                    () => hint =
                        'Invalid setup code. Scan a TOTP or HOTP QR code.',
                  );
                }
              }
            },
            errorBuilder: (_, _) => const Center(
              child: Text(
                'Camera unavailable. Check permission or use manual entry.',
              ),
            ),
          ),
        ),
        SafeArea(
          child: Padding(padding: const EdgeInsets.all(24), child: Text(hint)),
        ),
      ],
    ),
  );
}

class PasswordDialog extends StatefulWidget {
  const PasswordDialog(this.exporting, {super.key});
  final bool exporting;
  @override
  State<PasswordDialog> createState() => _PasswordDialogState();
}

class _PasswordDialogState extends State<PasswordDialog> {
  String password = '', confirm = '', error = '';
  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(widget.exporting ? 'Protect backup' : 'Unlock backup'),
    content: SingleChildScrollView(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (widget.exporting)
            const Text(
              'Use at least 12 characters. Keep the password separately. It cannot be recovered.',
            ),
          const SizedBox(height: 12),
          TextField(
            obscureText: true,
            onChanged: (v) => password = v,
            decoration: const InputDecoration(labelText: 'Master password'),
          ),
          if (widget.exporting) ...[
            const SizedBox(height: 12),
            TextField(
              obscureText: true,
              onChanged: (v) => confirm = v,
              decoration: const InputDecoration(labelText: 'Confirm password'),
            ),
          ],
          if (error.isNotEmpty) Text(error),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        onPressed: () {
          if (widget.exporting &&
              (password.length < 12 || confirm != password)) {
            setState(
              () =>
                  error = 'Enter matching passwords of 12 or more characters.',
            );
            return;
          }
          if (password.isNotEmpty) Navigator.pop(context, password);
        },
        child: const Text('Continue'),
      ),
    ],
  );
}
