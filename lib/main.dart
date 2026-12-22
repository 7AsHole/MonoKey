import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';

import 'forms.dart';
import 'totp.dart';
import 'vault.dart';

void main() => runApp(const SafeAuth());

class SafeAuth extends StatefulWidget {
  const SafeAuth({super.key});
  @override
  State<SafeAuth> createState() => _SafeAuthState();
}

class _SafeAuthState extends State<SafeAuth> with WidgetsBindingObserver {
  final vault = Vault();
  final navigator = GlobalKey<NavigatorState>();
  final messages = GlobalKey<ScaffoldMessengerState>();
  final viewer = Platform.isWindows;
  bool dark = false,
      locked = true,
      protected = false,
      authenticating = false,
      ready = false,
      busy = false,
      dirty = false;
  String status = 'Opening vault…', query = '';
  bool search = false;
  int page = 0;
  Category? filter;
  List<Account> accounts = [];
  BuildContext get screen => navigator.currentState!.overlay!.context;
  void toast(String s) {
    messages.currentState
      ?..clearSnackBars()
      ..showSnackBar(
        SnackBar(content: Text(s), duration: const Duration(seconds: 2)),
      );
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    start();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  Future<bool> verify() async {
    if (authenticating) return false;
    authenticating = true;
    try {
      return await LocalAuthentication().authenticate(
        localizedReason: 'Unlock MonoKey with your device credentials',
        persistAcrossBackgrounding: true,
      );
    } catch (_) {
      return false;
    } finally {
      authenticating = false;
    }
  }

  Future<void> start() async {
    if (authenticating) return;
    try {
      protected = !viewer && await vault.lockEnabled();
      dark = await Vault.storage.read(key: 'dark') == 'true';
      if (protected && !await verify()) {
        setState(() => status = 'Vault locked');
        return;
      }
      if (!ready) {
        accounts = await vault.load();
        dirty = !viewer && await Vault.storage.read(key: 'backed') != 'true';
      }
      if (mounted) {
        setState(() {
          ready = true;
          locked = false;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(
          () => status = 'Could not open secure storage. Retry to continue.',
        );
      }
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!protected || authenticating) return;
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      FocusManager.instance.primaryFocus?.unfocus();
      setState(() {
        locked = true;
        status = 'Vault locked';
      });
    }
    if (state == AppLifecycleState.resumed && locked) start();
  }

  Future<void> save(List<Account> list) async {
    if (!viewer) {
      await Vault.storage.write(key: 'backed', value: 'false');
    }
    await vault.save(list);
    setState(() {
      accounts = list;
      dirty = true;
    });
  }

  Future<void> run(Future<void> Function() action) async {
    if (busy || locked) return;
    setState(() => busy = true);
    try {
      await action();
    } catch (_) {
      toast('Operation failed. Check storage and try again.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> edit([Account? old]) async {
    Account? initial = old;
    if (old == null) {
      final scan = await showModalBottomSheet<bool>(
        context: screen,
        builder: (ctx) => SafeArea(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              ListTile(
                leading: const Icon(Icons.qr_code_scanner),
                title: const Text('Scan QR code'),
                onTap: () => Navigator.pop(ctx, true),
              ),
              ListTile(
                leading: const Icon(Icons.keyboard_outlined),
                title: const Text('Enter manually'),
                onTap: () => Navigator.pop(ctx, false),
              ),
            ],
          ),
        ),
      );
      if (scan == null) return;
      if (scan) {
        initial = await navigator.currentState!.push<Account>(
          MaterialPageRoute(builder: (_) => const Scan()),
        );
        if (initial == null) return;
      }
    }
    final item = await navigator.currentState!.push<Account>(
      MaterialPageRoute(builder: (_) => Entry(account: initial)),
    );
    if (item == null) return;
    await run(() async {
      final list = [...accounts];
      if (old == null) {
        list.add(item);
      } else {
        list[list.indexOf(old)] = item;
      }
      await save(list);
      setState(() {
        filter = null;
        search = false;
        query = '';
      });
    });
  }

  Future<void> remove(Account item) async {
    final yes = await showDialog<bool>(
      context: screen,
      builder: (ctx) => AlertDialog(
        title: Text('Remove ${item.issuer}?'),
        content: const Text('Make sure you have another way to sign in first.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Remove'),
          ),
        ],
      ),
    );
    if (yes == true) await run(() => save([...accounts]..remove(item)));
  }

  Future<void> backup(bool exporting) async {
    PlatformFile? file;
    if (!exporting) {
      try {
        file = await FilePicker.pickFile();
      } catch (_) {
        toast('Could not open file.');
        return;
      }
      if (file == null) return;
    }
    if (!mounted) return;
    final password = await showDialog<String>(
      context: screen,
      builder: (_) => PasswordDialog(exporting),
    );
    if (password == null) return;
    await run(() async {
      if (exporting) {
        final bytes = await VaultBackup.encrypt(accounts, password);
        if (locked) return;
        final uri = await FilePicker.saveFile(
          fileName: 'MonoKey-${DateTime.now().millisecondsSinceEpoch}.json',
          bytes: bytes,
          mimeType: 'application/json',
        );
        if (uri != null) {
          await Vault.storage.write(key: 'backed', value: 'true');
          setState(() => dirty = false);
          toast('Encrypted backup saved');
        }
      } else {
        List<Account> restored;
        try {
          if ((await file!.length() ?? 0) > 10485760) {
            throw const FormatException();
          }
          restored = await VaultBackup.decrypt(
            await file!.readAsBytes(),
            password,
          );
        } catch (_) {
          toast('Check the backup file and password.');
          return;
        }
        if (locked) return;
        final list = [...accounts];
        for (final a in restored) {
          if (!list.any(
            (b) =>
                b.secret == a.secret &&
                b.kind == a.kind &&
                b.label == a.label &&
                b.issuer == a.issuer,
          )) {
            list.add(a);
          }
        }
        final count = list.length - accounts.length;
        if (count > 0) await save(list);
        setState(() => page = 0);
        toast('$count accounts added');
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final ink = dark ? Colors.white : Colors.black;
    final paper = dark ? Colors.black : Colors.white;
    final gray = dark ? const Color(0xff191919) : const Color(0xfff3f3f3);
    final scheme = ColorScheme.fromSeed(
      seedColor: ink,
      dynamicSchemeVariant: DynamicSchemeVariant.monochrome,
      brightness: dark ? Brightness.dark : Brightness.light,
      primary: ink,
      onPrimary: paper,
      surface: paper,
      onSurface: ink,
      error: ink,
      onError: paper,
      shadow: Colors.transparent,
      surfaceTint: Colors.transparent,
    );
    return MaterialApp(
      navigatorKey: navigator,
      scaffoldMessengerKey: messages,
      debugShowCheckedModeBanner: false,
      title: 'MonoKey',
      themeAnimationDuration: Duration.zero,
      theme: ThemeData(
        colorScheme: scheme,
        scaffoldBackgroundColor: paper,
        shadowColor: Colors.transparent,
        dividerColor: ink.withValues(alpha: .12),
        inputDecorationTheme: const InputDecorationTheme(
          border: OutlineInputBorder(),
        ),
        snackBarTheme: SnackBarThemeData(
          backgroundColor: ink,
          contentTextStyle: TextStyle(color: paper),
          elevation: 0,
        ),
      ),
      builder: (ctx, child) => Stack(
        children: [
          Offstage(offstage: locked, child: child!),
          if (locked)
            Positioned.fill(
              child: Material(
                color: paper,
                child: Center(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.lock_outline, size: 44),
                      Text(status),
                      if (status != 'Opening vault…')
                        FilledButton(
                          onPressed: start,
                          child: const Text('Unlock'),
                        ),
                    ],
                  ),
                ),
              ),
            ),
        ],
      ),
      home: Scaffold(
        backgroundColor: Colors.black,
        body: SafeArea(
          bottom: false,
          child: Column(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 16, 10, 20),
                child: Row(
                  children: [
                    Expanded(
                      child: search
                          ? TextField(
                              autofocus: true,
                              style: const TextStyle(color: Colors.white),
                              cursorColor: Colors.white,
                              decoration: const InputDecoration(
                                hintText: 'Search accounts',
                                hintStyle: TextStyle(color: Colors.white70),
                                border: InputBorder.none,
                              ),
                              onChanged: (s) => setState(
                                () => query = s.toLowerCase().trim(),
                              ),
                            )
                          : page == 0
                          ? const MonoKeyLogo()
                          : Text(
                              ['', 'Backup', 'Settings'][page],
                              style: const TextStyle(
                                color: Colors.white,
                                fontSize: 28,
                                fontWeight: FontWeight.w700,
                                letterSpacing: -1,
                              ),
                            ),
                    ),
                    if (page == 0) ...[
                      IconButton(
                        color: Colors.white,
                        tooltip: 'Backup',
                        icon: const Icon(Icons.file_download_outlined),
                        onPressed: () => setState(() => page = 1),
                      ),
                      IconButton(
                        color: Colors.white,
                        tooltip: 'Search',
                        icon: Icon(search ? Icons.close : Icons.search),
                        onPressed: () => setState(() {
                          search = !search;
                          query = '';
                        }),
                      ),
                    ],
                  ],
                ),
              ),
              Expanded(
                child: Material(
                  clipBehavior: Clip.antiAlias,
                  color: paper,
                  shape: RoundedRectangleBorder(
                    borderRadius: const BorderRadius.vertical(
                      top: Radius.circular(32),
                    ),
                    side: dark ? BorderSide(color: gray) : BorderSide.none,
                  ),
                  child: Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 620),
                      child: ListView(
                        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
                        children: [
                          if (busy) const LinearProgressIndicator(),
                          if (page == 0) ...home(ink, paper, gray),
                          if (page == 1) ...[
                            const Icon(Icons.folder_copy_outlined, size: 50),
                            const SizedBox(height: 18),
                            Text(
                              viewer
                                  ? 'Imported accounts are saved in encrypted storage for this Windows user. Your backup password is never saved.'
                                  : 'Save an encrypted copy outside this phone before uninstalling. Imports add missing accounts and preserve existing entries.',
                              textAlign: TextAlign.center,
                            ),
                            const SizedBox(height: 24),
                            if (!viewer)
                              ListTile(
                                leading: const Icon(Icons.file_upload_outlined),
                                title: const Text('Export encrypted JSON'),
                                enabled: accounts.isNotEmpty && !busy,
                                onTap: () => backup(true),
                              ),
                            ListTile(
                              leading: const Icon(Icons.file_download_outlined),
                              title: const Text('Open encrypted backup'),
                              enabled: !busy,
                              onTap: () => backup(false),
                            ),
                            if (viewer && accounts.isNotEmpty)
                              ListTile(
                                leading: const Icon(Icons.delete_outline),
                                title: const Text('Clear accounts on this PC'),
                                enabled: !busy,
                                onTap: () async {
                                  final clear = await showDialog<bool>(
                                    context: screen,
                                    builder: (ctx) => AlertDialog(
                                      title: const Text(
                                        'Clear saved accounts?',
                                      ),
                                      content: const Text(
                                        'This removes all accounts from MonoKey on this PC. Your encrypted backup files stay intact.',
                                      ),
                                      actions: [
                                        TextButton(
                                          onPressed: () => Navigator.pop(ctx),
                                          child: const Text('Cancel'),
                                        ),
                                        FilledButton(
                                          onPressed: () =>
                                              Navigator.pop(ctx, true),
                                          child: const Text('Clear'),
                                        ),
                                      ],
                                    ),
                                  );
                                  if (clear == true) await run(() => save([]));
                                },
                              ),
                          ],
                          if (page == 2) ...[
                            SwitchListTile(
                              title: const Text('OLED dark mode'),
                              value: dark,
                              onChanged: busy
                                  ? null
                                  : (v) => run(() async {
                                      await Vault.storage.write(
                                        key: 'dark',
                                        value: v.toString(),
                                      );
                                      if (mounted) setState(() => dark = v);
                                    }),
                            ),
                            if (!viewer)
                              SwitchListTile(
                                title: const Text('App lock'),
                                subtitle: const Text(
                                  'Require biometrics or device credentials on launch and resume.',
                                ),
                                value: protected,
                                onChanged: (v) => run(() async {
                                  if (!await verify()) {
                                    toast(
                                      'Authentication unavailable or cancelled',
                                    );
                                    return;
                                  }
                                  await vault.setLock(v);
                                  setState(() => protected = v);
                                }),
                              ),
                            const ListTile(
                              leading: Icon(Icons.schedule),
                              title: Text('Use automatic device time'),
                              subtitle: Text(
                                'Codes depend on the clock. Generation works offline.',
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        floatingActionButton: page == 0 && !viewer
            ? FloatingActionButton(
                shape: const CircleBorder(),
                backgroundColor: ink,
                foregroundColor: paper,
                elevation: 0,
                highlightElevation: 0,
                tooltip: 'Add account',
                onPressed: busy ? null : () => edit(),
                child: const Icon(Icons.add, size: 30),
              )
            : null,
        bottomNavigationBar: BottomNavigationBar(
          backgroundColor: paper,
          selectedItemColor: ink,
          unselectedItemColor: Colors.grey,
          elevation: 0,
          currentIndex: page,
          onTap: (v) => setState(() => page = v),
          items: const [
            BottomNavigationBarItem(
              icon: Icon(Icons.home_rounded),
              label: 'Home',
            ),
            BottomNavigationBarItem(
              icon: Icon(Icons.folder_outlined),
              label: 'Backup',
            ),
            BottomNavigationBarItem(
              icon: Icon(Icons.settings_outlined),
              label: 'Settings',
            ),
          ],
        ),
      ),
    );
  }

  List<Widget> home(Color ink, Color paper, Color gray) {
    final visible = accounts.where(
      (a) =>
          (filter == null || filter == a.category) &&
          '${a.issuer} ${a.label}'.toLowerCase().contains(query),
    );
    return [
      if (dirty && accounts.isNotEmpty && !viewer)
        Padding(
          padding: const EdgeInsets.only(bottom: 16),
          child: FilledButton.icon(
            style: FilledButton.styleFrom(
              minimumSize: const Size.fromHeight(48),
            ),
            onPressed: () => setState(() => page = 1),
            icon: const Icon(Icons.backup_outlined),
            label: const Text('Back up your latest changes   ›'),
          ),
        ),
      SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Row(
          children: [
            for (final c in <Category?>[null, ...Category.values])
              Padding(
                padding: const EdgeInsets.only(right: 8),
                child: ChoiceChip(
                  showCheckmark: false,
                  selectedColor: ink,
                  labelStyle: TextStyle(color: filter == c ? paper : ink),
                  label: Text(c == null ? 'All' : title(c.name)),
                  selected: filter == c,
                  onSelected: (_) => setState(() => filter = c),
                ),
              ),
          ],
        ),
      ),
      if (visible.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 70),
          child: Column(
            children: [
              Icon(
                accounts.isEmpty ? Icons.shield_outlined : Icons.search_off,
                size: 60,
              ),
              const SizedBox(height: 18),
              Text(
                accounts.isEmpty
                    ? 'Your vault is empty'
                    : 'No matching accounts',
                style: const TextStyle(
                  fontSize: 21,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 12),
              if (accounts.isEmpty) ...[
                if (!viewer)
                  FilledButton.icon(
                    onPressed: () => edit(),
                    icon: const Icon(Icons.add),
                    label: const Text('Add account'),
                  ),
                TextButton(
                  onPressed: () => backup(false),
                  child: const Text('Open encrypted backup'),
                ),
              ],
            ],
          ),
        ),
      for (final c in Category.values)
        if (visible.any((a) => a.category == c)) ...[
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 20, 0, 12),
            child: Text(
              '${title(c.name)}  (${visible.where((a) => a.category == c).length})',
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
          ),
          for (final a in visible.where((a) => a.category == c))
            TokenCard(
              key: ObjectKey(a),
              a: a,
              gray: gray,
              viewer: viewer,
              copy: () async {
                await Clipboard.setData(ClipboardData(text: a.code(now())));
                toast('Code copied');
              },
              edit: () => edit(a),
              remove: () => remove(a),
              advance: () => run(
                () => save([
                  for (final item in accounts)
                    if (item == a)
                      Account.fromJson({
                        ...a.toJson(),
                        'counter': a.counter + 1,
                      })
                    else
                      item,
                ]),
              ),
            ),
        ],
    ];
  }
}

int now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;
String grouped(String code) => code.length == 5
    ? code
    : '${code.substring(0, code.length ~/ 2)} ${code.substring(code.length ~/ 2)}';

class TokenCard extends StatefulWidget {
  const TokenCard({
    super.key,
    required this.a,
    required this.gray,
    required this.viewer,
    required this.copy,
    required this.edit,
    required this.remove,
    required this.advance,
  });
  final Account a;
  final Color gray;
  final bool viewer;
  final VoidCallback copy, edit, remove, advance;
  @override
  State<TokenCard> createState() => _TokenCardState();
}

class _TokenCardState extends State<TokenCard> {
  Timer? timer;
  @override
  void initState() {
    super.initState();
    tick();
  }

  void tick() {
    if (widget.a.kind == Kind.hotp) return;
    timer = Timer(
      Duration(
        milliseconds: 1000 - DateTime.now().millisecondsSinceEpoch % 1000,
      ),
      () {
        setState(() {});
        tick();
      },
    );
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final a = widget.a, t = now(), left = a.period - t % a.period;
    final ink = Theme.of(context).colorScheme.onSurface;
    final faint = ink.withValues(alpha: .08);
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Material(
        color: widget.gray,
        shape: RoundedRectangleBorder(
          side: BorderSide(color: faint),
          borderRadius: BorderRadius.circular(24),
        ),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: widget.copy,
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              children: [
                Row(
                  children: [
                    Container(
                      width: 40,
                      height: 40,
                      decoration: BoxDecoration(
                        color: faint,
                        borderRadius: BorderRadius.circular(13),
                      ),
                      child: const Icon(Icons.person_rounded),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            a.issuer,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 18,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          Text(
                            a.label,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(color: ink.withValues(alpha: .65)),
                          ),
                        ],
                      ),
                    ),
                    if (!widget.viewer)
                      PopupMenuButton<String>(
                        icon: const Icon(Icons.more_horiz),
                        onSelected: (s) =>
                            s == 'edit' ? widget.edit() : widget.remove(),
                        itemBuilder: (_) => const [
                          PopupMenuItem(value: 'edit', child: Text('Edit')),
                          PopupMenuItem(value: 'remove', child: Text('Remove')),
                        ],
                      ),
                  ],
                ),
                const SizedBox(height: 14),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Flexible(
                      child: Container(
                        decoration: BoxDecoration(
                          color: faint,
                          borderRadius: BorderRadius.circular(24),
                        ),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 22,
                          vertical: 6,
                        ),
                        child: FittedBox(
                          fit: BoxFit.scaleDown,
                          child: Text(
                            grouped(a.code(t)),
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontWeight: FontWeight.bold,
                              fontSize: 32,
                            ),
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 14),
                    if (a.kind == Kind.hotp)
                      TextButton(
                        onPressed: widget.viewer ? null : widget.advance,
                        child: Text('Next · ${a.counter}'),
                      )
                    else
                      SizedBox.square(
                        dimension: 34,
                        child: Stack(
                          alignment: Alignment.center,
                          children: [
                            CircularProgressIndicator(
                              value: left / a.period,
                              strokeWidth: 3,
                              backgroundColor: faint,
                            ),
                            Text('$left'),
                          ],
                        ),
                      ),
                  ],
                ),
                if (a.kind != Kind.hotp)
                  AnimatedSize(
                    duration: const Duration(milliseconds: 180),
                    child: AnimatedSwitcher(
                      duration: const Duration(milliseconds: 240),
                      child: left < 5
                          ? Text(
                              'Next  ${grouped(a.code(t + left))}',
                              style: TextStyle(
                                color: ink.withValues(alpha: .52),
                                fontFamily: 'monospace',
                              ),
                            )
                          : const SizedBox.shrink(),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

// Display the supplied wordmark against the black header. Keep the source
// intact and limit the viewport to its lettering and tagline.
class MonoKeyLogo extends StatelessWidget {
  const MonoKeyLogo({super.key});

  @override
  Widget build(BuildContext context) => Align(
    alignment: Alignment.centerLeft,
    child: SizedBox(
      width: 194,
      child: AspectRatio(
        aspectRatio: 1536 / 352,
        child: ClipRect(
          child: LayoutBuilder(
            builder: (context, bounds) {
              final side = bounds.maxWidth * 2048 / 1536;
              return OverflowBox(
                minWidth: side,
                maxWidth: side,
                minHeight: side,
                maxHeight: side,
                child: ColorFiltered(
                  colorFilter: const ColorFilter.matrix([
                    -4,
                    0,
                    0,
                    0,
                    290,
                    -4,
                    0,
                    0,
                    0,
                    290,
                    -4,
                    0,
                    0,
                    0,
                    290,
                    0,
                    0,
                    0,
                    1,
                    0,
                  ]),
                  child: Image.asset(
                    "logo/logo.png",
                    semanticLabel: "MonoKey, two-factor authentication",
                    filterQuality: FilterQuality.high,
                  ),
                ),
              );
            },
          ),
        ),
      ),
    ),
  );
}
