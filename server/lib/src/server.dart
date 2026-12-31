import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'config.dart';
import 'media_store.dart';
import 'phone_sync.dart';
import 'jetforce_assertion.dart';
import 'pages.dart';
import 'state_store.dart';

const serverVersion = '1.2.0';

class Space {
  Space({
    required this.person,
    required this.dataDir,
    required this.syncDir,
    required this.password,
    required int keepDays,
    this.basePath,
    this.requireSession = false,
  })  : store = StateStore(dataDir, keepDays: keepDays),
        media = MediaFiles('$dataDir/media');

  final Person? person;
  final String dataDir;
  final String? syncDir;
  final String? password;
  final String? basePath;
  final bool requireSession;
  final StateStore store;
  final MediaFiles media;
  PhoneSync? sync;
  String? _token;

  final Map<String, int> _sessions = {};

  String get base => basePath ?? (person == null ? '/' : '/${person!.name}/');

  String get cookie => requireSession ? 'gymmane-jf' : (person == null ? 'gymmane' : 'gymmane-${person!.name}');

  String? get token => _token;

  String createSession(int expiresAt) {
    final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    _sessions.removeWhere((_, expiry) => expiry <= now);
    if (_sessions.length >= 8) {
      final oldest = _sessions.entries.reduce((a, b) => a.value <= b.value ? a : b).key;
      _sessions.remove(oldest);
    }
    final random = Random.secure();
    final raw = base64Url.encode(List<int>.generate(32, (_) => random.nextInt(256))).replaceAll('=', '');
    _sessions[_sessionDigest(raw)] = expiresAt;
    return raw;
  }

  bool authorizeSession(String raw) {
    final key = _sessionDigest(raw);
    final expiry = _sessions[key];
    if (expiry == null) return false;
    final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    if (expiry <= now) {
      _sessions.remove(key);
      return false;
    }
    return true;
  }

  void revokeSession(String raw) => _sessions.remove(_sessionDigest(raw));

  static String _sessionDigest(String raw) => sha256.convert(utf8.encode(raw)).toString();

  static const maxFails = 20;
  static const failWindow = Duration(minutes: 10);
  final List<DateTime> _fails = [];

  bool get locked {
    final since = DateTime.now().subtract(failWindow);
    _fails.removeWhere((at) => at.isBefore(since));
    return _fails.length >= maxFails;
  }

  void failed() => _fails.add(DateTime.now());

  Future<void> start() async {
    await store.open();
    await media.open();
    final pass = password;
    if (pass != null) {
      final file = File('$dataDir/login.key');
      List<int> key;
      try {
        key = base64.decode((await file.readAsString()).trim());
      } catch (_) {
        final random = Random.secure();
        key = List<int>.generate(32, (_) => random.nextInt(256));
        await file.writeAsString(base64.encode(key), flush: true);
      }
      _token = base64Url.encode(Hmac(sha256, key).convert(utf8.encode(pass)).bytes).replaceAll('=', '');
    }
    final dir = syncDir;
    if (dir != null) {
      sync = PhoneSync(syncDir: dir, dataDir: dataDir, store: store, media: media);
      await sync!.start();
    }
  }
}

class GymManeServer {
  GymManeServer(this.config);

  final Config config;
  final List<Space> spaces = [];
  final Map<String, Space> _jetForceSpaces = {};
  final Map<String, Future<Space>> _pendingJetForceSpaces = {};
  JetForceAssertionVerifier? _jetForceVerifier;
  Future<void> _replayTail = Future.value();
  HttpServer? _http;

  static const _jetForceSessionLifetime = Duration(hours: 2);

  static const _maxState = 64 * 1024 * 1024;
  static const _maxMedia = 80 * 1024 * 1024;

  int get port => _http?.port ?? config.port;

  bool get shared => config.people.isNotEmpty;

  Space? spaceOf(String name) {
    for (final s in spaces) {
      if (s.person?.name == name) return s;
    }
    return null;
  }

  Future<void> start() async {
    if (config.jetForceEnabled) {
      _jetForceVerifier = JetForceAssertionVerifier(
        secret: config.jetForceSecret!,
        issuer: config.jetForceIssuer!,
        audience: config.jetForceAudience!,
      );
      await _loadReplayCache();
    }
    spaces
      ..clear()
      ..addAll(await _layout());
    for (final s in spaces) {
      await s.start();
    }
    final http = await HttpServer.bind(config.host, config.port, shared: true);
    http.autoCompress = true;
    http.idleTimeout = const Duration(seconds: 30);
    _http = http;
    http.listen((req) => unawaited(_handle(req)));
  }

  Future<void> stop() async {
    await _replayTail;
    for (final s in spaces) {
      s.sync?.stop();
    }
    await _http?.close(force: true);
    for (final s in spaces) {
      await s.store.idle;
    }
  }

  Future<List<Space>> _layout() async {
    if (!shared) {
      return [
        Space(
            person: null,
            dataDir: config.dataDir,
            syncDir: config.syncDir,
            password: config.password,
            keepDays: config.keepDays),
      ];
    }
    final taken = {'api', 'index.html'};
    final web = Directory(config.webDir);
    if (await web.exists()) {
      await for (final e in web.list()) {
        taken.add(e.uri.pathSegments.lastWhere((p) => p.isNotEmpty).toLowerCase());
      }
    }
    for (final p in config.people) {
      if (taken.contains(p.name)) {
        throw FormatException('"${p.label}" cannot be a name in GYMMANE_PEOPLE, pick another one.');
      }
    }
    await Directory(config.dataDir).create(recursive: true);
    final mark = File('${config.dataDir}/owner.txt');
    var owner = await mark.exists() ? (await mark.readAsString()).trim() : '';
    if (owner.isEmpty) {
      owner = config.people.first.name;
      await mark.writeAsString(owner, flush: true);
    }
    Space at(Person p, String dir, String? sync) => Space(
        person: p, dataDir: dir, syncDir: sync, password: p.password ?? config.password, keepDays: config.keepDays);
    return [
      for (final p in config.people)
        if (p.name == owner)
          at(p, config.dataDir, config.syncDir)
        else
          at(p, '${config.dataDir}/people/${p.name}',
              config.syncDir == null ? null : '${config.dataDir}/people/${p.name}/sync'),
    ];
  }

  Future<void> _handle(HttpRequest req) async {
    final res = req.response;
    res.headers
      ..set('x-content-type-options', 'nosniff')
      ..set('referrer-policy', 'no-referrer');
    try {
      final path = req.uri.path;
      if (path == '/auth/jetforce') {
        await _jetForceExchange(req);
        return;
      }
      if (path.startsWith('/u/')) {
        await _routeJetForce(req, path);
        return;
      }
      if (shared) {
        await _route(req, path);
        return;
      }
      await _serve(req, spaces.first, path);
    } catch (e) {
      try {
        final bad = e is FormatException || e is ArgumentError;
        res.statusCode = bad ? HttpStatus.badRequest : HttpStatus.internalServerError;
        res.write('error');
      } catch (_) {}
    } finally {
      try {
        await res.close();
      } catch (_) {}
    }
  }

  Future<void> _routeJetForce(HttpRequest req, String path) async {
    final parts = path.split('/').where((p) => p.isNotEmpty).toList();
    if (parts.length < 2 ||
        parts.first != 'u' ||
        !RegExp(r'^jf-[a-f0-9]{32}$'
