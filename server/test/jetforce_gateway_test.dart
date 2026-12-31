import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:gymmane_server/gymmane_server.dart';
import 'package:test/test.dart';

const secret = 'test-only-secret-0123456789abcdef0123456789';
const issuer = 'https://j4c.ir';
const audience = 'https://gym.j4c.ir';

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

String _assertion({required String subject, required String jti}) {
  final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
  final header = _b64(utf8.encode(jsonEncode({'alg': 'HS256', 'typ': 'JWT'})));
  final payload = _b64(utf8.encode(jsonEncode({
    'iss': issuer,
    'aud': audience,
    'sub': subject,
    'iat': now,
    'exp': now + 90,
    'jti': jti,
  })));
  final input = '$header.$payload';
  final signature = Hmac(sha256, utf8.encode(secret)).convert(utf8.encode(input)).bytes;
  return '$input.${_b64(signature)}';
}

void main() {
  late Directory temp;
  late Directory web;
  late HttpClient client;
  late Config config;
  late GymManeServer server;

  Future<void> boot() async {
    server = GymManeServer(config);
    await server.start();
  }

  Future<(int, String, HttpHeaders)> call(
    String method,
    String path, {
    String? body,
    Map<String, String> headers = const {},
  }) async {
    final req = await client.openUrl(method, Uri.parse('http://127.0.0.1:${server.port}$path'))
      ..followRedirects = false;
    headers.forEach(req.headers.set);
    if (body != null) req.write(body);
    final res = await req.close();
    final text = await utf8.decoder.bind(res).join();
    return (res.statusCode, text, res.headers);
  }

  Future<(int, String, HttpHeaders)> exchange(String assertion, {String origin = issuer, bool https = true}) {
    return call(
      'POST',
      '/auth/jetforce',
      body: 'assertion=${Uri.encodeQueryComponent(assertion)}',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'origin': origin,
        if (https) 'x-forwarded-proto': 'https',
      },
    );
  }

  setUp(() async {
    temp = Directory.systemTemp.createTempSync('gymmane-jetforce');
    web = Directory('${temp.path}/web')..createSync(recursive: true);
    File('${web.path}/index.html').writeAsStringSync(
      '<html><head><base href="/"><title>GymMane</title></head><body>app</body></html>',
    );
    File('${web.path}/main.dart.js').writeAsStringSync('console.log(1)');
    File('${web.path}/manifest.json').writeAsStringSync('{"name":"GymMane","short_name":"GymMane","start_url":"."}');
    config = Config(
      port: 0,
      host: '127.0.0.1',
      dataDir: '${temp.path}/data',
      webDir: web.path,
      syncDir: null,
      password: null,
      keepDays: 3,
      jetForceSecret: secret,
      jetForceIssuer: issuer,
      jetForceAudience: audience,
    );
    client = HttpClient();
    await boot();
  });

  tearDown(() async {
    client.close(force: true);
    await server.stop();
    temp.deleteSync(recursive: true);
  });

  test('does not expose the legacy root space when Jet Force SSO is enabled', () async {
    final (home, _, _) = await call('GET', '/');
    expect(home, HttpStatus.notFound);
    final (state, _, _) = await call('GET', '/api/state');
    expect(state, HttpStatus.notFound);
    final (health, _, _) = await call('GET', '/api/health');
    expect(health, HttpStatus.ok);
  });

  test('exchanges a valid assertion for a scoped secure session', () async {
    final (status, _, headers) = await exchange(
      _assertion(subject: 'wp:1001', jti: 'abcdefghijklmnopqrstuv'),
    );
    expect(status, HttpStatus.seeOther);
    final location = headers.value(HttpHeaders.locationHeader)!;
    expect(location, matches(RegExp(r'^/u/jf-[a-f0-9]{32}/$')));
    final cookie = headers.value('set-cookie')!;
    expect(cookie, contains('gymmane-jf='));
    expect(cookie, contains('Path=$location'));
    expect(cookie, contains('HttpOnly'));
    expect(cookie, contains('SameSite=Lax'));
    expect(cookie, contains('Secure'));

    final raw = cookie.split(';').first;
    final (stateStatus, _, _) = await call('GET', '${location}api/state', headers: {'cookie': raw});
    expect(stateStatus, HttpStatus.noContent);
    final (writeStatus, _, _) = await call(
      'PUT',
      '${location}api/state',
      body: '{"owner":"one"}',
      headers: {'cookie': raw, 'content-type': 'application/json', 'origin': audience},
    );
    expect(writeStatus, HttpStatus.ok);
  });

  test('isolates two Jet Force identities and rejects cross-user cookies', () async {
    final (_, _, aHeaders) = await exchange(
      _assertion(subject: 'wp:alice', jti: 'aaaaaaaaaaaaaaaaaaaaaa'),
    );
    final (_, _, bHeaders) = await exchange(
      _assertion(subject: 'wp:bob', jti: 'bbbbbbbbbbbbbbbbbbbbbb'),
    );
    final aPath = aHeaders.value(HttpHeaders.locationHeader)!;
    final bPath = bHeaders.value(HttpHeaders.locationHeader)!;
    final aCookie = aHeaders.value('set-cookie')!.split(';').first;
    final bCookie = bHeaders.value('set-cookie')!.split(';').first;
    expect(aPath, isNot(bPath));

    await call('PUT', '${aPath}api/state', body: '{"owner":"alice"}',
        headers: {'cookie': aCookie, 'content-type': 'application/json', 'origin': audience});
    final (bStateStatus, _, _) = await call('GET', '${bPath}api/state', headers: {'cookie': bCookie});
    expect(bStateStatus, HttpStatus.noContent);
    final (crossStatus, _, _) = await call('GET', '${bPath}api/state', headers: {'cookie': aCookie});
    expect(crossStatus, HttpStatus.unauthorized);
  });

  test('rejects assertion replay, even after server restart', () async {
    final assertion = _assertion(subject: 'wp:replay', jti: 'cccccccccccccccccccccc');
    final (first, _, _) = await exchange(assertion);
    expect(first, HttpStatus.seeOther);
    await server.stop();
    await boot();
    final (again, _, _) = await exchange(assertion);
    expect(again, HttpStatus.unauthorized);
  });

  test('requires HTTPS and the exact Jet Force origin', () async {
    final assertion = _assertion(subject: 'wp:origin', jti: 'dddddddddddddddddddddd');
    final (insecure, _, _) = await exchange(assertion, https: false);
    expect(insecure, HttpStatus.forbidden);
    final (wrongOrigin, _, _) = await exchange(
      _assertion(subject: 'wp:origin2', jti: 'eeeeeeeeeeeeeeeeeeeeee'),
      origin: 'https://attacker.example',
    );
    expect(wrongOrigin, HttpStatus.forbidden);
  });


  test('rejects cross-origin writes even with a valid session cookie', () async {
    final (_, _, headers) = await exchange(
      _assertion(subject: 'wp:csrf', jti: 'gggggggggggggggggggggg'),
    );
    final path = headers.value(HttpHeaders.locationHeader)!;
    final cookie = headers.value('set-cookie')!.split(';').first;
    final (status, _, _) = await call(
      'PUT',
      '${path}api/state',
      body: '{"should":"not-write"}',
      headers: {'cookie': cookie, 'content-type': 'application/json', 'origin': issuer},
    );
    expect(status, HttpStatus.forbidden);
  });

  test('logout revokes the server-side session', () async {
    final (_, _, headers) = await exchange(
      _assertion(subject: 'wp:logout', jti: 'ffffffffffffffffffffff'),
    );
    final path = headers.value(HttpHeaders.locationHeader)!;
    final cookie = headers.value('set-cookie')!.split(';').first;
    final (out, _, _) = await call('GET', '${path}logout', headers: {'cookie': cookie});
    expect(out, HttpStatus.seeOther);
    final (after, _, _) = await call('GET', '${path}api/state', headers: {'cookie': cookie});
    expect(after, HttpStatus.unauthorized);
  });
}
