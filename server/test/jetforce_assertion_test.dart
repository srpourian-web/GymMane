import 'dart:convert';

import 'package:gymmane_server/gymmane_server.dart';
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';

String b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

String token({
  String secret = '0123456789abcdef0123456789abcdef',
  String issuer = 'https://j4c.ir',
  String audience = 'https://gym.j4c.ir',
  String subject = 'wp-site:user-42',
  String jti = 'abcdefghijklmnopqrstuv',
  int? issuedAt,
  int? expiresAt,
  String algorithm = 'HS256',
}) {
  final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
  final header = b64(utf8.encode(jsonEncode({'alg': algorithm, 'typ': 'JWT'})));
  final payload = b64(utf8.encode(jsonEncode({
    'iss': issuer,
    'aud': audience,
    'sub': subject,
    'iat': issuedAt ?? now,
    'exp': expiresAt ?? now + 90,
    'jti': jti,
  })));
  final input = '$header.$payload';
  final signature = Hmac(sha256, utf8.encode(secret)).convert(utf8.encode(input)).bytes;
  return '$input.${b64(signature)}';
}

void main() {
  const secret = '0123456789abcdef0123456789abcdef';
  late JetForceAssertionVerifier verifier;

  setUp(() {
    verifier = JetForceAssertionVerifier(
      secret: secret,
      issuer: 'https://j4c.ir',
      audience: 'https://gym.j4c.ir',
    );
  });

  test('accepts a valid assertion once and derives a stable opaque storage key', () {
    final assertion = token();
    final identity = verifier.verify(assertion);
    expect(identity, isNotNull);
    expect(identity!.issuer, 'https://j4c.ir');
    expect(identity.subject, 'wp-site:user-42');
    expect(identity.storageKey, matches(RegExp(r'^jf-[a-f0-9]{32}$')));
    expect(identity.storageKey, identity.storageKey);
    expect(verifier.verify(assertion), isNull, reason: 'jti must be one-time');
  });

  test('rejects wrong issuer, audience, and algorithm', () {
    expect(verifier.verify(token(issuer: 'https://evil.example')), isNull);
    expect(verifier.verify(token(audience: 'https://other.example')), isNull);
    expect(verifier.verify(token(algorithm: 'none')), isNull);
  });

  test('rejects expired, future-issued, and overlong assertions', () {
    final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    expect(verifier.verify(token(issuedAt: now - 180, expiresAt: now - 1)), isNull);
    expect(verifier.verify(token(issuedAt: now + 100, expiresAt: now + 110)), isNull);
    expect(verifier.verify(token(issuedAt: now, expiresAt: now + 500)), isNull);
  });

  test('rejects tampered signature, malformed token, and oversized token', () {
    final valid = token();
    final parts = valid.split('.');
    parts[1] = b64(utf8.encode('{"iss":"https://j4c.ir"}'));
    expect(verifier.verify(parts.join('.')), isNull);
    expect(verifier.verify('not.a.jwt.extra'), isNull);
    expect(verifier.verify(List.filled(9000, 'x').join()), isNull);
  });

  test('rejects malformed identity claims and duplicate jti', () {
    expect(verifier.verify(token(subject: '')), isNull);
    final id = 'zyxwvutsrqponmlkjihgfe';
    expect(verifier.verify(token(jti: id)), isNotNull);
    expect(verifier.verify(token(jti: id)), isNull);
  });

  test('requires a sufficiently long signing secret', () {
    expect(
      () => JetForceAssertionVerifier(secret: 'short', issuer: 'i', audience: 'a'),
      throwsArgumentError,
    );
  });

  test('separates storage keys for different issuers and subjects', () {
    final a = verifier.verify(token(jti: 'aaaaaaaaaaaaaaaaaaaaaa'))!;
    final b = verifier.verify(token(subject: 'wp-site:user-43', jti: 'bbbbbbbbbbbbbbbbbbbbbb'))!;
    final c = JetForceIdentity(
      issuer: 'https://other.j4c.ir',
      subject: 'wp-site:user-42',
      tokenId: 'cccccccccccccccccccccc',
      expiresAt: DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000 + 60,
    );
    expect(a.storageKey, isNot(b.storageKey));
    expect(a.storageKey, isNot(c.storageKey));
  });
}
