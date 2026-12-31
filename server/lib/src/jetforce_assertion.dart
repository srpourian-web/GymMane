import 'dart:convert';

import 'package:crypto/crypto.dart';

/// A verified Jet Force identity. The raw subject is never used as a path.
class JetForceIdentity {
  const JetForceIdentity({
    required this.issuer,
    required this.subject,
    required this.tokenId,
    required this.expiresAt,
  });

  final String issuer;
  final String subject;
  final String tokenId;
  final int expiresAt;

  /// Stable, opaque, filesystem-safe identifier for this user's GymMane space.
  String get storageKey {
    final digest = sha256.convert(utf8.encode('$issuer\u0000$subject')).toString();
    return 'jf-${digest.substring(0, 32)}';
  }
}

/// Verifies short-lived HS256 assertions issued by the Jet Force gateway.
///
/// The caller can persist [usedTokenIds] and restore it at startup.
class JetForceAssertionVerifier {
  JetForceAssertionVerifier({
    required String secret,
    required this.issuer,
    required this.audience,
    this.maxLifetime =  const Duration(seconds: 120),
    this.clockSkew = const Duration(seconds: 30),
    this.maxTokenLength = 8192,
  }) : _secret = utf8.encode(secret) {
    if (secret.length < 32) {
      throw ArgumentError.value(secret.length, 'secret.length', 'Must be at least 32 characters.');
    }
    if (issuer.isEmpty || audience.isEmpty) {
      throw ArgumentError('Issuer and audience must not be empty.');
    }
  }

  final List<int> _secret;
  final String issuer;
  final String audience;
  final Duration maxLifetime;
  final Duration clockSkew;
  final int maxTokenLength;
  final Map<String, int> _seen = {};

  /// A snapshot for durable replay protection storage.
  Map<String, int> get usedTokenIds => Map.unmodifiable(_seen);

  /// Restores previously consumed assertion IDs from trusted local storage.
  void restoreUsedTokenIds(Map<String, int> values, {DateTime? now}) {
    final current = (now ?? DateTime.now()).toUtc().millisecondsSinceEpoch ~/ 1000;
    _seen
      ..clear()
      ..addEntries(values.entries.where((e) =>
          e.key.length >= 22 &&
          e.key.length <= 128 &&
          RegExp(r'^[A-Za-z0-9_-]+
  /// Returns a verified identity, or null for any invalid/replayed assertion.
  /// This method intentionally does not throw for untrusted token input.
  JetForceIdentity? verify(String token, {DateTime? now}) {
    try {
      if (token.isEmpty || token.length > maxTokenLength) return null;
      final parts = token.split('.');
      if (parts.length != 3 || parts.any((part) => part.isEmpty)) return null;

      final header = _decodeJson(parts[0]);
      final claims = _decodeJson(parts[1]);
      if (header == null || claims == null) return null;
      if (header['alg'] != 'HS256' || header['typ'] != 'JWT') return null;

      final suppliedSignature = _decode(parts[2]);
      if (suppliedSignature == null) return null;
      final signed = utf8.encode('${parts[0]}.${parts[1]}');
      final expectedSignature = Hmac(sha256, _secret).convert(signed).bytes;
      if (!_constantTimeEquals(suppliedSignature, expectedSignature)) return null;

      if (claims['iss'] != issuer || claims['aud'] != audience) return null;
      final subject = claims['sub'];
      final tokenId = claims['jti'];
      final issuedAt = claims['iat'];
      final expiresAt = claims['exp'];
      if (subject is! String ||
          subject.isEmpty ||
          subject.length > 255 ||
          subject.contains(RegExp(r'[\u0000-\u001f\u007f]'))) {
        return null;
      }
      if (tokenId is! String ||
          !RegExp(r'^[A-Za-z0-9_-]{22,128}$').hasMatch(tokenId)) {
        return null;
      }
      if (issuedAt is! int || expiresAt is! int) return null;

      final current = (now ?? DateTime.now()).toUtc().millisecondsSinceEpoch ~/ 1000;
      final skew = clockSkew.inSeconds;
      final lifetime = maxLifetime.inSeconds;
      if (issuedAt > current + skew ||
          expiresAt <= current ||
          expiresAt <= issuedAt ||
          expiresAt - issuedAt > lifetime ||
          current - issuedAt > lifetime + skew) {
        return null;
      }

      _seen.removeWhere((_, expiry) => expiry <= current);
      if (_seen.containsKey(tokenId)) return null;
      _seen[tokenId] = expiresAt;

      return JetForceIdentity(
        issuer: issuer,
        subject: subject,
        tokenId: tokenId,
        expiresAt: expiresAt,
      );
    } catch (_) {
      return null;
    }
  }

  static Map<String, dynamic>? _decodeJson(String part) {
    final bytes = _decode(part);
    if (bytes == null) return null;
    final value = jsonDecode(utf8.decode(bytes, allowMalformed: false));
    return value is Map<String, dynamic> ? value : null;
  }

  static List<int>? _decode(String part) {
    if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(part)) return null;
    try {
      return base64Url.decode(base64Url.normalize(part));
    } catch (_) {
      return null;
    }
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    var difference = a.length ^ b.length;
    final length = a.length < b.length ? a.length : b.length;
    for (var i = 0; i < length; i++) {
      difference |= a[i] ^ b[i];
    }
    return difference == 0;
  }
}
).hasMatch(e.key) &&
          e.value > current));
  }

  /// Returns a verified identity, or null for any invalid/replayed assertion.
  /// This method intentionally does not throw for untrusted token input.
  JetForceIdentity? verify(String token, {DateTime? now}) {
    try {
      if (token.isEmpty || token.length > maxTokenLength) return null;
      final parts = token.split('.');
      if (parts.length != 3 || parts.any((part) => part.isEmpty)) return null;

      final header = _decodeJson(parts[0]);
      final claims = _decodeJson(parts[1]);
      if (header == null || claims == null) return null;
      if (header['alg'] != 'HS256' || header['typ'] != 'JWT') return null;

      final suppliedSignature = _decode(parts[2]);
      if (suppliedSignature == null) return null;
      final signed = utf8.encode('${parts[0]}.${parts[1]}');
      final expectedSignature = Hmac(sha256, _secret).convert(signed).bytes;
      if (!_constantTimeEquals(suppliedSignature, expectedSignature)) return null;

      if (claims['iss'] != issuer || claims['aud'] != audience) return null;
      final subject = claims['sub'];
      final tokenId = claims['jti'];
      final issuedAt = claims['iat'];
      final expiresAt = claims['exp'];
      if (subject is! String ||
          subject.isEmpty ||
          subject.length > 255 ||
          subject.contains(RegExp(r'[\u0000-\u001f\u007f]'))) {
        return null;
      }
      if (tokenId is! String ||
          !RegExp(r'^[A-Za-z0-9_-]{22,128}$').hasMatch(tokenId)) {
        return null;
      }
      if (issuedAt is! int || expiresAt is! int) return null;

      final current = (now ?? DateTime.now()).toUtc().millisecondsSinceEpoch ~/ 1000;
      final skew = clockSkew.inSeconds;
      final lifetime = maxLifetime.inSeconds;
      if (issuedAt > current + skew ||
          expiresAt <= current ||
          expiresAt <= issuedAt ||
          expiresAt - issuedAt > lifetime ||
          current - issuedAt > lifetime + skew) {
        return null;
      }

      _seen.removeWhere((_, expiry) => expiry <= current);
      if (_seen.containsKey(tokenId)) return null;
      _seen[tokenId] = expiresAt;

      return JetForceIdentity(
        issuer: issuer,
        subject: subject,
        tokenId: tokenId,
        expiresAt: expiresAt,
      );
    } catch (_) {
      return null;
    }
  }

  static Map<String, dynamic>? _decodeJson(String part) {
    final bytes = _decode(part);
    if (bytes == null) return null;
    final value = jsonDecode(utf8.decode(bytes, allowMalformed: false));
    return value is Map<String, dynamic> ? value : null;
  }

  static List<int>? _decode(String part) {
    if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(part)) return null;
    try {
      return base64Url.decode(base64Url.normalize(part));
    } catch (_) {
      return null;
    }
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    var difference = a.length ^ b.length;
    final length = a.length < b.length ? a.length : b.length;
    for (var i = 0; i < length; i++) {
      difference |= a[i] ^ b[i];
    }
    return difference == 0;
  }
}
