// "Is this a paying account" from OrbNet access-token claims
// (isPayingAccountClaims, and TokenService's status built on it), on the
// exact claim sets OrbNet issues: OrbNet's own goldens (orbnet
// internal/service/auth/claims_golden_test.go and free_model_claims_test.go,
// branch feat/free-model) with their placeholders filled in.
//
// Why: under OrbNet's free model every free account on a phone gets
// subscription_valid true (so the installed OrbVPN app keeps working), with
// is_ad_supported true and access_class "free". Reading subscription_valid
// alone would unlock OrbGuard premium for every free account. The backend
// (backend/internal/api/middleware/orbnet_paying_test.go) tests the same sets.

import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:orbguard/services/orbnet/auth_repository.dart';
import 'package:orbguard/services/orbnet/models/subscription_status.dart';
import 'package:orbguard/services/orbnet/token_service.dart';

// OrbNet's goldens. Mode off is also every token issued before OrbNet's free
// model (no access_class).
const _noRowPhone =
    '{"active":true,"device_id":"<device>","display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}';
const _noRowNoDevice =
    '{"active":true,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}';
const _plan15Phone =
    '{"active":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","is_ad_supported":true,"iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<free plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan token","subscription_valid":true,"user_id":"<user>"}';
const _paidCancelled =
    '{"active":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"APPLE_STORE","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"CANCELLED","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}';
const _paidWindows =
    '{"active":true,"auto_renew":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"STRIPE","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}';
const _paidGrace =
    '{"active":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","grace_period_ends_at":1927670400,"iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"GOOGLE_PLAY","role":"USER","sub":"<user>","subscription_expires_at":1793491200,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"GRACE_PERIOD","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}';
const _lapsedActive =
    '{"active":true,"auto_renew":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"GOOGLE_PLAY","role":"USER","sub":"<user>","subscription_expires_at":1767225600,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan paid","subscription_valid":false,"user_id":"<user>"}';
const _lapsedExpired =
    '{"active":true,"device_id":"<device>","display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}';
const _paidFireTv =
    '{"active":true,"auto_renew":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"AMAZON_STORE","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}';

/// The synthetic claims of a free account on a phone under the free model.
const freePhoneGolden =
    '{"access_class":"free","active":true,"device_id":"<device>","device_limit":1,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","is_ad_supported":true,"iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_expires_at":"<now+30d>","subscription_status":"ACTIVE","subscription_tier":"free","subscription_valid":true,"user_id":"<user>"}';

/// A paid account's claims under the free model.
final String paidGolden = _withAccessClass(_paidCancelled, 'paid');

String _withAccessClass(String golden, String cls) =>
    '{"access_class":"$cls",${golden.substring(1)}';

/// One claim set to a JSON value, or removed with [remove].
String _withClaim(String golden, String name, Object? value,
    {bool remove = false}) {
  final m = jsonDecode(golden) as Map<String, dynamic>;
  if (remove) {
    m.remove(name);
  } else {
    m[name] = value;
  }
  return jsonEncode(m);
}

/// The golden's claims with the placeholders filled in, as a token carries
/// them.
Map<String, dynamic> filledClaims(String golden) {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  const day = 24 * 60 * 60;
  final fill = <String, Object>{
    '<user>': 42,
    '<email>': 'person@example.invalid',
    '<device>': 9,
    '<jti>': 'jti-1',
    '<iat>': now,
    '<exp>': now + 15 * 60,
    '<subscription>': 77,
    '<free plan>': 15,
    '<paid plan>': 3,
    '<now+30d>': now + 30 * day,
  };
  final m = jsonDecode(golden) as Map<String, dynamic>;
  for (final k in m.keys.toList()) {
    final v = m[k];
    if (v is String && fill.containsKey(v)) m[k] = fill[v];
  }
  if (m['sub'] is int) m['sub'] = '${m['sub']}';
  m['iss'] = 'orbnet';
  return m;
}

/// A syntactically valid JWT carrying [golden]'s claims (TokenService reads
/// claims without checking the signature).
String tokenFor(String golden) {
  String seg(Map<String, dynamic> m) =>
      base64Url.encode(utf8.encode(jsonEncode(m))).replaceAll('=', '');
  return '${seg({'alg': 'HS256', 'typ': 'JWT'})}.${seg(filledClaims(golden))}.sig';
}

class _Case {
  const _Case(this.name, this.claims, this.paying);
  final String name;
  final String claims;
  final bool paying;
}

final List<_Case> _cases = [
  // Free model on (access_class present).
  const _Case('free, android phone (synthetic claims)', freePhoneGolden, false),
  _Case('free, windows (no subscription claims)',
      _withAccessClass(_noRowPhone, 'free'), false),
  _Case('free, no device', _withAccessClass(_noRowNoDevice, 'free'), false),
  const _Case('lapsed payer on a phone (synthetic free claims)',
      freePhoneGolden, false),
  _Case('paid CANCELLED before expiry', paidGolden, true),
  _Case('paid ACTIVE on windows', _withAccessClass(_paidWindows, 'paid'), true),
  _Case('paid GRACE_PERIOD', _withAccessClass(_paidGrace, 'paid'), true),
  _Case('paid on fire tv', _withAccessClass(_paidFireTv, 'paid'), true),

  // Tokens issued before OrbNet's free model (no access_class).
  const _Case('before: no subscription row, phone', _noRowPhone, false),
  const _Case('before: no subscription row, no device', _noRowNoDevice, false),
  const _Case('before: plan 15 (zero price, token-based) on a phone',
      _plan15Phone, false),
  const _Case('before: paid CANCELLED before expiry', _paidCancelled, true),
  const _Case('before: paid ACTIVE on windows', _paidWindows, true),
  const _Case('before: paid GRACE_PERIOD', _paidGrace, true),
  const _Case('before: paid on fire tv', _paidFireTv, true),
  const _Case('before: lapsed payer, ACTIVE past its expiry', _lapsedActive,
      false),
  const _Case('before: lapsed payer, EXPIRED', _lapsedExpired, false),
  _Case('before: reseller grant (valid, not ad-supported)',
      _withClaim(_paidWindows, 'payment_gateway', 'RESELLER_CREDIT'), true),
  _Case('before: ad-supported on a money gateway',
      _withClaim(_paidWindows, 'is_ad_supported', true), false),

  // Missing claims.
  _Case('no subscription_valid claim',
      _withClaim(_paidWindows, 'subscription_valid', null, remove: true),
      false),
  const _Case('no claims but the identity', '{"user_id":"<user>"}', false),

  // access_class decides when present.
  _Case('access_class free with a valid paid-looking subscription',
      _withAccessClass(_paidWindows, 'free'), false),
  _Case('access_class paid with subscription_valid false',
      _withAccessClass(_lapsedActive, 'paid'), true),

  // Unknown access_class values.
  _Case('access_class PAID', _withAccessClass(_paidWindows, 'PAID'), false),
  _Case('access_class Paid', _withAccessClass(_paidWindows, 'Paid'), false),
  _Case('access_class premium', _withAccessClass(_paidWindows, 'premium'),
      false),
  _Case('access_class empty', _withAccessClass(_paidWindows, ''), false),
  _Case('access_class with spaces', _withAccessClass(_paidWindows, ' paid '),
      false),

  // Wrong types.
  _Case('access_class number', _withClaim(_paidWindows, 'access_class', 1),
      false),
  _Case('access_class true', _withClaim(_paidWindows, 'access_class', true),
      false),
  _Case('access_class object',
      _withClaim(_paidWindows, 'access_class', {'class': 'paid'}), false),
  _Case('access_class array',
      _withClaim(_paidWindows, 'access_class', ['paid']), false),
  _Case('access_class null', _withClaim(_paidWindows, 'access_class', null),
      false),
  _Case('subscription_valid as a string',
      _withClaim(_paidWindows, 'subscription_valid', 'true'), false),
  _Case('subscription_valid as a number',
      _withClaim(_paidWindows, 'subscription_valid', 1), false),
  _Case('is_ad_supported as a string',
      _withClaim(_paidWindows, 'is_ad_supported', 'false'), false),
];

void main() {
  group('isPayingAccountClaims on OrbNet claim sets', () {
    for (final c in _cases) {
      test(c.name, () {
        expect(isPayingAccountClaims(filledClaims(c.claims)), c.paying,
            reason: c.claims);
      });
    }

    test('no claims at all is not paying', () {
      expect(isPayingAccountClaims(null), isFalse);
      expect(isPayingAccountClaims(<String, dynamic>{}), isFalse);
    });
  });

  group('TokenService status on OrbNet tokens', () {
    final service = TokenService(
        AuthRepository(secureStorage: const FlutterSecureStorage()));

    for (final c in _cases) {
      test(c.name, () {
        final status = service.getSubscriptionStatus(tokenFor(c.claims));
        expect(status.isPayingAccount, c.paying, reason: c.claims);
      });
    }

    test('a free phone token keeps its other claims as they are', () {
      final status = service.getSubscriptionStatus(tokenFor(freePhoneGolden));
      expect(status.subscriptionValid, isTrue);
      expect(status.isAdSupported, isTrue);
      expect(status.isFreeUser, isTrue);
      expect(status.accessClass, 'free');
      expect(status.isPayingAccount, isFalse);
    });

    test('an access_class of the wrong type is kept out of accessClass', () {
      final status = service.getSubscriptionStatus(
          tokenFor(_withClaim(_paidWindows, 'access_class', 1)));
      expect(status.accessClass, isNull);
      expect(status.isPayingAccount, isFalse);
    });

    test('no token is not paying', () {
      expect(service.getSubscriptionStatus(null).isPayingAccount, isFalse);
      expect(service.getSubscriptionStatus('not-a-jwt').isPayingAccount,
          isFalse);
    });
  });
}
