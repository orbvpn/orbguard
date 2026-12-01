package middleware

import (
	"encoding/json"
	"strings"
	"sync"

	"github.com/golang-jwt/jwt/v5"
)

// OrbNet JWT verification.
//
// OrbGuard has no account system of its own (its Login is a 501 stub) — user
// identity comes from OrbNet, the shared OrbVPN account backend. OrbNet signs
// its access tokens HS256 with a secret we also hold (ORBNET_JWT_ACCESS_SECRET,
// same value on both services). When that secret is configured, APIKeyAuth also
// accepts a valid OrbNet JWT as a credential and records the account user_id, so
// the web panel (and a logged-in app) can act as the authenticated user for the
// device-ownership routes. If the secret is empty, this path is inert and the
// only accepted credentials remain the device key / session token / S2S secret.

// orbNetIssuer is OrbNet's fixed access-token issuer (a protocol constant, not
// OrbGuard config — OrbGuard signs its own tokens with a different issuer).
const orbNetIssuer = "orbnet"

var (
	orbnetJWTMu     sync.RWMutex
	orbnetJWTSecret []byte
)

// ConfigureOrbNetJWT wires the shared OrbNet access-token secret. Called once at
// startup. An empty secret disables OrbNet-JWT auth entirely.
func ConfigureOrbNetJWT(secret string) {
	orbnetJWTMu.Lock()
	defer orbnetJWTMu.Unlock()
	orbnetJWTSecret = []byte(secret)
}

// OrbNetClaims is the subset of OrbNet's access-token claims OrbGuard reads.
// user_id is the account identity used for device ownership. Whether the
// account pays is answered by Paying (premium remote control) and
// PaidWithMoney (the paid breach-lookup budget), never by subscription_valid
// alone: OrbNet gives free accounts on a phone subscription_valid true.
type OrbNetClaims struct {
	UserID            int64  `json:"user_id"`
	Role              string `json:"role"`
	SubscriptionValid bool   `json:"subscription_valid"`
	// IsAdSupported marks the free plan.
	IsAdSupported bool `json:"is_ad_supported,omitempty"`
	// PaymentGateway is how the subscription was obtained.
	PaymentGateway string `json:"payment_gateway,omitempty"`
	// AccessClass is OrbNet's own answer to "does this account pay"
	// (access_class, "paid" or "free"). Tokens OrbNet issued before its free
	// model, or while that model does not cover the account, have none. It is
	// kept raw so that a value of an unexpected type never fails the whole
	// token: anything but the string "paid" reads as not paying.
	AccessClass json.RawMessage `json:"access_class,omitempty"`
	jwt.RegisteredClaims
}

// The values of the access_class claim.
const (
	AccessClassPaid = "paid"
	AccessClassFree = "free"
)

// PayingAccount is OrbGuard's one rule for "is this a paying account", from
// the claims of an OrbNet access token:
//   - with an access_class claim: paying only when it is the string "paid".
//     "free", any other string, null and any other type are not paying;
//   - without one (a token from before OrbNet's free model): a valid
//     subscription that is not ad-supported. A free plan is a valid
//     subscription too, so subscription_valid alone never makes an account
//     paying.
//
// accessClass is the raw JSON value of the claim, empty when it is absent.
func PayingAccount(accessClass json.RawMessage, subscriptionValid, isAdSupported bool) bool {
	if len(accessClass) > 0 {
		var class string
		if err := json.Unmarshal(accessClass, &class); err != nil {
			return false
		}
		return class == AccessClassPaid
	}
	return subscriptionValid && !isAdSupported
}

// Paying reports whether the token shows a paying account (PayingAccount).
// It gates the premium remote-control actions.
func (c OrbNetClaims) Paying() bool {
	return PayingAccount(c.AccessClass, c.SubscriptionValid, c.IsAdSupported)
}

// verifyOrbNetJWT verifies tokenStr as an OrbNet access token. It returns the
// claims only when the signature (HS256), issuer, and expiry all check out.
// Returns (nil, false) when OrbNet-JWT auth is unconfigured or the token is not
// a valid OrbNet JWT — so a non-JWT device key simply falls through unharmed.
func verifyOrbNetJWT(tokenStr string) (*OrbNetClaims, bool) {
	orbnetJWTMu.RLock()
	secret := orbnetJWTSecret
	orbnetJWTMu.RUnlock()

	if len(secret) == 0 {
		return nil, false
	}
	// Cheap structural reject before the crypto: an opaque device key / session
	// token is not a three-segment JWT.
	if strings.Count(tokenStr, ".") != 2 {
		return nil, false
	}

	claims := &OrbNetClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"HS256"}), // pin the alg — no "none"/RS confusion
		jwt.WithIssuer(orbNetIssuer),
		jwt.WithExpirationRequired(),
	)
	token, err := parser.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		return secret, nil
	})
	if err != nil || !token.Valid {
		return nil, false
	}
	if claims.UserID <= 0 {
		return nil, false
	}
	return claims, true
}

// paidGateways are the OrbNet gateways where a person paid real money. Free,
// gift, manual, reseller and token grants are absent on purpose, and so is an
// empty value: several grant paths leave the gateway unset.
var paidGateways = map[string]bool{
	"STRIPE":         true,
	"APPLE_STORE":    true,
	"GOOGLE_PLAY":    true,
	"AMAZON_STORE":   true,
	"PAYPAL":         true,
	"COINBASE":       true,
	"PARSPAL":        true,
	"COIN_PAYMENT":   true,
	"NOW_PAYMENT":    true,
	"YANDEX_PAY":     true,
	"TELEGRAM_STARS": true,
	"CARD_TRANSFER":  true,
}

// PaidWithMoney reports whether the token shows a paying account (Paying)
// whose plan was paid for with money. It is stricter than Paying on purpose:
// a reseller, manual or gift grant is a paying account for the premium
// features but does not get the paid breach-lookup budget.
func (c OrbNetClaims) PaidWithMoney() bool {
	return c.Paying() && paidGateways[c.PaymentGateway]
}
