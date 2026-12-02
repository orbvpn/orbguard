package middleware

// "Is this a paying account" from OrbNet access-token claims (PayingAccount,
// OrbNetClaims.Paying and PaidWithMoney), on the exact claim sets OrbNet
// issues. The claim sets are OrbNet's own goldens (orbnet
// internal/service/auth/claims_golden_test.go and free_model_claims_test.go,
// branch feat/free-model) with their placeholders filled in, signed like a
// real OrbNet token and read through verifyOrbNetJWT.
//
// Why: under OrbNet's free model every free account on a phone gets
// subscription_valid true (so the installed OrbVPN app keeps working), with
// is_ad_supported true and access_class "free". Reading subscription_valid
// alone would open OrbGuard premium remote control to every free account.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// OrbNet's goldens. Mode off is also every token issued before OrbNet's free
// model (no access_class).
const (
	goldenNoRowPhone   = `{"active":true,"device_id":"<device>","display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}`
	goldenNoRowWindows = `{"active":true,"device_id":"<device>","display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}`
	goldenNoRowNoDev   = `{"active":true,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}`
	goldenPlan15Phone  = `{"active":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","is_ad_supported":true,"iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<free plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan token","subscription_valid":true,"user_id":"<user>"}`
	goldenPaidCancel   = `{"active":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"APPLE_STORE","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"CANCELLED","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}`
	goldenPaidWindows  = `{"active":true,"auto_renew":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"STRIPE","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}`
	goldenPaidGrace    = `{"active":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","grace_period_ends_at":1927670400,"iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"GOOGLE_PLAY","role":"USER","sub":"<user>","subscription_expires_at":1793491200,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"GRACE_PERIOD","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}`
	goldenLapsedActive = `{"active":true,"auto_renew":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"GOOGLE_PLAY","role":"USER","sub":"<user>","subscription_expires_at":1767225600,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan paid","subscription_valid":false,"user_id":"<user>"}`
	goldenLapsedExpire = `{"active":true,"device_id":"<device>","display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_tier":"basic","subscription_valid":false,"user_id":"<user>"}`
	goldenPaidFireTV   = `{"active":true,"auto_renew":true,"device_id":"<device>","device_limit":3,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","payment_gateway":"AMAZON_STORE","role":"USER","sub":"<user>","subscription_expires_at":1924992000,"subscription_group_id":"<paid plan>","subscription_id":"<subscription>","subscription_status":"ACTIVE","subscription_tier":"Plan paid","subscription_valid":true,"user_id":"<user>"}`

	// The synthetic claims of a free account on a phone under the free model.
	goldenFreePhone = `{"access_class":"free","active":true,"device_id":"<device>","device_limit":1,"display_name":"<email>","email":"<email>","enabled":true,"exp":"<exp>","iat":"<iat>","is_ad_supported":true,"iss":"orbnet-test","jti":"<jti>","kid":0,"nbf":"<iat>","role":"USER","sub":"<user>","subscription_expires_at":"<now+30d>","subscription_status":"ACTIVE","subscription_tier":"free","subscription_valid":true,"user_id":"<user>"}`
)

// withAccessClass adds the access_class claim, as OrbNet's goldens do.
func withAccessClass(golden, class string) string {
	return `{"access_class":"` + class + `",` + strings.TrimPrefix(golden, "{")
}

// withClaim sets one claim to a raw JSON value (or removes it with "").
func withClaim(t *testing.T, golden, name, rawValue string) string {
	t.Helper()
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(golden), &m); err != nil {
		t.Fatalf("golden: %v", err)
	}
	if rawValue == "" {
		delete(m, name)
	} else {
		m[name] = json.RawMessage(rawValue)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// signGolden fills the placeholders of an OrbNet golden and signs it as
// OrbNet does (HS256, issuer "orbnet", an expiry). The claim values that
// decide "paying" are left exactly as in the golden.
func signGolden(t *testing.T, golden string) string {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal([]byte(golden), &m); err != nil {
		t.Fatalf("golden: %v", err)
	}
	now := time.Now()
	fill := map[string]any{
		"<user>":         float64(42),
		"<email>":        "person@example.invalid",
		"<device>":       float64(9),
		"<jti>":          "jti-1",
		"<iat>":          float64(now.Unix()),
		"<exp>":          float64(now.Add(15 * time.Minute).Unix()),
		"<subscription>": float64(77),
		"<free plan>":    float64(15),
		"<paid plan>":    float64(3),
		"<now+30d>":      float64(now.Add(30 * 24 * time.Hour).Unix()),
	}
	for k, v := range m {
		if s, ok := v.(string); ok {
			if r, ok := fill[s]; ok {
				m[k] = r
			}
		}
	}
	if s, ok := m["sub"].(float64); ok {
		m["sub"] = strconv.FormatInt(int64(s), 10)
	}
	if _, ok := m["exp"]; !ok {
		m["exp"] = float64(now.Add(15 * time.Minute).Unix())
	}
	if _, ok := m["user_id"]; !ok {
		m["user_id"] = float64(42)
	}
	m["iss"] = orbNetIssuer
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims(m)).SignedString([]byte(testSecret))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

type payingCase struct {
	name   string
	claims string
	paying bool // OrbNetClaims.Paying: premium remote control
	money  bool // OrbNetClaims.PaidWithMoney: the paid breach-lookup budget
}

func payingCases(t *testing.T) []payingCase {
	return []payingCase{
		// Free model on (access_class present).
		{"free, android phone (synthetic claims)", goldenFreePhone, false, false},
		{"free, windows (no subscription claims)", withAccessClass(goldenNoRowWindows, "free"), false, false},
		{"free, no device (web session)", withAccessClass(goldenNoRowNoDev, "free"), false, false},
		{"lapsed payer on a phone (synthetic free claims)", goldenFreePhone, false, false},
		{"paid CANCELLED before expiry", withAccessClass(goldenPaidCancel, "paid"), true, true},
		{"paid ACTIVE on windows", withAccessClass(goldenPaidWindows, "paid"), true, true},
		{"paid GRACE_PERIOD", withAccessClass(goldenPaidGrace, "paid"), true, true},
		{"paid on fire tv", withAccessClass(goldenPaidFireTV, "paid"), true, true},
		{"paid class without a money gateway (reseller grant)", withAccessClass(withClaim(t, goldenPaidWindows, "payment_gateway", `"RESELLER_CREDIT"`), "paid"), true, false},

		// Tokens issued before OrbNet's free model (no access_class).
		{"before: no subscription row, phone", goldenNoRowPhone, false, false},
		{"before: no subscription row, no device", goldenNoRowNoDev, false, false},
		{"before: plan 15 (zero price, token-based) on a phone", goldenPlan15Phone, false, false},
		{"before: paid CANCELLED before expiry", goldenPaidCancel, true, true},
		{"before: paid ACTIVE on windows", goldenPaidWindows, true, true},
		{"before: paid GRACE_PERIOD", goldenPaidGrace, true, true},
		{"before: paid on fire tv", goldenPaidFireTV, true, true},
		{"before: lapsed payer, ACTIVE past its expiry", goldenLapsedActive, false, false},
		{"before: lapsed payer, EXPIRED", goldenLapsedExpire, false, false},
		{"before: reseller grant (valid, not ad-supported, no money gateway)", withClaim(t, goldenPaidWindows, "payment_gateway", `"RESELLER_CREDIT"`), true, false},
		{"before: ad-supported on a money gateway", withClaim(t, goldenPaidWindows, "is_ad_supported", `true`), false, false},

		// Missing claims.
		{"no subscription_valid claim", withClaim(t, goldenPaidWindows, "subscription_valid", ""), false, false},
		{"no claims but the identity", `{"user_id":"<user>","exp":"<exp>"}`, false, false},

		// access_class decides when present, whatever the other claims say.
		{"access_class free with a valid paid-looking subscription", withAccessClass(goldenPaidWindows, "free"), false, false},
		{"access_class paid with subscription_valid false", withAccessClass(goldenLapsedActive, "paid"), true, true},

		// Unknown access_class values are not paying.
		{"access_class PAID (case)", withAccessClass(goldenPaidWindows, "PAID"), false, false},
		{"access_class Paid (case)", withAccessClass(goldenPaidWindows, "Paid"), false, false},
		{"access_class premium", withAccessClass(goldenPaidWindows, "premium"), false, false},
		{"access_class empty string", withAccessClass(goldenPaidWindows, ""), false, false},
		{"access_class with spaces", withAccessClass(goldenPaidWindows, " paid "), false, false},
		{"access_class trial", withAccessClass(goldenPaidWindows, "trial"), false, false},

		// access_class of a wrong type is not paying and does not fail the token.
		{"access_class number", withClaim(t, goldenPaidWindows, "access_class", `1`), false, false},
		{"access_class true", withClaim(t, goldenPaidWindows, "access_class", `true`), false, false},
		{"access_class object", withClaim(t, goldenPaidWindows, "access_class", `{"class":"paid"}`), false, false},
		{"access_class array", withClaim(t, goldenPaidWindows, "access_class", `["paid"]`), false, false},
		{"access_class null", withClaim(t, goldenPaidWindows, "access_class", `null`), false, false},
	}
}

func TestPayingFromOrbNetClaimSets(t *testing.T) {
	ConfigureOrbNetJWT(testSecret)
	t.Cleanup(func() { ConfigureOrbNetJWT("") })

	for _, tc := range payingCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			claims, ok := verifyOrbNetJWT(signGolden(t, tc.claims))
			if !ok {
				t.Fatalf("a valid OrbNet token was not verified: %s", tc.claims)
			}
			if got := claims.Paying(); got != tc.paying {
				t.Errorf("Paying() = %v, want %v for %s", got, tc.paying, tc.claims)
			}
			if got := claims.PaidWithMoney(); got != tc.money {
				t.Errorf("PaidWithMoney() = %v, want %v for %s", got, tc.money, tc.claims)
			}
		})
	}
}

// A subscription_valid or is_ad_supported of the wrong type fails the token
// as before: it is never read as an OrbNet account, so it is never paying.
func TestOrbNetClaimsOfTheWrongTypeAreNotAnAccount(t *testing.T) {
	ConfigureOrbNetJWT(testSecret)
	t.Cleanup(func() { ConfigureOrbNetJWT("") })

	for _, tc := range []struct{ name, claims string }{
		{"subscription_valid as a string", withClaim(t, goldenPaidWindows, "subscription_valid", `"true"`)},
		{"subscription_valid as a number", withClaim(t, goldenPaidWindows, "subscription_valid", `1`)},
		{"is_ad_supported as a string", withClaim(t, goldenPaidWindows, "is_ad_supported", `"false"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if claims, ok := verifyOrbNetJWT(signGolden(t, tc.claims)); ok {
				t.Fatalf("token with %s verified as an account (paying %v)", tc.name, claims.Paying())
			}
		})
	}
}

func TestPayingAccountRule(t *testing.T) {
	for _, tc := range []struct {
		name         string
		class        json.RawMessage
		valid, adSup bool
		want         bool
	}{
		{"no class, valid, not ad-supported", nil, true, false, true},
		{"no class, valid, ad-supported", nil, true, true, false},
		{"no class, not valid", nil, false, false, false},
		{"no class, not valid, ad-supported", nil, false, true, false},
		{"empty raw class reads as absent", json.RawMessage{}, true, false, true},
		{"paid", json.RawMessage(`"paid"`), false, true, true},
		{"free", json.RawMessage(`"free"`), true, false, false},
		{"unknown", json.RawMessage(`"gold"`), true, false, false},
		{"null", json.RawMessage(`null`), true, false, false},
		{"number", json.RawMessage(`2`), true, false, false},
		{"malformed", json.RawMessage(`"paid`), true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PayingAccount(tc.class, tc.valid, tc.adSup); got != tc.want {
				t.Fatalf("PayingAccount(%s, %v, %v) = %v, want %v", tc.class, tc.valid, tc.adSup, got, tc.want)
			}
		})
	}
}

// End to end through the auth middleware: the remote-control gate (router:
// own.Group with RequireOrbNetSubscription) answers 402 to every free claim
// set and lets every paying one through; the context flags match the claims.
func TestRemoteControlGateOnOrbNetClaimSets(t *testing.T) {
	ConfigureOrbNetJWT(testSecret)
	t.Cleanup(func() { ConfigureOrbNetJWT("") })

	var paying, money bool
	h := APIKeyAuth("")(RequireOrbNetSubscription(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paying = IsPayingAccount(r.Context())
		money = IsPaidWithMoney(r.Context())
		w.WriteHeader(http.StatusOK)
	})))

	for _, tc := range payingCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			paying, money = false, false
			req := httptest.NewRequest(http.MethodPost, "/api/v1/device/dev-1/lock", nil)
			req.Header.Set("Authorization", "Bearer "+signGolden(t, tc.claims))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			want := http.StatusPaymentRequired
			if tc.paying {
				want = http.StatusOK
			}
			if rec.Code != want {
				t.Fatalf("remote control: got %d, want %d for %s", rec.Code, want, tc.claims)
			}
			if tc.paying && (paying != tc.paying || money != tc.money) {
				t.Fatalf("context: paying %v money %v, want %v %v", paying, money, tc.paying, tc.money)
			}
		})
	}
}

// The context flags are read only as set by the auth middleware: a missing
// or wrongly typed value is not paying.
func TestPayingContextFlagsDefaultToNotPaying(t *testing.T) {
	ctx := context.Background()
	if IsPayingAccount(ctx) || IsPaidWithMoney(ctx) {
		t.Fatal("an empty context must not be paying")
	}
	ctx = context.WithValue(ctx, ContextKeyPayingAccount, "true")
	ctx = context.WithValue(ctx, ContextKeyPaidWithMoney, 1)
	if IsPayingAccount(ctx) || IsPaidWithMoney(ctx) {
		t.Fatal("a wrongly typed flag must not be paying")
	}
}
