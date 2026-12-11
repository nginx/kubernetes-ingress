package validation

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

func TestValidatePolicy_JWTIsNotValidOn(t *testing.T) {
	t.Parallel()

	tt := []struct {
		name   string
		policy *v1.Policy
	}{
		{
			name: "missing realm when using secret",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "",
						Secret: "my-jwk",
					},
				},
			},
		},
		{
			name: "missing realm when using jwks from remote location",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "",
						JwksURI:  "https://mystore-jsonwebkeys.com",
						KeyCache: "1h",
					},
				},
			},
		},
		{
			name: "missing secret and Jwks at the same time",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm: "my-realm",
					},
				},
			},
		},
		{
			name: "provided both Secret and JWKs at the same time",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:   "my-realm",
						Secret:  "my-secret",
						JwksURI: "https://mystore-jsonwebkey.com",
					},
				},
			},
		},

		{
			name: "keyCache must not be present when using Secret",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						Secret:   "my-jwk",
						KeyCache: "1h",
					},
				},
			},
		},
		{
			name: "invalid keyCache time syntax",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://myjwksuri.com",
						KeyCache: "bogus-time-value",
					},
				},
			},
		},
		{
			name: "missing keyCache when using JWKS",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:   "My Product API",
						JwksURI: "https://myjwksuri.com",
					},
				},
			},
		},
		{
			name: "If JwksURI is not set, then none of the SNI fields should be set.",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:      "My Product API",
						Secret:     "my-jwk",
						KeyCache:   "1h",
						SNIName:    "ipd.org",
						SNIEnabled: true,
					},
				},
			},
		},
		{
			name: "SNI server name passed, but SNI not enabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://myjwksuri.com",
						KeyCache: "1h",
						SNIName:  "ipd.org",
					},
				},
			},
		},
		{
			name: "SNI server name passed, SNI enabled, bad SNI server name",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:      "My Product API",
						JwksURI:    "https://myjwksuri.com",
						KeyCache:   "1h",
						SNIEnabled: true,
						SNIName:    "msql://ipd.org",
					},
				},
			},
		},
		{
			name: "SNI enabled, but no JwksURI",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:      "My Product API",
						Token:      "$cookie_auth_token",
						SNIEnabled: true,
					},
				},
			},
		},
		{
			name: "Jwks URI not set, but SNIName is set",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:   "My Product API",
						Token:   "$cookie_auth_token",
						SNIName: "https://idp.com",
					},
				},
			},
		},
		{
			name: "Jwks URI not set, Secret set, but SNIName is set and SNI is enabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:      "My Product API",
						Token:      "$cookie_auth_token",
						Secret:     "my-jwk",
						SNIName:    "https://idp.com",
						SNIEnabled: true,
					},
				},
			},
		},
		{
			name: "Jwks URI not set, SNIName set, but SNI is not enabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:   "My Product API",
						Token:   "$cookie_auth_token",
						Secret:  "my-jwk",
						SNIName: "https://idp.com",
					},
				},
			},
		},
		{
			name: "SSL verification enabled but no trusted cert secret",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:     "My Product API",
						JwksURI:   "https://myjwksuri.com",
						KeyCache:  "1h",
						SSLVerify: true,
					},
				},
			},
		},
		{
			name: "Trusted cert secret provided but SSL verification disabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:             "My Product API",
						JwksURI:           "https://myjwksuri.com",
						KeyCache:          "1h",
						SSLVerify:         false,
						TrustedCertSecret: "my-ca-secret",
					},
				},
			},
		},
		{
			name: "Invalid SSL verify depth",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:             "My Product API",
						JwksURI:           "https://myjwksuri.com",
						KeyCache:          "1h",
						SSLVerify:         true,
						TrustedCertSecret: "my-ca-secret",
						SSLVerifyDepth:    new(0),
					},
				},
			},
		},
		{
			name: "Invalid trusted cert secret name with special characters",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:             "My Product API",
						JwksURI:           "https://myjwksuri.com",
						KeyCache:          "1h",
						SSLVerify:         true,
						TrustedCertSecret: "my-ca-secret.invalid!",
					},
				},
			},
		},
		{
			name: "refreshOnMiss must not be present when using Secret",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						Secret:        "my-jwk",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "refreshOnMiss with missing keyCache",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						JwksURI:       "https://myjwksuri.com",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "refreshOnMiss with zero keyCache (0)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						JwksURI:       "https://myjwksuri.com",
						KeyCache:      "0",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "refreshOnMiss with zero keyCache (0s)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						JwksURI:       "https://myjwksuri.com",
						KeyCache:      "0s",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "refreshOnMiss with zero keyCache (0m)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						JwksURI:       "https://myjwksuri.com",
						KeyCache:      "0m",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "refreshOnMiss with zero keyCache (0ms)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						JwksURI:       "https://myjwksuri.com",
						KeyCache:      "0ms",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "refreshOnMiss with composite zero keyCache (0h 0m 0s)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						JwksURI:       "https://myjwksuri.com",
						KeyCache:      "0h 0m 0s",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "Invalid leeway with negative time",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "-5s",
					},
				},
			},
		},
		{
			name: "Invalid leeway with non-time string",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "invalid",
					},
				},
			},
		},
		{
			name: "Invalid leeway with whitespace between units",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://myjwksuri.com",
						KeyCache: "1h",
						Leeway:   "1m 30s",
					},
				},
			},
		},
		{
			name: "Invalid leeway with directive injection",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "30s; return 200;",
					},
				},
			},
		},
		{
			name: "Invalid leeway with newline",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "30s\n",
					},
				},
			},
		},
		{
			name: "Invalid leeway combining years and milliseconds",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "1y500ms",
					},
				},
			},
		},
		{
			name: "Invalid leeway with milliseconds unit unsupported in seconds mode",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "500ms",
					},
				},
			},
		},
		{
			name: "Invalid leeway with compound milliseconds unit",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "1s500ms",
					},
				},
			},
		},
		{
			name: "Invalid leeway exceeding max length",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "123456789w123456789d123456789h123s",
					},
				},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(tc.policy, PolicyValidationConfig{
				IsPlus: true,
			})
			if err == nil {
				t.Errorf("got no errors on invalid JWTAuth policy spec input")
			}
		})
	}
}

func TestValidatePolicy_IsValidOnJWTPolicy(t *testing.T) {
	t.Parallel()

	tt := []struct {
		name   string
		policy *v1.Policy
	}{
		{
			name: "with Secret and Token",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Token:  "$http_token",
					},
				},
			},
		},
		{
			name: "with Secret and without Token",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-jwk",
					},
				},
			},
		},
		{
			name: "with JWKS and Token",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						KeyCache: "1h",
						JwksURI:  "https://login.mydomain.com/keys",
						Token:    "$http_token",
					},
				},
			},
		},
		{
			name: "with JWKS and without Token",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						KeyCache: "1h",
						JwksURI:  "https://login.mydomain.com/keys",
					},
				},
			},
		},
		{
			name: "with SNI and without SNI server name",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:      "My Product API",
						KeyCache:   "1h",
						JwksURI:    "https://login.mydomain.com/keys",
						SNIEnabled: true,
					},
				},
			},
		},
		{
			name: "with SNI and with SNI server name",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:      "My Product API",
						KeyCache:   "1h",
						JwksURI:    "https://login.mydomain.com/keys",
						SNIEnabled: true,
						SNIName:    "https://example.org",
					},
				},
			},
		},
		{
			name: "with SSL verification and trusted cert secret",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:             "My Product API",
						KeyCache:          "1h",
						JwksURI:           "https://login.mydomain.com/keys",
						SSLVerify:         true,
						TrustedCertSecret: "my-ca-secret",
					},
				},
			},
		},
		{
			name: "with SSL verification and custom verify depth",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:             "My Product API",
						KeyCache:          "1h",
						JwksURI:           "https://login.mydomain.com/keys",
						SSLVerify:         true,
						TrustedCertSecret: "my-ca-secret",
						SSLVerifyDepth:    new(2),
					},
				},
			},
		},
		{
			name: "with SSL verification and SNI",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:             "My Product API",
						KeyCache:          "1h",
						JwksURI:           "https://login.mydomain.com/keys",
						SSLVerify:         true,
						TrustedCertSecret: "my-ca-secret",
						SNIEnabled:        true,
						SNIName:           "login.mydomain.com",
					},
				},
			},
		},
		{
			name: "with JWKS, non-zero keyCache, and refreshOnMiss enabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						KeyCache:      "1h",
						JwksURI:       "https://login.mydomain.com/keys",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "with JWKS, composite non-zero keyCache, and refreshOnMiss enabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						KeyCache:      "0h 30m",
						JwksURI:       "https://login.mydomain.com/keys",
						RefreshOnMiss: true,
					},
				},
			},
		},
		{
			name: "with JWKS, zero keyCache, and refreshOnMiss disabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:         "My Product API",
						KeyCache:      "0s",
						JwksURI:       "https://login.mydomain.com/keys",
						RefreshOnMiss: false,
					},
				},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(tc.policy, PolicyValidationConfig{
				IsPlus: true,
			})
			if err != nil {
				t.Errorf("want no errors, got %+v\n", err)
			}
		})
	}
}

func TestValidatePolicy_RequiresKeyCacheValueForJWTPolicy(t *testing.T) {
	t.Parallel()

	tt := []struct {
		name   string
		policy *v1.Policy
	}{
		{
			name: "keyCache in hours",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://foo.bar/certs",
						KeyCache: "1h",
					},
				},
			},
		},
		{
			name: "keyCache in minutes",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://foo.bar/certs",
						KeyCache: "120m",
					},
				},
			},
		},
		{
			name: "keyCache in seconds",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://foo.bar/certs",
						KeyCache: "60000s",
					},
				},
			},
		},
		{
			name: "keyCache in days",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						JwksURI:  "https://foo.bar/certs",
						KeyCache: "3d",
					},
				},
			},
		},
		{
			name: "with Secret and Leeway",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "30s",
					},
				},
			},
		},
		{
			name: "with JWKS and compound Leeway",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:    "My Product API",
						KeyCache: "1h",
						JwksURI:  "https://login.mydomain.com/keys",
						Leeway:   "1m30s",
					},
				},
			},
		},
		{
			name: "with Secret and bare integer seconds Leeway",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "30",
					},
				},
			},
		},
		{
			name: "with Secret and years/months Leeway",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-secret",
						Leeway: "1y2M",
					},
				},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(tc.policy, PolicyValidationConfig{
				IsPlus: true,
			})
			if err != nil {
				t.Errorf("got error on valid JWT policy: %+v\n", err)
			}
			t.Log(err)
		})
	}
}

func TestValidatePolicy_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		policy *v1.Policy
		cfg    PolicyValidationConfig
		msg    string
	}{
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					AccessControl: &v1.AccessControl{
						Allow: []string{"127.0.0.1"},
					},
				},
			},
			cfg: PolicyValidationConfig{},
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-jwk",
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true},
			msg: "use jwt(plus only) policy",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					OIDC: &v1.OIDC{
						AuthEndpoint:          "https://foo.bar/auth",
						AuthExtraArgs:         []string{"foo=bar"},
						TokenEndpoint:         "https://foo.bar/token",
						JWKSURI:               "https://foo.bar/certs",
						EndSessionEndpoint:    "https://foo.bar/logout",
						PostLogoutRedirectURI: "/_logout",
						RedirectURI:           "/_codexch",
						ClientID:              "random-string",
						ClientSecret:          "random-secret",
						Scope:                 "openid",
						ZoneSyncLeeway:        new(10),
						AccessTokenEnable:     true,
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true, EnableOIDC: true},
			msg: "use OIDC (plus only)",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					WAF: &v1.WAF{
						Enable: true,
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true, EnableAppProtect: true},
			msg: "use WAF(plus only) policy",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					OIDCNative: &v1.OIDCNative{
						Issuer:   "https://accounts.google.com",
						ClientID: "my-client-id",
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true, EnableOIDC: true},
			msg: "use OIDCNative (plus only)",
		},
	}
	for _, test := range tests {
		err := ValidatePolicy(test.policy, test.cfg)
		if err != nil {
			t.Errorf("ValidatePolicy() returned error %v for valid input for the case of %v", err, test.msg)
		}
	}
}

func TestValidatePolicy_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		policy *v1.Policy
		cfg    PolicyValidationConfig
		msg    string
	}{
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{},
			},
			cfg: PolicyValidationConfig{},
			msg: "empty policy spec",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					AccessControl: &v1.AccessControl{
						Allow: []string{"127.0.0.1"},
					},
					RateLimit: &v1.RateLimit{
						Key:      "${uri}",
						ZoneSize: "10M",
						Rate:     "10r/s",
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true},
			msg: "multiple policies in spec",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					RateLimit: &v1.RateLimit{
						Key:      "${uri}",
						ZoneSize: "10M",
						Rate:     "10r/s",
					},
					ConnectionLimit: &v1.ConnectionLimit{
						Connections: 10,
					},
				},
			},
			cfg: PolicyValidationConfig{},
			msg: "connectionLimit and rateLimit in spec",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					JWTAuth: &v1.JWTAuth{
						Realm:  "My Product API",
						Secret: "my-jwk",
					},
				},
			},
			cfg: PolicyValidationConfig{},
			msg: "jwt(plus only) policy on OSS",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					WAF: &v1.WAF{
						Enable: true,
					},
				},
			},
			cfg: PolicyValidationConfig{},
			msg: "WAF(plus only) policy on OSS",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					OIDC: &v1.OIDC{
						AuthEndpoint:          "https://foo.bar/auth",
						TokenEndpoint:         "https://foo.bar/token",
						JWKSURI:               "https://foo.bar/certs",
						RedirectURI:           "/_codexch",
						EndSessionEndpoint:    "https://foo.bar/logout",
						PostLogoutRedirectURI: "/_logout",
						ClientID:              "random-string",
						ClientSecret:          "random-secret",
						Scope:                 "openid",
						AccessTokenEnable:     true,
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true},
			msg: "OIDC policy with enable OIDC flag disabled",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					OIDC: &v1.OIDC{
						AuthEndpoint:          "https://foo.bar/auth",
						TokenEndpoint:         "https://foo.bar/token",
						JWKSURI:               "https://foo.bar/certs",
						RedirectURI:           "/_codexch",
						EndSessionEndpoint:    "https://foo.bar/logout",
						PostLogoutRedirectURI: "/_logout",
						ClientID:              "random-string",
						ClientSecret:          "random-secret",
						Scope:                 "openid",
						AccessTokenEnable:     true,
					},
				},
			},
			cfg: PolicyValidationConfig{EnableOIDC: true},
			msg: "OIDC policy in OSS",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					WAF: &v1.WAF{
						Enable: true,
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true},
			msg: "WAF policy with AP disabled",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					OIDC: &v1.OIDC{
						AuthEndpoint:          "https://foo.bar/auth",
						TokenEndpoint:         "https://foo.bar/token",
						JWKSURI:               "https://foo.bar/certs",
						RedirectURI:           "/_codexch",
						EndSessionEndpoint:    "https://foo.bar/logout",
						PostLogoutRedirectURI: "/_logout",
						ClientID:              "random-string",
						ClientSecret:          "random-secret",
						Scope:                 "openid",
						ZoneSyncLeeway:        new(-1),
						AccessTokenEnable:     false,
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true, EnableOIDC: true},
			msg: "OIDC policy with invalid ZoneSyncLeeway",
		},
		{
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					OIDC: &v1.OIDC{
						AuthEndpoint:          "https://foo.bar/auth",
						AuthExtraArgs:         []string{"foo;bar"},
						TokenEndpoint:         "https://foo.bar/token",
						JWKSURI:               "https://foo.bar/certs",
						RedirectURI:           "/_codexch",
						EndSessionEndpoint:    "https://foo.bar/logout",
						PostLogoutRedirectURI: "/_logout",
						ClientID:              "random-string",
						ClientSecret:          "random-secret",
						Scope:                 "openid",
					},
				},
			},
			cfg: PolicyValidationConfig{IsPlus: true, EnableOIDC: true},
			msg: "OIDC policy with invalid AuthExtraArgs",
		},
	}
	for _, test := range tests {
		err := ValidatePolicy(test.policy, test.cfg)
		if err == nil {
			t.Errorf("ValidatePolicy() returned no error for invalid input")
		}
	}
}

func TestValidatePolicy_PassesOnDirectiveSafePolicyValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		policy *v1.Policy
		cfg    PolicyValidationConfig
	}{
		{
			name: "rate limit key with variables and escaped quotes",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: `tenant-\"gold\"-${request_uri}`,
			}}},
		},
		{
			name: "connection limit key with variables and separators",
			policy: &v1.Policy{Spec: v1.PolicySpec{ConnectionLimit: &v1.ConnectionLimit{
				Connections: 10, Key: "tenant-${http_x_tenant}:${uri}",
			}}},
		},
		{
			name: "rate limit variable condition with quoted regex syntax",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${request_method}",
				Condition: &v1.RateLimitCondition{Variables: &[]v1.VariableCondition{{
					Name: "$request_method", Match: `~^item-[0-9]{2};premium$`,
				}}},
			}}},
		},
		{
			name: "rate limit JWT condition with nested claim",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${jwt_claim_user_details}",
				Condition: &v1.RateLimitCondition{JWT: &v1.JWTCondition{Claim: "user_details.level", Match: "Gold"}},
			}}},
			cfg: PolicyValidationConfig{IsPlus: true},
		},
		{
			name: "cache values with braced and unbraced variables",
			policy: &v1.Policy{Spec: v1.PolicySpec{Cache: &v1.Cache{
				CacheZoneName: "safe", CacheZoneSize: "10m",
				CacheKey: `${scheme}://$proxy_host$request_uri`,
				Conditions: &v1.CacheConditions{
					NoCache: []string{"${cookie_nocache}"},
					Bypass:  []string{"$arg_skip"},
				},
			}}},
		},
		{
			name: "ingress mTLS CRL basename",
			policy: &v1.Policy{Spec: v1.PolicySpec{IngressMTLS: &v1.IngressMTLS{
				ClientCertSecret: "mtls-secret", CrlFileName: "default-mtls-secret-ca.crl",
			}}},
		},
		{
			name: "JWT HTTPS JWKS URI",
			policy: &v1.Policy{Spec: v1.PolicySpec{JWTAuth: &v1.JWTAuth{
				Realm: "My API", JwksURI: "https://idp.example.com/.well-known/jwks.json", KeyCache: "1h",
			}}},
			cfg: PolicyValidationConfig{IsPlus: true},
		},
		{
			name: "API key query variable suffix",
			policy: &v1.Policy{Spec: v1.PolicySpec{APIKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{Query: []string{"api_key2"}}, ClientSecret: "api-key-secret",
			}}},
		},
		{
			name: "WAF syslog destination",
			policy: &v1.Policy{Spec: v1.PolicySpec{WAF: &v1.WAF{
				Enable: true, SecurityLog: &v1.SecurityLog{Enable: true, LogDest: "syslog:server=logs.example.com:514"},
			}}},
			cfg: PolicyValidationConfig{IsPlus: true, EnableAppProtect: true},
		},
		{
			name: "egress mTLS cipher and protocols",
			policy: &v1.Policy{Spec: v1.PolicySpec{EgressMTLS: &v1.EgressMTLS{
				Ciphers: "DEFAULT:@SECLEVEL=2", Protocols: "TLSv1.2 TLSv1.3",
			}}},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidatePolicy(test.policy, test.cfg); err != nil {
				t.Errorf("ValidatePolicy() returned error for safe input: %v", err)
			}
		})
	}
}

func TestValidatePolicy_RejectsDirectiveBreakoutPolicyValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		policy    *v1.Policy
		cfg       PolicyValidationConfig
		fieldPath string
	}{
		{
			name: "rate limit key directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${request_uri}; return 200",
			}}},
			fieldPath: "spec.rateLimit.key",
		},
		{
			name: "connection limit key directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{ConnectionLimit: &v1.ConnectionLimit{
				Connections: 10, Key: "${request_uri};return 200",
			}}},
			fieldPath: "spec.connectionLimit.key",
		},
		{
			name: "rate limit JWT claim directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${request_uri}",
				Condition: &v1.RateLimitCondition{JWT: &v1.JWTCondition{Claim: "user; return 200", Match: "Gold"}},
			}}},
			cfg:       PolicyValidationConfig{IsPlus: true},
			fieldPath: "spec.rateLimit.condition.jwt.claim",
		},
		{
			name: "rate limit JWT match directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${request_uri}",
				Condition: &v1.RateLimitCondition{JWT: &v1.JWTCondition{Claim: "user.level", Match: "Gold;return"}},
			}}},
			cfg:       PolicyValidationConfig{IsPlus: true},
			fieldPath: "spec.rateLimit.condition.jwt.match",
		},
		{
			name: "rate limit condition variable source directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${request_method}",
				Condition: &v1.RateLimitCondition{Variables: &[]v1.VariableCondition{{Name: "$request_method;return", Match: "GET"}}},
			}}},
			fieldPath: "spec.rateLimit.condition.variables[0].name",
		},
		{
			name: "rate limit condition quoted match breakout",
			policy: &v1.Policy{Spec: v1.PolicySpec{RateLimit: &v1.RateLimit{
				Rate: "10r/s", ZoneSize: "10M", Key: "${request_method}",
				Condition: &v1.RateLimitCondition{Variables: &[]v1.VariableCondition{{Name: "$request_method", Match: `"; return 200; #`}}},
			}}},
			fieldPath: "spec.rateLimit.condition.variables[0].match",
		},
		{
			name: "cache key directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{Cache: &v1.Cache{
				CacheZoneName: "unsafe", CacheZoneSize: "10m", CacheKey: "${scheme}; return 200",
			}}},
			fieldPath: "spec.cache.cacheKey",
		},
		{
			name: "cache key invalid braced variable",
			policy: &v1.Policy{Spec: v1.PolicySpec{Cache: &v1.Cache{
				CacheZoneName: "unsafe", CacheZoneSize: "10m", CacheKey: "${request-uri}",
			}}},
			fieldPath: "spec.cache.cacheKey",
		},
		{
			name: "cache no-cache directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{Cache: &v1.Cache{
				CacheZoneName: "unsafe", CacheZoneSize: "10m",
				Conditions: &v1.CacheConditions{NoCache: []string{"$cookie_nocache; return 200"}},
			}}},
			fieldPath: "spec.cache.conditions.noCache[0]",
		},
		{
			name: "cache bypass line breakout",
			policy: &v1.Policy{Spec: v1.PolicySpec{Cache: &v1.Cache{
				CacheZoneName: "unsafe", CacheZoneSize: "10m",
				Conditions: &v1.CacheConditions{Bypass: []string{"$arg_skip\nreturn 200"}},
			}}},
			fieldPath: "spec.cache.conditions.bypass[0]",
		},
		{
			name: "ingress mTLS CRL traversal",
			policy: &v1.Policy{Spec: v1.PolicySpec{IngressMTLS: &v1.IngressMTLS{
				ClientCertSecret: "mtls-secret", CrlFileName: "../../nginx.conf",
			}}},
			fieldPath: "spec.ingressMTLS.crlFileName",
		},
		{
			// NGINX would read ca.crl from the quoted form, while path.Join in
			// addIngressMTLSConfig would look for a file whose name includes the
			// quotes. The mismatch would surface only as a missing file.
			name: "ingress mTLS CRL quoted file name",
			policy: &v1.Policy{Spec: v1.PolicySpec{IngressMTLS: &v1.IngressMTLS{
				ClientCertSecret: "mtls-secret", CrlFileName: `"ca.crl"`,
			}}},
			fieldPath: "spec.ingressMTLS.crlFileName",
		},
		{
			name: "JWT unsupported JWKS scheme",
			policy: &v1.Policy{Spec: v1.PolicySpec{JWTAuth: &v1.JWTAuth{
				Realm: "My API", JwksURI: "ftp://idp.example.com/keys", KeyCache: "1h",
			}}},
			cfg:       PolicyValidationConfig{IsPlus: true},
			fieldPath: "spec.jwt.jwksURI",
		},
		{
			name: "JWT percent-encoded JWKS path directive",
			policy: &v1.Policy{Spec: v1.PolicySpec{JWTAuth: &v1.JWTAuth{
				Realm: "My API", JwksURI: "https://idp.example.com/keys%3Breturn%20200", KeyCache: "1h",
			}}},
			cfg:       PolicyValidationConfig{IsPlus: true},
			fieldPath: "spec.jwt.jwksURI",
		},
		{
			name: "API key query variable breakout",
			policy: &v1.Policy{Spec: v1.PolicySpec{APIKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{Query: []string{"api_key}${http_host}"}}, ClientSecret: "api-key-secret",
			}}},
			fieldPath: "spec.apiKey.suppliedIn.query[0]",
		},
		{
			name: "WAF log destination comment",
			policy: &v1.Policy{Spec: v1.PolicySpec{WAF: &v1.WAF{
				Enable: true, SecurityLog: &v1.SecurityLog{Enable: true, LogDest: "/var/log/app#ignored"},
			}}},
			cfg:       PolicyValidationConfig{IsPlus: true, EnableAppProtect: true},
			fieldPath: "spec.waf.securityLog.logDest",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(test.policy, test.cfg)
			if err == nil {
				t.Fatal("ValidatePolicy() returned no error for malicious input")
			}
			if !strings.Contains(err.Error(), test.fieldPath) {
				t.Errorf("ValidatePolicy() error %q does not identify %s", err, test.fieldPath)
			}
		})
	}
}

func TestValidateAccessControl_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	validInput := []*v1.AccessControl{
		{
			Allow: []string{},
		},
		{
			Allow: []string{"127.0.0.1"},
		},
		{
			Deny: []string{},
		},
		{
			Deny: []string{"127.0.0.1"},
		},
	}

	for _, input := range validInput {
		allErrs := validateAccessControl(input, field.NewPath("accessControl"))
		if len(allErrs) > 0 {
			t.Errorf("validateAccessControl(%+v) returned errors %v for valid input", input, allErrs)
		}
	}
}

func TestValidateAccessControl_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		accessControl *v1.AccessControl
		msg           string
	}{
		{
			accessControl: &v1.AccessControl{
				Allow: nil,
				Deny:  nil,
			},
			msg: "neither allow nor deny is defined",
		},
		{
			accessControl: &v1.AccessControl{
				Allow: []string{},
				Deny:  []string{},
			},
			msg: "both allow and deny are defined",
		},
		{
			accessControl: &v1.AccessControl{
				Allow: []string{"invalid"},
			},
			msg: "invalid allow",
		},
		{
			accessControl: &v1.AccessControl{
				Deny: []string{"invalid"},
			},
			msg: "invalid deny",
		},
	}

	for _, test := range tests {
		allErrs := validateAccessControl(test.accessControl, field.NewPath("accessControl"))
		if len(allErrs) == 0 {
			t.Errorf("validateAccessControl() returned no errors for invalid input for the case of %s", test.msg)
		}
	}
}

func TestValidateRateLimit_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		rateLimit *v1.RateLimit
		isPlus    bool
		msg       string
	}{
		{
			rateLimit: &v1.RateLimit{
				Rate:     "10r/s",
				ZoneSize: "10M",
				Key:      "${request_uri}",
			},
			isPlus: false,
			msg:    "only required fields are set",
		},
		{
			rateLimit: &v1.RateLimit{
				Rate:       "30r/m",
				Key:        "${request_uri}",
				Delay:      new(5),
				NoDelay:    new(false),
				Burst:      new(10),
				ZoneSize:   "10M",
				DryRun:     new(true),
				LogLevel:   "info",
				RejectCode: new(505),
			},
			isPlus: false,
			msg:    "ratelimit all fields set",
		},
		{
			rateLimit: &v1.RateLimit{
				Rate:     "30r/m",
				Key:      "${request_uri}",
				ZoneSize: "10M",
				Condition: &v1.RateLimitCondition{
					JWT: &v1.JWTCondition{
						Claim: "sub",
						Match: "Gold",
					},
					Default: false,
				},
			},
			isPlus: true,
			msg:    "ratelimit JWT Condition",
		},
	}

	for _, test := range tests {
		allErrs := validateRateLimit(test.rateLimit, field.NewPath("rateLimit"), test.isPlus)
		if len(allErrs) > 0 {
			t.Errorf("validateRateLimit() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func createInvalidRateLimit(f func(r *v1.RateLimit)) *v1.RateLimit {
	validRateLimit := &v1.RateLimit{
		Rate:     "10r/s",
		ZoneSize: "10M",
		Key:      "${request_uri}",
	}
	f(validRateLimit)
	return validRateLimit
}

func TestValidateRateLimit_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		rateLimit *v1.RateLimit
		isPlus    bool
		msg       string
	}{
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.Rate = "0r/s"
			}),
			isPlus: false,
			msg:    "invalid rateLimit rate",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.Key = "${fail}"
			}),
			isPlus: false,
			msg:    "invalid rateLimit key variable use",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.Delay = new(0)
			}),
			isPlus: false,
			msg:    "invalid rateLimit delay",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.Burst = new(0)
			}),
			isPlus: false,
			msg:    "invalid rateLimit burst",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.ZoneSize = "31k"
			}),
			isPlus: false,
			msg:    "invalid rateLimit zoneSize",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.RejectCode = new(600)
			}),
			isPlus: false,
			msg:    "invalid rateLimit rejectCode",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.LogLevel = "invalid"
			}),
			isPlus: false,
			msg:    "invalid rateLimit logLevel",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.Condition = &v1.RateLimitCondition{
					JWT: &v1.JWTCondition{
						Claim: "sub",
						Match: "Gold",
					},
				}
			}),
			isPlus: false,
			msg:    "must be plus",
		},
		{
			rateLimit: createInvalidRateLimit(func(r *v1.RateLimit) {
				r.Condition = &v1.RateLimitCondition{
					Default: false,
				}
			}),
			isPlus: true,
			msg:    "missing JWTCondition",
		},
	}

	for _, test := range tests {
		allErrs := validateRateLimit(test.rateLimit, field.NewPath("rateLimit"), test.isPlus)
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimit() returned no errors for invalid input for the case of %v", test.msg)
		}
	}
}

func TestValidateRateLimitKey(t *testing.T) {
	t.Parallel()

	for varName := range rateLimitKeyVariables {
		keyToTest := "${" + varName + "}"
		testMsg := "validating key: " + keyToTest

		t.Run(testMsg, func(t *testing.T) {
			t.Parallel()
			allErrs := validateRateLimitKey(keyToTest, field.NewPath("key"), false)
			if len(allErrs) > 0 {
				t.Errorf("validateRateLimitKey returned error for valid key %q, error %v", keyToTest, allErrs)
			}
		})
	}

	t.Run("invalid unknown key", func(t *testing.T) {
		t.Parallel()
		invalidKey := "${not_a_valid_key}"
		allErrs := validateRateLimitKey(invalidKey, field.NewPath("key"), false)
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimitKey returned no errors for an unknown key %q", invalidKey)
		}
	})

	t.Run("empty key", func(t *testing.T) {
		t.Parallel()
		emptyKey := ""
		allErrs := validateRateLimitKey(emptyKey, field.NewPath("key"), false)
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimitKey %q returned no errors for an empty key", emptyKey)
		}
	})

	t.Run("non-ASCII whitespace directive injection", func(t *testing.T) {
		t.Parallel()
		// U+00A0 is not an NGINX token separator, so the single quote after it is
		// mid-token and inert; NGINX ends the directive at the first ';' and parses
		// the embedded zone/log_format directives. The scanner must treat only
		// NGINX's ASCII whitespace as separators and reject this.
		payload := "${remote_addr}\u00a0' zone=x:10m rate=1r/s;log_format x x;#'"
		allErrs := validateRateLimitKey(payload, field.NewPath("key"), false)
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimitKey returned no errors for injection payload %q", payload)
		}
	})
}

func TestValidateJWT_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		jwt *v1.JWTAuth
		msg string
	}{
		{
			jwt: &v1.JWTAuth{
				Realm:  "My Product API",
				Secret: "my-jwk",
			},
			msg: "basic",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:  "My Product API",
				Secret: "my-jwk",
				Token:  "$cookie_auth_token",
			},
			msg: "jwt with token",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:    "My Product API",
				Token:    "$cookie_auth_token",
				JwksURI:  "https://idp.com/token",
				KeyCache: "1h",
			},
			msg: "jwt with jwksURI",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:      "My Product API",
				Token:      "$cookie_auth_token",
				JwksURI:    "https://idp.com/token",
				KeyCache:   "1h",
				SNIEnabled: true,
				SNIName:    "https://ipd.com:9999",
			},
			msg: "SNI enabled and valid SNI server name",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:      "My Product API",
				Token:      "$cookie_auth_token",
				JwksURI:    "https://idp.com/token",
				KeyCache:   "1h",
				SNIEnabled: true,
			},
			msg: "SNI enabled and no server name passed",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:         "My Product API",
				JwksURI:       "https://idp.com/token",
				KeyCache:      "1h",
				RefreshOnMiss: true,
			},
			msg: "refreshOnMiss enabled with non-zero keyCache",
		},
	}
	for _, test := range tests {
		allErrs := validateJWT(test.jwt, field.NewPath("jwt"))
		if len(allErrs) != 0 {
			t.Errorf("validateJWT() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func TestValidateJWT_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		msg string
		jwt *v1.JWTAuth
	}{
		{
			jwt: &v1.JWTAuth{
				Realm: "My Product API",
			},
			msg: "missing secret and jwksURI",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:   "My Product API",
				Secret:  "my-jwk",
				JwksURI: "https://idp.com/token",
			},
			msg: "both secret and jwksURI present",
		},
		{
			jwt: &v1.JWTAuth{
				Secret: "my-jwk",
			},
			msg: "missing realm",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:  "My Product API",
				Secret: "my-jwk",
				Token:  "$uri",
			},
			msg: "invalid variable use in token",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:  "My Product API",
				Secret: "my-\"jwk",
			},
			msg: "invalid secret name",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:  "My \"Product API",
				Secret: "my-jwk",
			},
			msg: "invalid realm due to escaped string",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:  "My Product ${api}",
				Secret: "my-jwk",
			},
			msg: "invalid variable use in realm with curly braces",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:  "My Product $api",
				Secret: "my-jwk",
			},
			msg: "invalid variable use in realm without curly braces",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:    "My Product api",
				Secret:   "my-jwk",
				KeyCache: "1h",
			},
			msg: "using KeyCache with Secret",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:    "My Product api",
				JwksURI:  "https://idp.com/token",
				KeyCache: "1k",
			},
			msg: "invalid suffix for KeyCache",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:    "My Product api",
				JwksURI:  "https://idp.com/token",
				KeyCache: "oneM",
			},
			msg: "invalid unit for KeyCache",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:    "My Product api",
				JwksURI:  "myidp",
				KeyCache: "1h",
			},
			msg: "invalid JwksURI",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:      "My Product api",
				JwksURI:    "https://idp.com/token",
				KeyCache:   "1h",
				SNIEnabled: true,
				SNIName:    "msql://not-\\\\a-valid-sni",
			},
			msg: "invalid SNI server name",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:      "My Product api",
				JwksURI:    "https://idp.com/token",
				KeyCache:   "1h",
				SNIEnabled: false,
				SNIName:    "https://idp.com",
			},
			msg: "SNI server name passed, SNI not enabled",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:    "My Product api",
				JwksURI:  "https://idp.com/token",
				KeyCache: "1h",
				SNIName:  "https://idp.com",
			},
			msg: "SNI server name passed, SNI not passed",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:         "My Product api",
				Secret:        "my-jwk",
				RefreshOnMiss: true,
			},
			msg: "using refreshOnMiss with Secret",
		},
		{
			jwt: &v1.JWTAuth{
				Realm:         "My Product api",
				JwksURI:       "https://idp.com/token",
				KeyCache:      "0s",
				RefreshOnMiss: true,
			},
			msg: "using refreshOnMiss with zero keyCache",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.msg, func(t *testing.T) {
			t.Parallel()
			allErrs := validateJWT(test.jwt, field.NewPath("jwt"))
			if len(allErrs) == 0 {
				t.Errorf("validateJWT() returned no errors for invalid input for the case of %v", test.msg)
			}
		})
	}
}

func TestValidateIPorCIDR_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	validInput := []string{
		"192.168.1.1",
		"192.168.1.0/24",
		"2001:0db8::1",
		"2001:0db8::/32",
	}

	for _, input := range validInput {
		allErrs := validateIPorCIDR(input, field.NewPath("ipOrCIDR"))
		if len(allErrs) > 0 {
			t.Errorf("validateIPorCIDR(%q) returned errors %v for valid input", input, allErrs)
		}
	}
}

func TestValidateIPorCIDR_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{
		"localhost",
		"192.168.1.0/",
		"2001:0db8:::1",
		"2001:0db8::/",
	}

	for _, input := range invalidInput {
		allErrs := validateIPorCIDR(input, field.NewPath("ipOrCIDR"))
		if len(allErrs) == 0 {
			t.Errorf("validateIPorCIDR(%q) returned no errors for invalid input", input)
		}
	}
}

func TestValidateRate_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []string{
		"10r/s",
		"100r/m",
		"1r/s",
	}

	for _, input := range validInput {
		allErrs := validateRate(input, field.NewPath("rate"))
		if len(allErrs) > 0 {
			t.Errorf("validateRate(%q) returned errors %v for valid input", input, allErrs)
		}
	}
}

func TestValidateRate_ErrorsOnInvalidInput(t *testing.T) {
	t.Parallel()
	invalidInput := []string{
		"10s",
		"10r/",
		"10r/ms",
		"0r/s",
	}

	for _, input := range invalidInput {
		allErrs := validateRate(input, field.NewPath("rate"))
		if len(allErrs) == 0 {
			t.Errorf("validateRate(%q) returned no errors for invalid input", input)
		}
	}
}

func TestValidatePositiveInt_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []int{1, 2}

	for _, input := range validInput {
		allErrs := validatePositiveInt(input, field.NewPath("int"))
		if len(allErrs) > 0 {
			t.Errorf("validatePositiveInt(%d) returned errors %v for valid input", input, allErrs)
		}
	}
}

func TestValidatePositiveInt_ErrorsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []int{-1, 0}

	for _, input := range invalidInput {
		allErrs := validatePositiveInt(input, field.NewPath("int"))
		if len(allErrs) == 0 {
			t.Errorf("validatePositiveInt(%d) returned no errors for invalid input", input)
		}
	}
}

func TestValidateRateLimitZoneSize_ErrorsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{"", "31", "31k", "0", "0M"}

	for _, test := range invalidInput {
		allErrs := validateRateLimitZoneSize(test, field.NewPath("size"))
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimitZoneSize(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateRateLimitZoneSize_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []string{"32", "32k", "32K", "10m"}

	for _, test := range validInput {
		allErrs := validateRateLimitZoneSize(test, field.NewPath("size"))
		if len(allErrs) != 0 {
			t.Errorf("validateRateLimitZoneSize(%q) returned an error for valid input", test)
		}
	}
}

func TestValidateRateLimitZoneSize_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{"", "31", "31k", "0", "0M"}

	for _, test := range invalidInput {
		allErrs := validateRateLimitZoneSize(test, field.NewPath("size"))
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimitZoneSize(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateRateLimitLogLevel_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []string{"error", "info", "warn", "notice"}

	for _, test := range validInput {
		allErrs := validateRateLimitLogLevel(test, field.NewPath("logLevel"))
		if len(allErrs) != 0 {
			t.Errorf("validateRateLimitLogLevel(%q) returned an error for valid input", test)
		}
	}
}

func TestValidateRateLimitLogLevel_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{"warn ", "info error", ""}

	for _, test := range invalidInput {
		allErrs := validateRateLimitLogLevel(test, field.NewPath("logLevel"))
		if len(allErrs) == 0 {
			t.Errorf("validateRateLimitLogLevel(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateConnectionLimit_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cl       v1.ConnectionLimit
		pageSize int
	}{
		{name: "connections only", cl: v1.ConnectionLimit{Connections: 10}},
		{name: "minimum connections", cl: v1.ConnectionLimit{Connections: 1}},
		{name: "maximum connections", cl: v1.ConnectionLimit{Connections: 65535}},
		{name: "all fields", cl: v1.ConnectionLimit{
			Connections: 10, Key: "total", ZoneSize: "1m", RejectCode: new(429), LogLevel: "warn", DryRun: true, Scale: true,
		}},
		{name: "key binary_remote_addr", cl: v1.ConnectionLimit{Connections: 10, Key: "${binary_remote_addr}"}},
		{name: "key request_uri", cl: v1.ConnectionLimit{Connections: 10, Key: "${request_uri}"}},
		{name: "key uri", cl: v1.ConnectionLimit{Connections: 10, Key: "${uri}"}},
		{name: "key args", cl: v1.ConnectionLimit{Connections: 10, Key: "${args}"}},
		{name: "key request_method", cl: v1.ConnectionLimit{Connections: 10, Key: "${request_method}"}},
		{name: "key argument", cl: v1.ConnectionLimit{Connections: 10, Key: "${arg_user}"}},
		{name: "key header", cl: v1.ConnectionLimit{Connections: 10, Key: "${http_x_api_key}"}},
		{name: "key cookie", cl: v1.ConnectionLimit{Connections: 10, Key: "${cookie_session}"}},
		{name: "key adjacent variables", cl: v1.ConnectionLimit{Connections: 10, Key: "${binary_remote_addr}:${uri}"}},
		{name: "key text and variable", cl: v1.ConnectionLimit{Connections: 10, Key: "tenant-${http_x_tenant}"}},
		{name: "key at the maximum length", cl: v1.ConnectionLimit{Connections: 10, Key: strings.Repeat("a", 255)}},
		{name: "zone size in bytes at the minimum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "32768"}},
		{name: "zone size in k at the minimum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "32k"}},
		{name: "zone size in K", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "32K"}},
		{name: "zone size in m", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "1m"}},
		{name: "zone size in M", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "10M"}},
		{name: "zone size at the byte maximum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "9223372036854775807"}},
		{name: "zone size at the m maximum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "8796093022207m"}},
		{name: "zone size minimum with 16 KiB pages", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "128k"}, pageSize: 16384},
		{name: "zone size minimum with 64 KiB pages", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "512k"}, pageSize: 65536},
		{name: "reject code minimum", cl: v1.ConnectionLimit{Connections: 10, RejectCode: new(400)}},
		{name: "reject code maximum", cl: v1.ConnectionLimit{Connections: 10, RejectCode: new(599)}},
		{name: "log level info", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "info"}},
		{name: "log level notice", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "notice"}},
		{name: "log level warn", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "warn"}},
		{name: "log level error", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "error"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			pageSize := test.pageSize
			if pageSize == 0 {
				pageSize = 4096
			}
			policy := &v1.Policy{Spec: v1.PolicySpec{ConnectionLimit: &test.cl}}
			if err := ValidatePolicy(policy, PolicyValidationConfig{PageSize: pageSize}); err != nil {
				t.Errorf("ValidatePolicy() returned error for valid input: %v", err)
			}
		})
	}
}

func TestValidateConnectionLimit_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cl       v1.ConnectionLimit
		pageSize int
		field    string
	}{
		{name: "zero connections", cl: v1.ConnectionLimit{Connections: 0}, field: "connections"},
		{name: "negative connections", cl: v1.ConnectionLimit{Connections: -1}, field: "connections"},
		{name: "too many connections", cl: v1.ConnectionLimit{Connections: 65536}, field: "connections"},
		{name: "key with a space", cl: v1.ConnectionLimit{Connections: 10, Key: "total x"}, field: "key"},
		{name: "key with a tab", cl: v1.ConnectionLimit{Connections: 10, Key: "total\tx"}, field: "key"},
		{name: "key with a line feed", cl: v1.ConnectionLimit{Connections: 10, Key: "total\nx"}, field: "key"},
		{name: "key with double quotes", cl: v1.ConnectionLimit{Connections: 10, Key: `"total"`}, field: "key"},
		{name: "key with single quotes", cl: v1.ConnectionLimit{Connections: 10, Key: `'total'`}, field: "key"},
		{name: "key with a backslash", cl: v1.ConnectionLimit{Connections: 10, Key: `a\b`}, field: "key"},
		{name: "key with a hash", cl: v1.ConnectionLimit{Connections: 10, Key: "a#b"}, field: "key"},
		{name: "key with a semicolon", cl: v1.ConnectionLimit{Connections: 10, Key: "a;b"}, field: "key"},
		{name: "key with a backtick", cl: v1.ConnectionLimit{Connections: 10, Key: "a`b"}, field: "key"},
		{name: "key with braces", cl: v1.ConnectionLimit{Connections: 10, Key: "{a}"}, field: "key"},
		{name: "key with a closing brace", cl: v1.ConnectionLimit{Connections: 10, Key: "a}"}, field: "key"},
		{name: "key with a bare dollar", cl: v1.ConnectionLimit{Connections: 10, Key: "$"}, field: "key"},
		{name: "key ending with a dollar", cl: v1.ConnectionLimit{Connections: 10, Key: "a$"}, field: "key"},
		{name: "key with an unbraced variable", cl: v1.ConnectionLimit{Connections: 10, Key: "$uri"}, field: "key"},
		{name: "key with an empty variable", cl: v1.ConnectionLimit{Connections: 10, Key: "${}"}, field: "key"},
		{name: "key with a variable starting with a digit", cl: v1.ConnectionLimit{Connections: 10, Key: "${1a}"}, field: "key"},
		{name: "key with host", cl: v1.ConnectionLimit{Connections: 10, Key: "${host}"}, field: "key"},
		{name: "key with remote_addr", cl: v1.ConnectionLimit{Connections: 10, Key: "${remote_addr}"}, field: "key"},
		{name: "key with a response header", cl: v1.ConnectionLimit{Connections: 10, Key: "${sent_http_x}"}, field: "key"},
		{name: "key with an empty header name", cl: v1.ConnectionLimit{Connections: 10, Key: "${http_}"}, field: "key"},
		{name: "key over the maximum length", cl: v1.ConnectionLimit{Connections: 10, Key: strings.Repeat("a", 256)}, field: "key"},
		{name: "key over the maximum length in bytes", cl: v1.ConnectionLimit{Connections: 10, Key: strings.Repeat("é", 128)}, field: "key"},
		{name: "zone size in bytes below the minimum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "32767"}, field: "zoneSize"},
		{name: "zone size in k below the minimum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "31k"}, field: "zoneSize"},
		{name: "zone size below the minimum with 16 KiB pages", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "127k"}, pageSize: 16384, field: "zoneSize"},
		{name: "zone size below the minimum with 64 KiB pages", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "511k"}, pageSize: 65536, field: "zoneSize"},
		{name: "zone size in bytes above the maximum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "9223372036854775808"}, field: "zoneSize"},
		{name: "zone size in k above the maximum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "9007199254740992k"}, field: "zoneSize"},
		{name: "zone size in m above the maximum", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "8796093022208m"}, field: "zoneSize"},
		{name: "zone size in g", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "1g"}, field: "zoneSize"},
		{name: "zone size with an inner space", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "10 m"}, field: "zoneSize"},
		{name: "zone size with a leading space", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: " 10m"}, field: "zoneSize"},
		{name: "zone size with a two-letter unit", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "10mb"}, field: "zoneSize"},
		{name: "negative zone size", cl: v1.ConnectionLimit{Connections: 10, ZoneSize: "-1"}, field: "zoneSize"},
		{name: "reject code below the range", cl: v1.ConnectionLimit{Connections: 10, RejectCode: new(399)}, field: "rejectCode"},
		{name: "reject code above the range", cl: v1.ConnectionLimit{Connections: 10, RejectCode: new(600)}, field: "rejectCode"},
		{name: "log level debug", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "debug"}, field: "logLevel"},
		{name: "log level in upper case", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "ERROR"}, field: "logLevel"},
		{name: "log level warning", cl: v1.ConnectionLimit{Connections: 10, LogLevel: "warning"}, field: "logLevel"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			pageSize := test.pageSize
			if pageSize == 0 {
				pageSize = 4096
			}
			policy := &v1.Policy{Spec: v1.PolicySpec{ConnectionLimit: &test.cl}}
			err := ValidatePolicy(policy, PolicyValidationConfig{PageSize: pageSize})
			if err == nil {
				t.Fatal("ValidatePolicy() returned no error for invalid input")
			}
			if want := "spec.connectionLimit." + test.field; !strings.Contains(err.Error(), want) {
				t.Errorf("ValidatePolicy() error %q does not identify %s", err, want)
			}
		})
	}
}

func TestValidateJWTToken_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	validTests := []struct {
		token string
		msg   string
	}{
		{
			token: "",
			msg:   "no token set",
		},
		{
			token: "$http_token",
			msg:   "http special variable usage",
		},
		{
			token: "$arg_token",
			msg:   "arg special variable usage",
		},
		{
			token: "$cookie_token",
			msg:   "cookie special variable usage",
		},
	}
	for _, test := range validTests {
		allErrs := validateJWTToken(test.token, field.NewPath("token"))
		if len(allErrs) != 0 {
			t.Errorf("validateJWTToken(%v) returned an error for valid input for the case of %v", test.token, test.msg)
		}
	}
}

func TestValidateJWTToken_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	invalidTests := []struct {
		token string
		msg   string
	}{
		{
			token: "http_token",
			msg:   "missing $ prefix",
		},
		{
			token: "${http_token}",
			msg:   "usage of $ and curly braces",
		},
		{
			token: "$http_token$http_token",
			msg:   "multi variable usage",
		},
		{
			token: "something$http_token",
			msg:   "non variable usage",
		},
		{
			token: "$uri",
			msg:   "non special variable usage",
		},
	}
	for _, test := range invalidTests {
		allErrs := validateJWTToken(test.token, field.NewPath("token"))
		if len(allErrs) == 0 {
			t.Errorf("validateJWTToken(%v) didn't return error for invalid input for the case of %v", test.token, test.msg)
		}
	}
}

func TestValidateIngressMTLS_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ing *v1.IngressMTLS
		msg string
	}{
		{
			ing: &v1.IngressMTLS{
				ClientCertSecret: "mtls-secret",
			},
			msg: "default",
		},
		{
			ing: &v1.IngressMTLS{
				ClientCertSecret: "mtls-secret",
				VerifyClient:     "on",
				VerifyDepth:      new(1),
			},
			msg: "all parameters with default value",
		},
		{
			ing: &v1.IngressMTLS{
				ClientCertSecret: "ingress-mtls-secret",
				VerifyClient:     "optional",
				VerifyDepth:      new(2),
			},
			msg: "optional parameters",
		},
	}
	for _, test := range tests {
		allErrs := validateIngressMTLS(test.ing, field.NewPath("ingressMTLS"))
		if len(allErrs) != 0 {
			t.Errorf("validateIngressMTLS() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func TestValidateIngressMTLS_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ing *v1.IngressMTLS
		msg string
	}{
		{
			ing: &v1.IngressMTLS{
				VerifyClient: "on",
			},
			msg: "no secret",
		},
		{
			ing: &v1.IngressMTLS{
				ClientCertSecret: "-foo-",
			},
			msg: "invalid secret name",
		},
		{
			ing: &v1.IngressMTLS{
				ClientCertSecret: "mtls-secret",
				VerifyClient:     "foo",
			},
			msg: "invalid verify client",
		},
		{
			ing: &v1.IngressMTLS{
				ClientCertSecret: "ingress-mtls-secret",
				VerifyClient:     "on",
				VerifyDepth:      new(-1),
			},
			msg: "invalid depth",
		},
	}
	for _, test := range tests {
		allErrs := validateIngressMTLS(test.ing, field.NewPath("ingressMTLS"))
		if len(allErrs) == 0 {
			t.Errorf("validateIngressMTLS() returned no errors for invalid input for the case of %v", test.msg)
		}
	}
}

func TestValidateIngressMTLSVerifyClient_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	validInput := []string{"on", "off", "optional", "optional_no_ca"}

	for _, test := range validInput {
		allErrs := validateIngressMTLSVerifyClient(test, field.NewPath("verifyClient"))
		if len(allErrs) != 0 {
			t.Errorf("validateIngressMTLSVerifyClient(%q) returned errors %v for valid input", allErrs, test)
		}
	}
}

func TestValidateIngressMTLSVerifyClient_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	invalidInput := []string{"true", "false"}

	for _, test := range invalidInput {
		allErrs := validateIngressMTLSVerifyClient(test, field.NewPath("verifyClient"))
		if len(allErrs) == 0 {
			t.Errorf("validateIngressMTLSVerifyClient(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateEgressMTLS_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		eg  *v1.EgressMTLS
		msg string
	}{
		{
			eg: &v1.EgressMTLS{
				TLSSecret: "mtls-secret",
			},
			msg: "tls secret",
		},
		{
			eg: &v1.EgressMTLS{
				TrustedCertSecret: "tls-secret",
				VerifyServer:      true,
				VerifyDepth:       new(2),
				ServerName:        false,
			},
			msg: "verify server set to true",
		},
		{
			eg: &v1.EgressMTLS{
				VerifyServer: false,
			},
			msg: "verify server set to false",
		},
		{
			eg: &v1.EgressMTLS{
				SSLName: "foo.com",
			},
			msg: "ssl name",
		},
		{
			eg: &v1.EgressMTLS{
				Ciphers: "HIGH:!aNULL:!MD5",
			},
			msg: "valid ciphers",
		},
		{
			eg: &v1.EgressMTLS{
				Protocols: "TLSv1.2 TLSv1.3",
			},
			msg: "valid protocols",
		},
		{
			eg: &v1.EgressMTLS{
				Ciphers:   "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
				Protocols: "TLSv1.3",
			},
			msg: "valid ciphers and protocols together",
		},
	}
	for _, test := range tests {
		allErrs := validateEgressMTLS(test.eg, field.NewPath("egressMTLS"))
		if len(allErrs) != 0 {
			t.Errorf("validateEgressMTLS() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func TestValidateEgressMTLS_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		eg  *v1.EgressMTLS
		msg string
	}{
		{
			eg: &v1.EgressMTLS{
				VerifyServer: true,
			},
			msg: "verify server set to true",
		},
		{
			eg: &v1.EgressMTLS{
				TrustedCertSecret: "-foo-",
			},
			msg: "invalid secret name",
		},
		{
			eg: &v1.EgressMTLS{
				TrustedCertSecret: "ingress-mtls-secret",
				VerifyServer:      true,
				VerifyDepth:       new(-1),
			},
			msg: "invalid depth",
		},
		{
			eg: &v1.EgressMTLS{
				SSLName: "foo.com;",
			},
			msg: "invalid name",
		},
		{
			eg: &v1.EgressMTLS{
				Ciphers: "HIGH; return 500;",
			},
			msg: "ciphers with semicolon injection",
		},
		{
			eg: &v1.EgressMTLS{
				Ciphers: "HIGH\"\nproxy_pass http://evil;",
			},
			msg: "ciphers with quote and newline injection",
		},
		{
			eg: &v1.EgressMTLS{
				Protocols: "TLSv1.2\nproxy_pass http://evil;",
			},
			msg: "protocols with newline injection",
		},
		{
			eg: &v1.EgressMTLS{
				Protocols: "TLSv1.2; access_log /tmp/evil;",
			},
			msg: "protocols with semicolon injection",
		},
	}

	for _, test := range tests {
		allErrs := validateEgressMTLS(test.eg, field.NewPath("egressMTLS"))
		if len(allErrs) == 0 {
			t.Errorf("validateEgressMTLS() returned no errors for invalid input for the case of %v", test.msg)
		}
	}
}

func TestValidateOIDC_PassesOnValidOIDC(t *testing.T) {
	t.Parallel()
	tests := []struct {
		oidc *v1.OIDC
		msg  string
	}{
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://accounts.google.com/o/oauth2/v2/auth",
				AuthExtraArgs:         []string{"foo=bar", "baz=zot"},
				TokenEndpoint:         "https://oauth2.googleapis.com/token",
				JWKSURI:               "https://www.googleapis.com/oauth2/v3/certs",
				EndSessionEndpoint:    "https://oauth2.googleapis.com/revoke",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "random-string",
				ClientSecret:          "random-secret",
				Scope:                 "openid",
				RedirectURI:           "/foo",
				ZoneSyncLeeway:        new(20),
				AccessTokenEnable:     true,
			},
			msg: "verify full oidc",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				TokenEndpoint:         "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/token",
				JWKSURI:               "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/keys",
				EndSessionEndpoint:    "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "ff",
				ClientSecret:          "ff",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			msg: "verify azure endpoint",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://keycloak.default.svc.cluster.local:8080/realms/master/protocol/openid-connect/auth",
				AuthExtraArgs:         []string{"kc_idp_hint=foo"},
				TokenEndpoint:         "http://keycloak.default.svc.cluster.local:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://keycloak.default.svc.cluster.local:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://keycloak.default.svc.cluster.local:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "bar",
				ClientSecret:          "foo",
				Scope:                 "openid",
				AccessTokenEnable:     true,
			},
			msg: "domain with port number",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "client",
				ClientSecret:          "secret",
				Scope:                 "openid",
				AccessTokenEnable:     true,
			},
			msg: "ip address",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "client",
				ClientSecret:          "secret",
				Scope:                 "openid+offline_access",
				AccessTokenEnable:     true,
			},
			msg: "offline access scope",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:       "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:      "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:            "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint: "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				RedirectURI:        "/_codexch",
				ClientID:           "client",
				ClientSecret:       "secret",
				Scope:              "openid",
				AccessTokenEnable:  true,
			},
			msg: "no post logout redirect URI",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:      "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:     "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:           "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				RedirectURI:       "/_codexch",
				ClientID:          "client",
				ClientSecret:      "secret",
				Scope:             "openid",
				AccessTokenEnable: true,
			},
			msg: "no end-session endpoint or post logout redirect URI",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:       "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:      "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:            "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint: "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				RedirectURI:        "/_codexch",
				ClientID:           "client",
				ClientSecret:       "secret",
				Scope:              "openid",
				AccessTokenEnable:  true,
			},
			msg: "no post logout redirect URI",
		},
	}

	for _, test := range tests {
		allErrs := validateOIDC(test.oidc, field.NewPath("oidc"))
		if len(allErrs) != 0 {
			t.Errorf("validateOIDC() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func TestValidateOIDC_FailsOnInvalidOIDC(t *testing.T) {
	t.Parallel()
	tests := []struct {
		oidc      *v1.OIDC
		fieldPath string
		msg       string
	}{
		{
			oidc: &v1.OIDC{
				RedirectURI: "/foo",
			},
			fieldPath: "oidc.authEndpoint",
			msg:       "missing required field auth",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "client",
				ClientSecret:          "secret",
				Scope:                 "bogus",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.scope",
			msg:       "missing openid in scope",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "client",
				ClientSecret:          "secret",
				Scope:                 "openid+bogus\x7f",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.scope",
			msg:       "invalid unicode in scope",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				JWKSURI:               "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/keys",
				EndSessionEndpoint:    "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/logout",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "ff",
				ClientSecret:          "ff",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.tokenEndpoint",
			msg:       "missing required field token",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				TokenEndpoint:         "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/token",
				EndSessionEndpoint:    "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/logout",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "ff",
				ClientSecret:          "ff",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.jwksURI",
			msg:       "missing required field jwk",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				TokenEndpoint:         "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/token",
				JWKSURI:               "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/keys",
				EndSessionEndpoint:    "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/logout",
				PostLogoutRedirectURI: "/_logout",
				ClientSecret:          "ff",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.clientID",
			msg:       "missing required field clientid",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				TokenEndpoint:         "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/token",
				JWKSURI:               "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/keys",
				EndSessionEndpoint:    "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/logout",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "ff",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.clientSecret",
			msg:       "missing required field client secret",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				TokenEndpoint:         "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/token",
				JWKSURI:               "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/keys",
				PostLogoutRedirectURI: "/_logout",
				ClientID:              "ff",
				ClientSecret:          "ff",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.postLogoutRedirectURI",
			msg:       "missing required field end session endpoint when post logout redirect URI is set",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/authorize",
				TokenEndpoint:         "https://login.microsoftonline.com/dd-fff-eee-1234-9be/oauth2/v2.0/token",
				JWKSURI:               "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/keys",
				EndSessionEndpoint:    "https://login.microsoftonline.com/dd-fff-eee-1234-9be/discovery/v2.0/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "ff",
				ClientSecret:          "-ff-",
				Scope:                 "openid+profile",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.clientSecret",
			msg:       "invalid secret name",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://foo.\bar.com",
				TokenEndpoint:         "http://keycloak.default/",
				JWKSURI:               "http://keycloak.default/",
				EndSessionEndpoint:    "http://keycloak.default/",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "bar",
				ClientSecret:          "foo",
				Scope:                 "openid",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.authEndpoint",
			msg:       "invalid URL",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "http://foo.bar",
				RedirectURI:           "/_codexch",
				ClientID:              "bar",
				ClientSecret:          "foo",
				Scope:                 "openid",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.postLogoutRedirectURI",
			msg:       "invalid logout redirect URL",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "$foo$bar",
				ClientSecret:          "secret",
				Scope:                 "openid",
				AccessTokenEnable:     true,
			},
			fieldPath: "oidc.clientID",
			msg:       "invalid chars in clientID",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				AuthExtraArgs:         []string{"foo;bar"},
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch",
				ClientID:              "foobar",
				ClientSecret:          "secret",
				Scope:                 "openid",
			},
			fieldPath: "oidc.authExtraArgs",
			msg:       "invalid chars in authExtraArgs",
		},
		{
			oidc: &v1.OIDC{
				AuthEndpoint:          "http://127.0.0.1:8080/realms/master/protocol/openid-connect/auth",
				TokenEndpoint:         "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token",
				JWKSURI:               "http://127.0.0.1:8080/realms/master/protocol/openid-connect/certs",
				EndSessionEndpoint:    "http://127.0.0.1:8080/realms/master/protocol/openid-connect/logout",
				PostLogoutRedirectURI: "/_logout",
				RedirectURI:           "/_codexch", ClientID: "foobar",
				ClientSecret:      "secret",
				Scope:             "openid",
				ZoneSyncLeeway:    new(-1),
				AccessTokenEnable: true,
			},
			fieldPath: "oidc.zoneSyncLeeway",
			msg:       "invalid zoneSyncLeeway value",
		},
	}

	for _, test := range tests {
		t.Run(test.msg, func(t *testing.T) {
			t.Parallel()
			allErrs := validateOIDC(test.oidc, field.NewPath("oidc"))
			if len(allErrs) == 0 {
				t.Errorf("validateOIDC() returned no errors for invalid input for the case of %v", test.msg)
			} else if allErrs[0].Field != test.fieldPath {
				t.Errorf("validateOIDC() returned error on wrong field for the case of %v, want %v, got %v", test.msg, test.fieldPath, allErrs[0].Field)
			}
			t.Log(allErrs)
		})
	}
}

func TestValidateAPIKeyPolicy_PassOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		apiKey *v1.APIKey
		msg    string
	}{
		{
			apiKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{
					Header: []string{
						"X-API-Key",
					},
				},
				ClientSecret: "secret",
			},
		},
	}

	for _, test := range tests {
		allErrs := validateAPIKey(test.apiKey, field.NewPath("apiKey"))
		if len(allErrs) != 0 {
			t.Errorf("validateAPIKey() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func TestValidateAPIKeyPolicy_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		apiKey *v1.APIKey
		msg    string
	}{
		{
			apiKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{
					Query: []string{
						"api_key",
					},
				},
			},
			msg: "missing secret",
		},
		{
			apiKey: &v1.APIKey{
				SuppliedIn:   &v1.SuppliedIn{},
				ClientSecret: "secret",
			},
			msg: "both  header and query are missing",
		},
		{
			apiKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{
					Header: []string{
						`api.key"`,
					},
				},
				ClientSecret: "secret",
			},
			msg: "invalid header",
		},
		{
			apiKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{
					Query: []string{
						`api_key\`,
					},
				},
				ClientSecret: "secret",
			},
			msg: "invalid query",
		},
		{
			apiKey: &v1.APIKey{
				SuppliedIn: &v1.SuppliedIn{
					Query: []string{
						`api_key`,
					},
				},
				ClientSecret: "secret_1",
			},
			msg: "invalid secret name",
		},
		{
			apiKey: &v1.APIKey{
				ClientSecret: "secret_1",
			},
			msg: "no suppliedIn provided",
		},

		{
			apiKey: nil, msg: "no apikey provided",
		},
	}

	for _, test := range tests {
		allErrs := validateAPIKey(test.apiKey, field.NewPath("apiKey"))
		if len(allErrs) == 0 {
			t.Errorf("validateAPIKey() returned no errors for invalid input for the case of %v", test.msg)
		}
	}
}

func TestValidateOIDCNative_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		oidcNative *v1.OIDCNative
		msg        string
	}{
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client-id",
			},
			msg: "minimal valid config",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:                "https://accounts.google.com",
				ClientID:              "my-client-id",
				ClientSecret:          "my-oidc-secret",
				Scope:                 "openid+profile+email",
				RedirectURI:           "/oidc_callback",
				LogoutURI:             "/logout",
				PostLogoutRedirectURI: "/logged_out",
				FrontChannelLogoutURI: "/frontchannel_logout",
				SessionTimeout:        "8h",
				ProxyBufferSize:       "32k",
				UserInfoEnable:        true,
			},
			msg: "full config with all optional fields",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:       "https://login.microsoftonline.com/tenant-id",
				ClientID:     "azure-client",
				ClientSecret: "azure-secret",
				Scope:        "openid+offline_access",
			},
			msg: "azure provider with offline_access scope",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://keycloak.example.com/realms/master",
				ClientID: "keycloak-client",
			},
			msg: "keycloak provider with path in issuer",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client-id",
				Scope:    "profile openid email",
			},
			msg: "space separated scope tokens",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client-id",
				PKCE:     "on",
			},
			msg: "pkce on",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:       "https://accounts.google.com",
				ClientID:     "my-client-id",
				PKCE:         "off",
				ClientSecret: "my-oidc-secret",
			},
			msg: "pkce off wiith client secret",
		},
	}

	for _, test := range tests {
		t.Run(test.msg, func(t *testing.T) {
			t.Parallel()
			allErrs := validateOIDCNative(test.oidcNative, field.NewPath("oidcNative"))
			if len(allErrs) != 0 {
				t.Errorf("validateOIDCNative() returned errors %v for valid input for the case of %v", allErrs, test.msg)
			}
		})
	}
}

func TestValidateOIDCNative_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		oidcNative *v1.OIDCNative
		fieldPath  string
		msg        string
	}{
		{
			oidcNative: &v1.OIDCNative{ClientID: "my-client"},
			fieldPath:  "oidcNative.issuer",
			msg:        "missing required issuer",
		},
		{
			oidcNative: &v1.OIDCNative{Issuer: "https://accounts.google.com"},
			fieldPath:  "oidcNative.clientID",
			msg:        "missing required clientID",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "not-a-url",
				ClientID: "my-client",
			},
			fieldPath: "oidcNative.issuer",
			msg:       "invalid issuer URL",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "$invalid$chars",
			},
			fieldPath: "oidcNative.clientID",
			msg:       "invalid chars in clientID",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com?query=1",
				ClientID: "my-client",
			},
			fieldPath: "oidcNative.issuer",
			msg:       "issuer contains query parameter",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com#frag",
				ClientID: "my-client",
			},
			fieldPath: "oidcNative.issuer",
			msg:       "issuer contains fragment",
		},

		{
			oidcNative: &v1.OIDCNative{
				Issuer:    "https://accounts.google.com",
				ClientID:  "my-client",
				ConfigURL: "not-a-url",
			},
			fieldPath: "oidcNative.configURL",
			msg:       "configURL missing scheme",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:    "https://accounts.google.com",
				ClientID:  "my-client",
				ConfigURL: "https://idp.example.com",
			},
			fieldPath: "oidcNative.configURL",
			msg:       "configURL missing path",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:    "https://accounts.google.com",
				ClientID:  "my-client",
				ConfigURL: "https://IDP.Example.COM/.well-known/openid-configuration",
			},
			fieldPath: "oidcNative.configURL",
			msg:       "configURL host is not a valid DNS name",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:    "https://accounts.google.com",
				ClientID:  "my-client",
				ConfigURL: "https://idp.example.com:99999/.well-known/openid-configuration",
			},
			fieldPath: "oidcNative.configURL",
			msg:       "configURL has an invalid port",
		},

		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				Scope:    "openid; injection",
			},
			fieldPath: "oidcNative.scope",
			msg:       "dangerous chars in scope",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				Scope:    "notopenid",
			},
			fieldPath: "oidcNative.scope",
			msg:       "openid must be a complete scope token",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				Scope:    "openid;}server{listen 9999;}",
			},
			fieldPath: "oidcNative.scope",
			msg:       "scope injection through unquoted multi-arg directive",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:       "https://accounts.google.com",
				ClientID:     "my-client",
				ClientSecret: "Invalid_Name",
			},
			fieldPath: "oidcNative.clientSecret",
			msg:       "clientSecret is not a valid k8s secret name",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:            "https://accounts.google.com",
				ClientID:          "my-client",
				ClientSecret:      "my-oidc-secret",
				TrustedCertSecret: "Bad_Name",
			},
			fieldPath: "oidcNative.trustedCertSecret",
			msg:       "trustedCertSecret is not a valid k8s secret name",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:            "https://accounts.google.com",
				ClientID:          "my-client",
				SSLVerify:         new(bool),
				TrustedCertSecret: "my-ca",
			},
			fieldPath: "oidcNative.trustedCertSecret",
			msg:       "trustedCertSecret set when sslVerify is false",
		},

		{
			oidcNative: &v1.OIDCNative{
				Issuer:     "https://accounts.google.com",
				ClientID:   "my-client",
				CookieName: "SID; return 500",
			},
			fieldPath: "oidcNative.cookieName",
			msg:       "dangerous chars in cookieName",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:     "https://accounts.google.com",
				ClientID:   "my-client",
				CookieName: "my-cookie",
			},
			fieldPath: "oidcNative.cookieName",
			msg:       "hyphen is not allowed in cookieName",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:     "https://accounts.google.com",
				ClientID:   "my-client",
				CookieName: "oidc session",
			},
			fieldPath: "oidcNative.cookieName",
			msg:       "whitespace is not allowed in cookieName",
		},

		{
			oidcNative: &v1.OIDCNative{
				Issuer:        "https://accounts.google.com",
				ClientID:      "my-client",
				ExtraAuthArgs: `x"; malicious;`,
			},
			fieldPath: "oidcNative.extraAuthArgs",
			msg:       "dangerous chars in extraAuthArgs",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:        "https://accounts.google.com",
				ClientID:      "my-client",
				ExtraAuthArgs: "prompt=%zz",
			},
			fieldPath: "oidcNative.extraAuthArgs",
			msg:       "invalid percent-escape in extraAuthArgs",
		},

		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				SSLName:  "evil.example.com;\ninject",
			},
			fieldPath: "oidcNative.sslName",
			msg:       "dangerous chars in sslName",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				SSLName:  "Keycloak.Example.COM",
			},
			fieldPath: "oidcNative.sslName",
			msg:       "uppercase is not a valid DNS name in sslName",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				SSLName:  "keycloak.example.com:443",
			},
			fieldPath: "oidcNative.sslName",
			msg:       "port is not allowed in sslName",
		},

		{
			oidcNative: &v1.OIDCNative{
				Issuer:      "https://accounts.google.com",
				ClientID:    "my-client",
				RedirectURI: "/../../etc/passwd",
			},
			fieldPath: "oidcNative.redirectURI",
			msg:       "path-traversal in redirectURI",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:    "https://accounts.google.com",
				ClientID:  "my-client",
				LogoutURI: "//attacker.example.com/logout",
			},
			fieldPath: "oidcNative.logoutURI",
			msg:       "protocol-relative logoutURI",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:                "https://accounts.google.com",
				ClientID:              "my-client",
				PostLogoutRedirectURI: "//evil.com",
			},
			fieldPath: "oidcNative.postLogoutRedirectURI",
			msg:       "protocol-relative postLogoutRedirectURI is an open redirect",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:                "https://accounts.google.com",
				ClientID:              "my-client",
				FrontChannelLogoutURI: "/a/../../b",
			},
			fieldPath: "oidcNative.frontChannelLogoutURI",
			msg:       "path traversal in frontChannelLogoutURI",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:       "https://accounts.google.com",
				ClientID:     "my-client",
				PKCE:         "on",
				ClientSecret: "my-oidc-secret",
			},
			fieldPath: "oidcNative.clientSecret",
			msg:       "clientSecret cannot be used when pkce is on",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://accounts.google.com",
				ClientID: "my-client",
				PKCE:     "off",
			},
			fieldPath: "oidcNative.clientSecret",
			msg:       "clientSecret is required when pkce is off",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:   "https://idp.example.com/realms/master\"",
				ClientID: "my-client",
			},
			fieldPath: "oidcNative.issuer",
			msg:       "quote in issuer",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:    "https://idp.example.com/realms/master",
				ClientID:  "my-client",
				ConfigURL: "https://idp.example.com/realms/master/.well-known/openid-configuration\"",
			},
			fieldPath: "oidcNative.configURL",
			msg:       "quote in configURL",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:      "https://idp.example.com/realms/master",
				ClientID:    "my-client",
				RedirectURI: "/oidc_callback\"",
			},
			fieldPath: "oidcNative.redirectURI",
			msg:       "quote in redirectURI",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:         "https://idp.example.com/realms/master",
				ClientID:       "my-client",
				SessionTimeout: "999999999999999999999999h",
			},
			fieldPath: "oidcNative.sessionTimeout",
			msg:       "overflow in sessionTimeout",
		},
		{
			oidcNative: &v1.OIDCNative{
				Issuer:          "https://idp.example.com/realms/master",
				ClientID:        "my-client",
				ProxyBufferSize: "999999999999999999999999k",
			},
			fieldPath: "oidcNative.proxyBufferSize",
			msg:       "overflow in proxyBufferSize",
		},
	}

	for _, test := range tests {
		t.Run(test.msg, func(t *testing.T) {
			t.Parallel()
			allErrs := validateOIDCNative(test.oidcNative, field.NewPath("oidcNative"))
			if len(allErrs) == 0 {
				t.Errorf("validateOIDCNative() returned no errors for invalid input for the case of %v", test.msg)
			} else if allErrs[0].Field != test.fieldPath {
				t.Errorf("validateOIDCNative() returned error on wrong field for the case of %v, want %v, got %v", test.msg, test.fieldPath, allErrs[0].Field)
			}
			t.Log(allErrs)
		})
	}
}

func TestValidatePolicy_OIDCNative_GateChecks(t *testing.T) {
	t.Parallel()
	validOIDCNative := &v1.OIDCNative{
		Issuer:   "https://accounts.google.com",
		ClientID: "my-client-id",
	}
	tests := []struct {
		cfg PolicyValidationConfig
		msg string
	}{
		{
			cfg: PolicyValidationConfig{IsPlus: false, EnableOIDC: true},
			msg: "rejected when not Plus",
		},
		{
			cfg: PolicyValidationConfig{IsPlus: true, EnableOIDC: false},
			msg: "rejected when OIDC not enabled",
		},
		{
			cfg: PolicyValidationConfig{IsPlus: false, EnableOIDC: false},
			msg: "rejected when neither Plus nor OIDC enabled",
		},
	}
	for _, test := range tests {
		t.Run(test.msg, func(t *testing.T) {
			t.Parallel()
			policy := &v1.Policy{Spec: v1.PolicySpec{OIDCNative: validOIDCNative}}
			err := ValidatePolicy(policy, test.cfg)
			if err == nil {
				t.Errorf("ValidatePolicy() should have returned error for the case of %v", test.msg)
			}
		})
	}
}

func TestValidateOIDCScope_ErrorsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{
		"",
		" ",
		"openid+scope\x5c",
		"mycustom\x7fscope",
		"openid+myscope\x20",
		"openid+cus\x19tom",
	}

	for _, v := range invalidInput {
		allErrs := validateOIDCScope(v, field.NewPath("scope"))
		if len(allErrs) == 0 {
			t.Error("want err on invalid scope, got no error")
		}
	}
}

func TestValidateOIDCScope_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []string{
		"openid",
		"validScope+openid",
		"SecondScope+openid+CustomScope",
		"validScope\x26+openid",
		"openid+my\x33scope",
	}
	for _, v := range validInput {
		allErrs := validateOIDCScope(v, field.NewPath("scope"))
		if len(allErrs) != 0 {
			t.Errorf("want no err, got %v", allErrs)
		}
	}
}

func TestValidatePortNumber_ErrorsOnInvalidPort(t *testing.T) {
	t.Parallel()

	invalidPorts := []string{"bogus", ""}
	for _, p := range invalidPorts {
		allErrs := validatePortNumber(p, field.NewPath("port"))
		if len(allErrs) == 0 {
			t.Errorf("want err on invalid input %q, got nil", p)
		}
	}
}

func TestValidateClientID(t *testing.T) {
	t.Parallel()

	validInput := []string{"myid", "your.id", "id-sf-sjfdj.com", "foo_bar~vni"}

	for _, test := range validInput {
		allErrs := validateClientID(test, field.NewPath("clientID"))
		if len(allErrs) != 0 {
			t.Errorf("validateClientID(%q) returned errors %v for valid input", allErrs, test)
		}
	}
}

func TestValidateClientID_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()
	invalidInput := []string{"$boo", "foo$bar", `foo_bar"vni`, `client\`}

	for _, test := range invalidInput {
		allErrs := validateClientID(test, field.NewPath("clientID"))
		if len(allErrs) == 0 {
			t.Errorf("validateClientID(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateURL_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []string{
		"http://google.com/auth",
		"https://foo.bar/baz",
		"http://127.0.0.1/bar",
		"http://openid.connect.com:8080/foo",
	}

	for _, test := range validInput {
		allErrs := validateURL(test, field.NewPath("authEndpoint"))
		if len(allErrs) != 0 {
			t.Errorf("validateURL(%q) returned errors %v for valid input", allErrs, test)
		}
	}
}

func TestValidateURL_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{
		"www.google..foo.com",
		"http://{foo.bar",
		`https://google.foo\bar`,
		"http://foo.bar:8080",
		"http://foo.bar:812345/fooo",
		"http://:812345/fooo",
		"",
		"bogusInput",
	}

	for _, test := range invalidInput {
		allErrs := validateURL(test, field.NewPath("authEndpoint"))
		if len(allErrs) == 0 {
			t.Errorf("validateURL(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateQueryString_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	validInput := []string{"foo=bar", "foo", "foo=bar&baz=zot", "foo=bar&foo=baz", "foo=bar%3Bbaz"}

	for _, test := range validInput {
		allErrs := validateQueryString(test, field.NewPath("authExtraArgs"))
		if len(allErrs) != 0 {
			t.Errorf("validateQueryString(%q) returned errors %v for valid input", allErrs, test)
		}
	}
}

func TestValidateQueryString_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	invalidInput := []string{"foo=bar;baz"}

	for _, test := range invalidInput {
		allErrs := validateQueryString(test, field.NewPath("authExtraArgs"))
		if len(allErrs) == 0 {
			t.Errorf("validateQueryString(%q) didn't return error for invalid input", test)
		}
	}
}

func TestValidateWAF_PassesOnValidInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		waf *v1.WAF
		msg string
	}{
		{
			waf: &v1.WAF{
				Enable: true,
			},
			msg: "waf enabled",
		},
		{
			waf: &v1.WAF{
				Enable:   true,
				ApPolicy: "ns1/waf-pol",
			},
			msg: "cross ns reference",
		},
		{
			waf: &v1.WAF{
				Enable: true,
				SecurityLog: &v1.SecurityLog{
					Enable:  true,
					LogDest: "syslog:server=8.7.7.7:517",
				},
			},
			msg: "custom logdest",
		},
	}

	for _, test := range tests {
		allErrs := validateWAF(test.waf, field.NewPath("waf"))
		if len(allErrs) != 0 {
			t.Errorf("validateWAF() returned errors %v for valid input for the case of %v", allErrs, test.msg)
		}
	}
}

func TestValidateWAF_FailsOnPresentBothApBundleAndApPolicy(t *testing.T) {
	t.Parallel()

	waf := &v1.WAF{
		Enable:   true,
		ApBundle: "bundle.tgz",
		ApPolicy: "default/policy_name",
	}

	allErrs := validateWAF(waf, field.NewPath("waf"))
	if len(allErrs) == 0 {
		t.Errorf("want error, got %v", allErrs)
	}
}

func TestValidateWAF_FailsOnInvalidApBundlePath(t *testing.T) {
	t.Parallel()

	tt := []struct {
		waf *v1.WAF
	}{
		{
			waf: &v1.WAF{
				ApBundle: ".",
			},
		},
		{
			waf: &v1.WAF{
				ApBundle: "../bundle.tgz",
			},
		},
		{
			waf: &v1.WAF{
				ApBundle: "/bundle.tgz",
			},
		},
	}

	for _, tc := range tt {
		allErrs := validateWAF(tc.waf, field.NewPath("waf"))
		if len(allErrs) == 0 {
			t.Errorf("want error, got %v", allErrs)
		}
	}
}

func TestValidateWAF_PassesOnValidBundleName(t *testing.T) {
	t.Parallel()

	waf := &v1.WAF{
		Enable:   true,
		ApBundle: "ap-bundle.tgz",
	}
	gotErrors := validateWAF(waf, field.NewPath("waf"))
	if len(gotErrors) != 0 {
		t.Errorf("want no errors, got %v", gotErrors)
	}
}

func TestValidateWAF_FailsOnInvalidApPolicy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		waf *v1.WAF
		msg string
	}{
		{
			waf: &v1.WAF{
				Enable:   true,
				ApPolicy: "ns1/ap-pol/ns2",
			},
			msg: "invalid apPolicy format",
		},
		{
			waf: &v1.WAF{
				Enable: true,
				SecurityLog: &v1.SecurityLog{
					Enable:  true,
					LogDest: "stdout",
				},
			},
			msg: "invalid logdest",
		},
		{
			waf: &v1.WAF{
				Enable: true,
				SecurityLog: &v1.SecurityLog{
					Enable:    true,
					ApLogConf: "ns1/log-conf/ns2",
				},
			},
			msg: "invalid logConf format",
		},
	}

	for _, test := range tests {
		allErrs := validateWAF(test.waf, field.NewPath("waf"))
		if len(allErrs) == 0 {
			t.Errorf("validateWAF() returned no errors for invalid input for the case of %v", test.msg)
		}
	}
}

func TestValidateBasic_PassesOnNotEmptySecret(t *testing.T) {
	t.Parallel()

	errList := validateBasic(&v1.BasicAuth{Realm: "", Secret: "secret"}, field.NewPath("secret"))
	if len(errList) != 0 {
		t.Errorf("want no errors, got %v", errList)
	}
}

func TestValidateBasic_FailsOnMissingSecret(t *testing.T) {
	t.Parallel()

	errList := validateBasic(&v1.BasicAuth{Realm: "realm", Secret: ""}, field.NewPath("secret"))
	if len(errList) == 0 {
		t.Error("want error on invalid input")
	}
}

func TestValidateWAF_FailsOnPresentBothApLogBundleAndApLogConf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		waf   *v1.WAF
		valid bool
	}{
		{
			name: "mutually exclusive fields",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogConf:   "confName",
						ApLogBundle: "confName.tgz",
					},
				},
			},
			valid: false,
		},
		{
			name: "apBundle with apLogConf",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogConf: "confName",
						LogDest:   "stderr",
					},
				},
			},
			valid: false,
		},
		{
			name: "apPolicy with apLogBundle",
			waf: &v1.WAF{
				Enable:   true,
				ApPolicy: "apPolicy",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogBundle: "confName.tgz",
						LogDest:     "stderr",
					},
				},
			},
			valid: false,
		},
		{
			name: "apBundle with apLogBundle",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogBundle: "confName.tgz",
						LogDest:     "stderr",
					},
				},
			},
			valid: true,
		},
		{
			name: "apPolicy with apLogConf",
			waf: &v1.WAF{
				Enable:   true,
				ApPolicy: "apPolicy",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogConf: "confName",
						LogDest:   "stderr",
					},
				},
			},
			valid: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allErrs := validateWAF(tc.waf, field.NewPath("waf"))
			if len(allErrs) == 0 && !tc.valid {
				t.Errorf("want error, got %v", allErrs)
			} else if len(allErrs) > 0 && tc.valid {
				t.Errorf("got error %v", allErrs)
			}
		})
	}
}

func TestValidateWAF_FailsOnInvalidApLogBundle(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		waf   *v1.WAF
		valid bool
	}{
		{
			name: "invalid file name 1",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogBundle: ".",
						LogDest:     "stderr",
					},
				},
			},
		},
		{
			name: "invalid file name 2",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogBundle: "../bundle.tgz",
						LogDest:     "stderr",
					},
				},
			},
		},
		{
			name: "invalid file name 3",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogBundle: "/bundle.tgz",
						LogDest:     "stderr",
					},
				},
			},
		},
		{
			name: "valid securityLog",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLog: &v1.SecurityLog{
					ApLogBundle: "bundle.tgz",
					LogDest:     "stderr",
				},
			},
			valid: true,
		},
		{
			name: "valid securityLogs",
			waf: &v1.WAF{
				Enable:   true,
				ApBundle: "bundle.tgz",
				SecurityLogs: []*v1.SecurityLog{
					{
						ApLogBundle: "bundle.tgz",
						LogDest:     "stderr",
					},
				},
			},
			valid: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allErrs := validateWAF(tc.waf, field.NewPath("waf"))
			if len(allErrs) == 0 && !tc.valid {
				t.Errorf("want error, got %v", allErrs)
			} else if len(allErrs) > 0 && tc.valid {
				t.Errorf("got error %v", allErrs)
			}
		})
	}
}

func TestValidatePolicy_IsNotValidCachePolicy(t *testing.T) {
	t.Parallel()

	tt := []struct {
		name   string
		policy *v1.Policy
		isPlus bool
	}{
		{
			name: "cache purge not allowed on OSS",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:   "purgeoss",
						CacheZoneSize:   "10m",
						CachePurgeAllow: []string{"192.168.1.1"},
					},
				},
			},
			isPlus: false,
		},
		{
			// cacheZoneName reaches both a proxy_cache_path keys_zone name and a
			// proxy_cache argument, so a semicolon in it ends those directives.
			name: "cacheZoneName with directive breakout",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: `z; } location /pwned { return 200 "owned"; } location /x {`,
						CacheZoneSize: "10m",
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cacheZoneName with a path separator",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{CacheZoneName: "../../etc/nginx/zone", CacheZoneSize: "10m"},
				},
			},
			isPlus: false,
		},
		{
			name: "cacheZoneSize with directive breakout",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{CacheZoneName: "zone", CacheZoneSize: "10m; ip_hash;"},
				},
			},
			isPlus: false,
		},
		{
			name: "invalid cacheZoneSize",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{CacheZoneName: "zone", CacheZoneSize: "ten megabytes"},
				},
			},
			isPlus: false,
		},
		{
			name: "levels with directive breakout",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{CacheZoneName: "zone", CacheZoneSize: "10m", Levels: "1:2; ip_hash;"},
				},
			},
			isPlus: false,
		},
		{
			name: "levels outside the range proxy_cache_path accepts",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{CacheZoneName: "zone", CacheZoneSize: "10m", Levels: "1:2:3:4"},
				},
			},
			isPlus: false,
		},
		{
			name: "time with directive breakout",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{CacheZoneName: "zone", CacheZoneSize: "10m", Time: "10m; ip_hash;"},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedMethods with directive breakout",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:  "zone",
						CacheZoneSize:  "10m",
						AllowedMethods: []string{"GET; ip_hash;"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedMethods with a method proxy_cache_methods rejects",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:  "zone",
						CacheZoneSize:  "10m",
						AllowedMethods: []string{"DELETE"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "invalid IP address in purge allow",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:   "invalidip",
						CacheZoneSize:   "10m",
						CachePurgeAllow: []string{"invalid-ip"},
					},
				},
			},
			isPlus: true,
		},
		{
			name: "allowedCodes with 'any' mixed with integers",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "test",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromString("any"), intstr.FromInt(200)},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedCodes with invalid string",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "test",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromString("invalid")},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedCodes with status code below 100",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "test",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromInt(99)},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedCodes with status code above 599",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "test",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromInt(600)},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedCodes with multiple 'any' strings",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "test",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromString("any"), intstr.FromString("any")},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "allowedCodes with valid and invalid status codes",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "test",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromInt(200), intstr.FromInt(700)},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid minUses (zero)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "minuses",
						CacheZoneSize: "10m",
						CacheMinUses:  new(0),
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid manager files (zero)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "managerbad",
						CacheZoneSize: "10m",
						Manager: &v1.CacheManager{
							Files:     new(0),
							Sleep:     "100ms",
							Threshold: "500ms",
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid manager sleep format",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "managersleep",
						CacheZoneSize: "10m",
						Manager: &v1.CacheManager{
							Files:     new(100),
							Sleep:     "invalid",
							Threshold: "500ms",
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid manager threshold format",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "managerthreshold",
						CacheZoneSize: "10m",
						Manager: &v1.CacheManager{
							Files:     new(100),
							Sleep:     "100ms",
							Threshold: "bad-time",
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid lock timeout format",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "locktimeout",
						CacheZoneSize: "10m",
						Lock: &v1.CacheLock{
							Enable:  true,
							Timeout: "invalid-timeout",
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid inactive format",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "inactive",
						CacheZoneSize: "10m",
						Inactive:      "bad-duration",
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid max size format",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "maxsize",
						CacheZoneSize: "10m",
						MaxSize:       "invalid-size",
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid cacheUseStale parameter",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "invalidstaleparameter",
						CacheZoneSize: "10m",
						CacheUseStale: []string{"error", "invalid_param", "timeout"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with duplicate cacheUseStale parameters",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "duplicatestale",
						CacheZoneSize: "10m",
						CacheUseStale: []string{"error", "timeout", "error"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with invalid cache key ending with $",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "invalidkey",
						CacheZoneSize: "10m",
						CacheKey:      "$scheme$host$request_uri$", // Invalid: ends with $
					},
				},
			},
			isPlus: false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(tc.policy, PolicyValidationConfig{
				IsPlus: tc.isPlus,
			})
			if err == nil {
				t.Errorf("got no errors on invalid Cache policy spec input")
			}
		})
	}
}

func TestValidatePolicy_IsValidCachePolicy(t *testing.T) {
	t.Parallel()

	tt := []struct {
		name   string
		policy *v1.Policy
		isPlus bool
	}{
		{
			name: "basic cache policy",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "basiccache",
						CacheZoneSize: "10m",
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with all options",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:         "fullcache",
						CacheZoneSize:         "100m",
						AllowedCodes:          []intstr.IntOrString{intstr.FromString("any")},
						AllowedMethods:        []string{"GET", "HEAD", "POST"},
						Time:                  "2h",
						OverrideUpstreamCache: true,
						Levels:                "1:2",
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with purge (NGINX Plus)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:   "purgecache",
						CacheZoneSize:   "50m",
						CachePurgeAllow: []string{"10.0.0.0/8", "192.168.1.100"},
					},
				},
			},
			isPlus: true,
		},
		{
			name: "cache policy with IPv6 purge addresses",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:   "ipv6cache",
						CacheZoneSize:   "20m",
						CachePurgeAllow: []string{"2001:db8::1", "fe80::/64"},
					},
				},
			},
			isPlus: true,
		},
		{
			name: "cache policy with specific allowed codes",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "codecache",
						CacheZoneSize: "15m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromInt(200), intstr.FromInt(404), intstr.FromInt(500)},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with edge case status codes",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "edgecase",
						CacheZoneSize: "5m",
						AllowedCodes:  []intstr.IntOrString{intstr.FromInt(100), intstr.FromInt(599)},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with purge and CIDR range",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName:   "cidrpurge",
						CacheZoneSize:   "20m",
						CachePurgeAllow: []string{"192.168.1.0/24", "10.0.0.1"},
					},
				},
			},
			isPlus: true,
		},
		{
			name: "cache policy with empty allowed codes",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "emptycode",
						CacheZoneSize: "10m",
						AllowedCodes:  []intstr.IntOrString{},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with extended cache key configuration",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "extended",
						CacheZoneSize: "20m",
						CacheKey:      "${scheme}${host}${request_uri}${args}",
						CacheMinUses:  new(5),
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with full manager configuration",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "managercache",
						CacheZoneSize: "30m",
						Manager: &v1.CacheManager{
							Files:     new(200),
							Sleep:     "100ms",
							Threshold: "500ms",
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with lock configuration",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "lockcache",
						CacheZoneSize: "15m",
						Lock: &v1.CacheLock{
							Enable:  true,
							Timeout: "30s",
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with conditions configuration",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "conditioncache",
						CacheZoneSize: "25m",
						Conditions: &v1.CacheConditions{
							NoCache: []string{"$cookie_nocache", "$arg_nocache"},
							Bypass:  []string{"$http_pragma", "$http_authorization"},
						},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with all extended fields",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "fullextended",
						CacheZoneSize: "100m",
						CacheKey:      "${scheme}${host}${request_uri}",
						CacheMinUses:  new(3),
						UseTempPath:   false,
						MaxSize:       "2g",
						Inactive:      "7d",
						Manager: &v1.CacheManager{
							Files:     new(500),
							Sleep:     "200ms",
							Threshold: "1s",
						},
						Lock: &v1.CacheLock{
							Enable:  true,
							Timeout: "60s",
						},
						Conditions: &v1.CacheConditions{
							NoCache: []string{"$cookie_admin"},
							Bypass:  []string{"$http_cache_control"},
						},
						CacheBackgroundUpdate: true,
						CacheRevalidate:       true,
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with valid cacheUseStale parameters",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "validstale",
						CacheZoneSize: "10m",
						CacheUseStale: []string{"error", "timeout", "http_502"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with updating parameter (cache specific)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "staleupdate",
						CacheZoneSize: "10m",
						CacheUseStale: []string{"error", "timeout", "updating"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with all valid cacheUseStale parameters",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "stallall",
						CacheZoneSize: "10m",
						CacheUseStale: []string{"error", "timeout", "invalid_header", "updating", "http_500", "http_502", "http_503", "http_504"},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with empty cacheUseStale (should be valid)",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "emptystale",
						CacheZoneSize: "10m",
						CacheUseStale: []string{},
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with unbraced cache key variables",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "unbraced",
						CacheZoneSize: "10m",
						CacheKey:      "$scheme$host$request_uri", // Test unbraced NGINX variable format
						Time:          "15m",
					},
				},
			},
			isPlus: false,
		},
		{
			name: "cache policy with mixed braced and unbraced cache key variables",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					Cache: &v1.Cache{
						CacheZoneName: "mixed",
						CacheZoneSize: "10m",
						CacheKey:      "$scheme${host}$request_uri", // Test mixed format
						Time:          "20m",
					},
				},
			},
			isPlus: false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(tc.policy, PolicyValidationConfig{
				IsPlus: tc.isPlus,
			})
			if err != nil {
				t.Errorf("want no errors, got %+v\n", err)
			}
		})
	}
}

func TestValidateCORS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		cors      *v1.CORS
		expectErr bool
		errMsg    string
	}{
		{
			name: "Valid CORS configuration",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com", "https://app.com"},
				AllowMethods: []string{"GET", "POST", "PUT"},
				AllowHeaders: []string{"Content-Type", "Authorization"},
				MaxAge:       new(86400),
			},
			expectErr: false,
		},
		{
			name: "Valid CORS with wildcard origin (no credentials)",
			cors: &v1.CORS{
				AllowOrigin:      []string{"*"},
				AllowMethods:     []string{"GET", "POST"},
				AllowCredentials: new(false),
			},
			expectErr: false,
		},
		{
			name: "Valid CORS with wildcard subdomain",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://*.example.com"},
				AllowMethods: []string{"GET", "POST"},
			},
			expectErr: false,
		},
		{
			name: "Valid CORS with multiple wildcard subdomains",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://*.app.com", "https://*.api.example.org"},
				AllowMethods: []string{"GET", "POST"},
			},
			expectErr: false,
		},
		{
			name: "Valid CORS with mixed exact and wildcard origins",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com", "https://*.dev.example.com"},
				AllowMethods: []string{"GET", "POST"},
			},
			expectErr: false,
		},
		{
			name: "Valid CORS with HTTP wildcard subdomain",
			cors: &v1.CORS{
				AllowOrigin:  []string{"http://*.localhost.com"},
				AllowMethods: []string{"GET", "POST"},
			},
			expectErr: false,
		},
		{
			name: "Invalid origin format - missing protocol",
			cors: &v1.CORS{
				AllowOrigin: []string{"example.com"}, // Missing http:// or https://
			},
			expectErr: true,
			errMsg:    "must start with http:// or https://",
		},
		{
			name: "Invalid wildcard subdomain - empty domain",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://*."}, // Empty domain after wildcard
			},
			expectErr: true,
			errMsg:    "wildcard subdomain cannot be empty",
		},
		{
			name: "Valid wildcard subdomain - single domain",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://*.dev"}, // Single-label domain is valid per k8s DNS rules
			},
			expectErr: false,
		},
		{
			name: "Invalid wildcard subdomain - multiple wildcards",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://*.*.example.com"}, // Multiple wildcards not supported
			},
			expectErr: true,
			errMsg:    "only single-level wildcard subdomains are supported",
		},
		{
			name: "Invalid wildcard subdomain - wildcard in domain",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://*.exam*le.com"}, // Wildcard in domain part
			},
			expectErr: true,
			errMsg:    "only single-level wildcard subdomains are supported",
		},
		{
			name: "Invalid wildcard position",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://example.*.com"}, // Wildcard not at subdomain position
			},
			expectErr: true,
			errMsg:    "wildcards are only supported in subdomain format",
		},
		{
			name: "Invalid wildcard subdomain - invalid domain character",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://*.exam@ple.com"}, // Parsed as user@host
			},
			expectErr: true,
			errMsg:    "origin must not include @",
		},
		{
			name: "Invalid exact origin - out-of-range port",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://example.com:99999"},
			},
			expectErr: true,
			errMsg:    "port number out of range: must be between 1 and 65535, inclusive",
		},
		{
			name: "Invalid wildcard origin - out-of-range port",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://*.example.com:99999"},
			},
			expectErr: true,
			errMsg:    "port number out of range: must be between 1 and 65535, inclusive",
		},
		{
			name: "Invalid header name - non-RFC compliant",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowHeaders: []string{"Content@Type"}, // @ not allowed in header names
			},
			expectErr: true,
			errMsg:    "RFC 7230 violation",
		},
		{
			name: "Invalid expose header name - non-RFC compliant",
			cors: &v1.CORS{
				AllowOrigin:   []string{"https://example.com"},
				ExposeHeaders: []string{"X-Custom-Header", "Invalid Header Name"}, // Space not allowed
			},
			expectErr: true,
			errMsg:    "RFC 7230 violation",
		},
		{
			name: "Duplicate origins - should be blocked",
			cors: &v1.CORS{
				AllowOrigin: []string{"https://example.com", "https://test.com", "https://example.com"}, // Duplicate origin
			},
			expectErr: true,
			errMsg:    "Duplicate value",
		},
		{
			name: "Valid with all HTTP methods",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}, // Removed HEAD to avoid redundancy warning
			},
			expectErr: false,
		},
		{
			name: "Forbidden request header - Host",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowHeaders: []string{"Host"}, // Forbidden header
			},
			expectErr: true,
			errMsg:    "forbidden request header",
		},
		{
			name: "Forbidden request header - Cookie",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowHeaders: []string{"Cookie"}, // Forbidden header
			},
			expectErr: true,
			errMsg:    "forbidden request header",
		},
		{
			name: "Forbidden request header - Sec- prefix",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowHeaders: []string{"Sec-WebSocket-Key"}, // Forbidden header
			},
			expectErr: true,
			errMsg:    "forbidden request header",
		},
		{
			name: "Forbidden response header - Set-Cookie",
			cors: &v1.CORS{
				AllowOrigin:   []string{"https://example.com"},
				ExposeHeaders: []string{"Set-Cookie"}, // Forbidden response header per CORS spec
			},
			expectErr: true,
			errMsg:    "forbidden response header",
		},
		{
			name: "Invalid method combination - HEAD with GET",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowMethods: []string{"GET", "HEAD", "POST"}, // HEAD redundant when GET present
			},
			expectErr: true,
			errMsg:    "HEAD method should not be explicitly listed",
		},
		{
			name: "Valid allowHeaders wildcard standalone",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowHeaders: []string{"*"},
			},
			expectErr: false,
		},
		{
			name: "Valid exposeHeaders wildcard standalone",
			cors: &v1.CORS{
				AllowOrigin:   []string{"https://example.com"},
				ExposeHeaders: []string{"*"},
			},
			expectErr: false,
		},
		{
			// "*" covers non-credentialed requests; Authorization must be listed
			// explicitly for credentialed requests because "*" is treated as a
			// literal header name in that context (MDN spec).
			name: "Valid allowHeaders wildcard with explicit Authorization for credentialed requests",
			cors: &v1.CORS{
				AllowOrigin:      []string{"https://example.com"},
				AllowHeaders:     []string{"*", "Authorization"},
				AllowCredentials: new(true),
			},
			expectErr: false,
		},
		{
			// Same reasoning as allowHeaders: "*" is literal in credentialed context,
			// so Authorization can be listed explicitly alongside it.
			name: "Valid exposeHeaders wildcard with explicit Authorization for credentialed requests",
			cors: &v1.CORS{
				AllowOrigin:      []string{"https://example.com"},
				ExposeHeaders:    []string{"*", "Authorization"},
				AllowCredentials: new(true),
			},
			expectErr: false,
		},
		{
			name: "Invalid allowHeaders embedded wildcard",
			cors: &v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowHeaders: []string{"X-*-Header"},
			},
			expectErr: true,
			errMsg:    "wildcard '*' may only be used as a standalone value",
		},
		{
			name: "Invalid exposeHeaders embedded wildcard",
			cors: &v1.CORS{
				AllowOrigin:   []string{"https://example.com"},
				ExposeHeaders: []string{"X-*-Header"},
			},
			expectErr: true,
			errMsg:    "wildcard '*' may only be used as a standalone value",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fieldPath := field.NewPath("spec").Child("cors")
			errs := validateCORS(test.cors, fieldPath)

			if test.expectErr {
				if len(errs) == 0 {
					t.Errorf("Expected error but got none")
				} else {
					found := false
					for _, err := range errs {
						if strings.Contains(err.Error(), test.errMsg) {
							found = true
							break
						}
					}
					if !found {
						t.Errorf("Expected error message containing '%s' not found in errors: %v", test.errMsg, errs)
					}
				}
			} else {
				if len(errs) > 0 {
					t.Errorf("Expected no errors but got: %v", errs)
				}
			}
		})
	}
}

// TestCORSMDNCompliance tests that our CORS implementation follows MDN guidelines
func TestCORSMDNCompliance(t *testing.T) {
	t.Parallel()

	validConfigs := []struct {
		name        string
		cors        *v1.CORS
		description string
	}{
		{
			name: "Simple request configuration",
			cors: &v1.CORS{
				AllowOrigin:      []string{"*"},
				AllowMethods:     []string{"GET", "POST"}, // Removed HEAD as it's redundant when GET is present
				AllowHeaders:     []string{"Accept", "Accept-Language", "Content-Language", "Content-Type"},
				AllowCredentials: new(false),
			},
			description: "MDN simple request: wildcard allowed without credentials",
		},
		{
			name: "Credentialed request configuration",
			cors: &v1.CORS{
				AllowOrigin:      []string{"https://example.com"},
				AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
				AllowHeaders:     []string{"Content-Type", "Authorization"},
				AllowCredentials: new(true),
			},
			description: "MDN credentialed request: explicit origin required",
		},
		{
			name: "Complex request configuration",
			cors: &v1.CORS{
				AllowOrigin:   []string{"https://app.example.com"},
				AllowMethods:  []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
				AllowHeaders:  []string{"Content-Type", "Authorization", "X-Requested-With"},
				ExposeHeaders: []string{"X-Total-Count", "X-RateLimit-Remaining"},
				MaxAge:        new(3600),
			},
			description: "MDN complex request: comprehensive header configuration",
		},
	}

	for _, config := range validConfigs {
		t.Run(config.name, func(t *testing.T) {
			fieldPath := field.NewPath("cors")
			errs := validateCORS(config.cors, fieldPath)

			if len(errs) != 0 {
				t.Errorf("Expected no validation errors for %s, but got: %v", config.description, errs)
			}
		})
	}
}

func TestValidateHSTS_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		hsts *v1.HSTS
	}{
		{
			name: "valid hsts with maxAge value",
			hsts: &v1.HSTS{
				MaxAge:            new(2592000),
				IncludeSubDomains: true,
				BehindProxy:       true,
			},
		},
		{
			name: "valid hsts with maxAge value of zero",
			hsts: &v1.HSTS{
				MaxAge:            new(0),
				IncludeSubDomains: true,
				BehindProxy:       true,
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("hsts")
			allErrs := validateHSTS(test.hsts, fieldPath)
			if len(allErrs) > 0 {
				t.Errorf("validateHSTS() returned errors %v for valid input for the case of %v", allErrs, test.name)
			}
		})
	}
}

func TestValidateHSTS_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		hsts     *v1.HSTS
		errCount int
	}{
		{
			name: "invalid hsts with negative maxAge value",
			hsts: &v1.HSTS{
				MaxAge:            new(-123),
				IncludeSubDomains: true,
				BehindProxy:       true,
			},
			errCount: 1,
		},
		{
			name: "invalid hsts with nil maxAge value",
			hsts: &v1.HSTS{
				MaxAge:            nil,
				IncludeSubDomains: true,
				BehindProxy:       true,
			},
			errCount: 1,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("hsts")
			allErrs := validateHSTS(test.hsts, fieldPath)
			if len(allErrs) == 0 {
				t.Errorf("validateHSTS() returned no errors for invalid input for the case of %v", test.name)
			} else if test.errCount > 0 && len(allErrs) != test.errCount {
				t.Errorf("validateHSTS() returned %d errors, expected %d errors for the case of %v. Errors: %v", len(allErrs), test.errCount, test.name, allErrs)
			}
		})
	}
}

func TestValidateExternalAuth_PassesOnValidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		externalAuth *v1.ExternalAuth
		msg          string
	}{
		{
			name: "valid authURI and authServiceName only",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
			},
			msg: "valid relative path for authURI with authServiceName",
		},
		{
			name: "valid authURI with complex path",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/api/v1/auth/validate-user",
				AuthServiceName: "auth-svc",
			},
			msg: "valid relative path with multiple segments",
		},
		{
			name: "valid authURI and authSigninURI",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/signin",
			},
			msg: "both authURI and authSigninURI as valid relative paths",
		},
		{
			name: "valid authURI with root path",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/",
				AuthServiceName: "auth-svc",
			},
			msg: "authURI with just root path",
		},
		{
			name: "valid path with dashes and underscores",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth/validate-user_session",
				AuthServiceName: "auth-svc",
			},
			msg: "authURI path with dashes and underscores",
		},
		{
			name: "valid path with numbers",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/api/v2/auth/validate",
				AuthServiceName: "auth-svc",
			},
			msg: "authURI path with version numbers",
		},
		{
			name: "valid authSigninURI with complex path",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/oauth2/start",
			},
			msg: "authSigninURI with multi-segment path",
		},
		{
			name: "valid authSigninURI omitted",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
			},
			msg: "authSigninURI is optional and can be omitted",
		},
		{
			name: "valid authSigninRedirectBasePath",
			externalAuth: &v1.ExternalAuth{
				AuthURI:                    "/auth",
				AuthServiceName:            "auth-svc",
				AuthSigninRedirectBasePath: "/custom-oauth",
			},
			msg: "authSigninRedirectBasePath with valid path should pass",
		},
		{
			name: "valid authResponseHeaders",
			externalAuth: &v1.ExternalAuth{
				AuthURI:             "/auth",
				AuthServiceName:     "auth-svc",
				AuthResponseHeaders: []string{"Tenant-UUID", "X-Session-ID"},
			},
			msg: "authResponseHeaders with valid header names should pass",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("externalAuth")
			allErrs := validateExternalAuth(test.externalAuth, fieldPath, false)
			if len(allErrs) > 0 {
				t.Errorf("validateExternalAuth() returned errors %v for valid input for the case of %v", allErrs, test.msg)
			}
		})
	}
}

func TestValidateExternalAuth_FailsOnInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		externalAuth *v1.ExternalAuth
		msg          string
		errCount     int
	}{
		{
			name: "empty authURI",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "",
				AuthServiceName: "auth-svc",
			},
			msg:      "empty authURI should fail (required field)",
			errCount: 1,
		},
		{
			name: "authURI with only whitespace",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "   ",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI with whitespace should fail path validation",
			errCount: 1,
		},
		{
			name: "authURI path with invalid characters - braces",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth/{user}/validate",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI path containing curly braces should fail",
			errCount: 1,
		},
		{
			name: "authURI path with invalid characters - semicolon",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth;validate",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI path containing semicolon should fail",
			errCount: 1,
		},
		{
			name: "authURI path with invalid characters - whitespace",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth validate",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI path containing whitespace should fail",
			errCount: 1,
		},
		{
			name: "authURI path with invalid characters - backslash",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth\\validate",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI path containing backslash should fail",
			errCount: 1,
		},
		{
			name: "authURI path not starting with slash",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "auth/validate",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI path not starting with / should fail",
			errCount: 1,
		},
		{
			name: "invalid authServiceName with underscore",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "_invalid_hostname",
			},
			msg:      "authServiceName with underscore should fail DNS-1123 validation",
			errCount: 1,
		},
		{
			name: "invalid authServiceName with port",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-server:8080",
			},
			msg:      "authServiceName containing port should fail DNS-1123 validation",
			errCount: 1,
		},
		{
			name: "invalid authServiceName with space",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth server",
			},
			msg:      "authServiceName containing space should fail DNS-1123 validation",
			errCount: 1,
		},
		{
			name: "authSigninURI with only whitespace",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "   ",
			},
			msg:      "authSigninURI with only whitespace should fail (not empty, so it's validated)",
			errCount: 1,
		},
		{
			name: "invalid authSigninURI path with braces",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/signin/{user}",
			},
			msg:      "authSigninURI path containing curly braces should fail",
			errCount: 1,
		},
		{
			name: "invalid authSigninURI path with semicolon",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/signin;redirect",
			},
			msg:      "authSigninURI path containing semicolon should fail",
			errCount: 1,
		},
		{
			name: "both authURI and authSigninURI invalid",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth/{user}",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/signin/{redirect}",
			},
			msg:      "both fields invalid should return multiple errors",
			errCount: 2,
		},
		{
			name: "authURI path with backslash and brace",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth\\{user}",
				AuthServiceName: "auth-svc",
			},
			msg:      "authURI path with multiple invalid characters should fail",
			errCount: 1,
		},
		{
			name: "invalid authSigninRedirectBasePath with braces",
			externalAuth: &v1.ExternalAuth{
				AuthURI:                    "/auth",
				AuthServiceName:            "auth-svc",
				AuthSigninRedirectBasePath: "/signin/{redirect}",
			},
			msg:      "authSigninRedirectBasePath with curly braces should fail",
			errCount: 1,
		},
		{
			name: "authResponseHeaders with a reserved name",
			externalAuth: &v1.ExternalAuth{
				AuthURI:             "/auth",
				AuthServiceName:     "auth-svc",
				AuthResponseHeaders: []string{"Host"},
			},
			msg:      "authResponseHeaders with a header managed by NGINX should fail",
			errCount: 1,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("externalAuth")
			allErrs := validateExternalAuth(test.externalAuth, fieldPath, false)
			if len(allErrs) == 0 {
				t.Errorf("validateExternalAuth() returned no errors for invalid input for the case of %v", test.msg)
			} else if test.errCount > 0 && len(allErrs) != test.errCount {
				t.Errorf("validateExternalAuth() returned %d errors, expected %d errors for the case of %v. Errors: %v", len(allErrs), test.errCount, test.msg, allErrs)
			}
		})
	}
}

// TestValidateAuthResponseHeaders covers the scenario "Invalid lists are rejected" of the ExternalAuth
// response headers design: Go validation rejects the same lists as the CRD schema.
func TestValidateAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	fieldPath := field.NewPath("spec", "externalAuth", "authResponseHeaders")
	longest := "X-" + strings.Repeat("a", maxAuthResponseHeaderNameLength-2)
	distinct := func(count, length int) []string {
		names := make([]string, count)
		for i := range names {
			prefix := fmt.Sprintf("X-%02d-", i)
			names[i] = prefix + strings.Repeat("a", length-len(prefix))
		}
		return names
	}

	accepted := []struct {
		name    string
		headers []string
	}{
		{name: "nil list", headers: nil},
		{name: "empty list", headers: []string{}},
		{name: "one name", headers: []string{"X-User"}},
		{name: "names that other configuration also sets", headers: []string{"Authorization", "Cookie"}},
		{name: "names in any letter case", headers: []string{"tenant-uuid", "X-Session-ID"}},
		{name: "one 46-character name", headers: []string{longest}},
		{name: "32 distinct 46-character names", headers: distinct(maxAuthResponseHeaders, maxAuthResponseHeaderNameLength)},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if errs := validateAuthResponseHeaders(tc.headers, fieldPath); len(errs) > 0 {
				t.Errorf("validateAuthResponseHeaders(%q) returned %v, want no errors", tc.headers, errs)
			}
		})
	}

	rejected := []struct {
		name    string
		headers []string
		errType field.ErrorType
		path    string
	}{
		{name: "an empty name", headers: []string{""}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with _", headers: []string{"X_User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with a space", headers: []string{"X User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with :", headers: []string{"X:User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with $", headers: []string{"X$User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with ;", headers: []string{"X;User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with {", headers: []string{"X{User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with }", headers: []string{"X}User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with a line break", headers: []string{"X\nUser"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with a backtick", headers: []string{"X`User"}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a name with a quote", headers: []string{`X"User`}, errType: field.ErrorTypeInvalid, path: fieldPath.Index(0).String()},
		{name: "a 47-character name", headers: []string{longest + "a"}, errType: field.ErrorTypeTooLong, path: fieldPath.Index(0).String()},
		{name: "33 names", headers: distinct(maxAuthResponseHeaders+1, 10), errType: field.ErrorTypeTooMany, path: fieldPath.String()},
		{name: "names that differ only in case", headers: []string{"X-User", "x-user"}, errType: field.ErrorTypeDuplicate, path: fieldPath.Index(1).String()},
	}
	reserved := make([]string, 0, len(reservedAuthResponseHeaders))
	for name := range reservedAuthResponseHeaders {
		reserved = append(reserved, name)
	}
	slices.Sort(reserved)
	for _, name := range reserved {
		for _, spelling := range []string{strings.ToUpper(name), http.CanonicalHeaderKey(name)} {
			rejected = append(rejected, struct {
				name    string
				headers []string
				errType field.ErrorType
				path    string
			}{name: "reserved name " + spelling, headers: []string{spelling}, errType: field.ErrorTypeForbidden, path: fieldPath.Index(0).String()})
		}
	}

	for _, tc := range rejected {
		t.Run("Invalid lists are rejected: "+tc.name, func(t *testing.T) {
			t.Parallel()
			errs := validateAuthResponseHeaders(tc.headers, fieldPath)
			for _, err := range errs {
				if err.Type == tc.errType && err.Field == tc.path {
					return
				}
			}
			t.Errorf("validateAuthResponseHeaders(%q) returned %v, want a %s error at %s", tc.headers, errs, tc.errType, tc.path)
		})
	}
}

func TestValidateExternalAuth_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		externalAuth *v1.ExternalAuth
		expectError  bool
		msg          string
	}{
		{
			name: "empty authSigninURI is valid (optional field)",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "",
			},
			expectError: false,
			msg:         "empty authSigninURI should be valid as it's an optional field",
		},
		{
			name: "authURI with very long path",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/very/long/path/with/many/segments/to/validate/authentication/request/from/client",
				AuthServiceName: "auth-svc",
			},
			expectError: false,
			msg:         "authURI with very long path should be valid",
		},
		{
			name: "authURI with encoded characters in path",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth/validate%20user",
				AuthServiceName: "auth-svc",
			},
			expectError: false,
			msg:         "authURI with URL-encoded characters should be valid",
		},
		{
			name: "authURI with dots in path",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth/v1.0/validate",
				AuthServiceName: "auth-svc",
			},
			expectError: false,
			msg:         "authURI with dots in path should be valid",
		},
		{
			name: "authURI with multiple slashes",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth//validate",
				AuthServiceName: "auth-svc",
			},
			expectError: false,
			msg:         "authURI with consecutive slashes should be valid (NGINX handles this)",
		},
		{
			name: "authURI with trailing slash",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth/validate/",
				AuthServiceName: "auth-svc",
			},
			expectError: false,
			msg:         "authURI with trailing slash should be valid",
		},
		{
			name: "authSigninURI with query parameters",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/oauth2/start?rd=https://example.com",
			},
			expectError: false,
			msg:         "authSigninURI with query parameters should be valid",
		},
		{
			name: "authServiceName with full kubernetes DNS name",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/validate",
				AuthServiceName: "my-auth-service.my-namespace.svc.cluster.local",
			},
			expectError: true,
			msg:         "authServiceName with full Kubernetes service DNS name should not be valid",
		},
		{
			name: "empty authServiceName is valid",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "",
			},
			expectError: true,
			msg:         "empty authServiceName should not be valid (required field)",
		},
		{
			name: "sanity check with all fields valid",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/signin",
			},
			expectError: false,
			msg:         "normal case for sanity check",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("externalAuth")
			allErrs := validateExternalAuth(test.externalAuth, fieldPath, false)

			if test.expectError && len(allErrs) == 0 {
				t.Errorf("validateExternalAuth() returned no errors for case that should fail: %v", test.msg)
			} else if !test.expectError && len(allErrs) > 0 {
				t.Errorf("validateExternalAuth() returned errors %v for valid input for the case of %v", allErrs, test.msg)
			}
		})
	}
}

func TestValidateExternalAuth_AuthSnippets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		externalAuth   *v1.ExternalAuth
		enableSnippets bool
		expectError    bool
		msg            string
	}{
		{
			name: "authSnippets allowed when snippets enabled",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSnippets:    "proxy_set_header X-Custom-Header value;",
			},
			enableSnippets: true,
			expectError:    false,
			msg:            "authSnippets with enableSnippets=true should be valid",
		},
		{
			name: "authSnippets rejected when snippets disabled",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSnippets:    "proxy_set_header X-Custom-Header value;",
			},
			enableSnippets: false,
			expectError:    true,
			msg:            "authSnippets with enableSnippets=false should be rejected",
		},
		{
			name: "empty authSnippets allowed when snippets disabled",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSnippets:    "",
			},
			enableSnippets: false,
			expectError:    false,
			msg:            "empty authSnippets should be valid regardless of enableSnippets",
		},
		{
			name: "empty authSnippets allowed when snippets enabled",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSnippets:    "",
			},
			enableSnippets: true,
			expectError:    false,
			msg:            "empty authSnippets should be valid when enableSnippets=true",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("externalAuth")
			allErrs := validateExternalAuth(test.externalAuth, fieldPath, test.enableSnippets)

			if test.expectError && len(allErrs) == 0 {
				t.Errorf("validateExternalAuth() returned no errors for case that should fail: %v", test.msg)
			} else if !test.expectError && len(allErrs) > 0 {
				t.Errorf("validateExternalAuth() returned errors %v for valid input for the case of %v", allErrs, test.msg)
			}
		})
	}
}

func TestValidatePolicy_ExternalAuthWithSnippets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		policy      *v1.Policy
		cfg         PolicyValidationConfig
		expectError bool
		msg         string
	}{
		{
			name: "externalAuth policy with authSnippets and snippets enabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					ExternalAuth: &v1.ExternalAuth{
						AuthURI:         "/auth",
						AuthServiceName: "auth-svc",
						AuthSnippets:    "proxy_set_header X-Custom-Header value;",
					},
				},
			},
			cfg:         PolicyValidationConfig{EnableSnippets: true},
			expectError: false,
			msg:         "externalAuth policy with authSnippets should pass when snippets are enabled",
		},
		{
			name: "externalAuth policy with authSnippets and snippets disabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					ExternalAuth: &v1.ExternalAuth{
						AuthURI:         "/auth",
						AuthServiceName: "auth-svc",
						AuthSnippets:    "proxy_set_header X-Custom-Header value;",
					},
				},
			},
			cfg:         PolicyValidationConfig{},
			expectError: true,
			msg:         "externalAuth policy with authSnippets should fail when snippets are disabled",
		},
		{
			name: "externalAuth policy without authSnippets and snippets disabled",
			policy: &v1.Policy{
				Spec: v1.PolicySpec{
					ExternalAuth: &v1.ExternalAuth{
						AuthURI:         "/auth",
						AuthServiceName: "auth-svc",
					},
				},
			},
			cfg:         PolicyValidationConfig{},
			expectError: false,
			msg:         "externalAuth policy without authSnippets should pass when snippets are disabled",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePolicy(test.policy, test.cfg)
			if test.expectError && err == nil {
				t.Errorf("ValidatePolicy() returned no error for case: %v", test.msg)
			} else if !test.expectError && err != nil {
				t.Errorf("ValidatePolicy() returned error %v for case: %v", err, test.msg)
			}
		})
	}
}

func TestValidateExternalAuth_SSLFields(t *testing.T) {
	t.Parallel()

	validVerifyDepth := 2

	tests := []struct {
		name         string
		externalAuth *v1.ExternalAuth
		expectError  bool
		msg          string
	}{
		{
			name: "valid SSL configuration with all fields",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        true,
				SSLVerify:         true,
				SSLVerifyDepth:    &validVerifyDepth,
				TrustedCertSecret: "ca-secret",
			},
			expectError: false,
			msg:         "valid SSL configuration with sslEnabled, sslVerify, sslVerifyDepth, and trustedCertSecret",
		},
		{
			name: "valid SSL configuration with sslEnabled only",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				SSLEnabled:      true,
			},
			expectError: false,
			msg:         "SSL enabled without verification is valid",
		},
		{
			name: "sslVerify without sslEnabled should fail",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				SSLEnabled:      false,
				SSLVerify:       true,
			},
			expectError: true,
			msg:         "sslVerify requires sslEnabled to be true",
		},
		{
			name: "trustedCertSecret without sslVerify should fail",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        true,
				SSLVerify:         false,
				TrustedCertSecret: "ca-secret",
			},
			expectError: true,
			msg:         "trustedCertSecret requires sslVerify to be true",
		},
		{
			name: "valid sslEnabled and sslVerify without trustedCertSecret",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				SSLEnabled:      true,
				SSLVerify:       true,
			},
			expectError: false,
			msg:         "sslVerify without trustedCertSecret is valid (uses default CA bundle)",
		},
		{
			name: "valid trustedCertSecret with namespace prefix",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "other-ns/ca-secret",
			},
			expectError: false,
			msg:         "trustedCertSecret with namespace prefix is valid",
		},
		{
			name: "valid sniName with SSL enabled and verify",
			externalAuth: &v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				SSLEnabled:      true,
				SSLVerify:       true,
				SNIName:         "auth.example.com",
			},
			expectError: false,
			msg:         "explicit sniName is valid when sslVerify is enabled",
		},
		{
			name: "trustedCertSecret without sslEnabled should fail",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        false,
				SSLVerify:         false,
				TrustedCertSecret: "ca-secret",
			},
			expectError: true,
			msg:         "trustedCertSecret requires both sslEnabled and sslVerify",
		},
		{
			name: "trustedCertSecret with invalid namespace/name format",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "ns/name/extra",
			},
			expectError: true,
			msg:         "trustedCertSecret with too many slashes should fail",
		},
		{
			name: "trustedCertSecret with invalid namespace",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "INVALID_NS/ca-secret",
			},
			expectError: true,
			msg:         "trustedCertSecret with invalid namespace should fail",
		},
		{
			name: "trustedCertSecret with invalid secret name",
			externalAuth: &v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-svc",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "INVALID_SECRET_NAME",
			},
			expectError: true,
			msg:         "trustedCertSecret with invalid secret name should fail",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fieldPath := field.NewPath("spec").Child("externalAuth")
			allErrs := validateExternalAuth(test.externalAuth, fieldPath, false)
			if test.expectError && len(allErrs) == 0 {
				t.Errorf("validateExternalAuth() returned no errors for case: %v", test.msg)
			} else if !test.expectError && len(allErrs) > 0 {
				t.Errorf("validateExternalAuth() returned errors %v for case: %v", allErrs, test.msg)
			}
		})
	}
}

func TestValidateBundleSource_HTTPS_Valid(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://bundles.example.com/policy.tgz"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestValidateBundleSource_HTTPS_Name_Forbidden(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://bundles.example.com/p.tgz", Name: "Foo"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) == 0 {
		t.Error("expected error for name on HTTPS source")
	}
}

func TestValidateBundleSource_N1C_Valid(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{
		Type: v1.BundleSourceTypeN1C, URL: "https://tenant.console.ves.volterra.io",
		Name: "StrictPolicy", Namespace: "default", Secret: "dataplane-key",
	}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestValidateBundleSource_N1C_MissingName(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeN1C, URL: "https://tenant.console.ves.volterra.io", Namespace: "default"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) == 0 {
		t.Error("expected error for missing name on N1C")
	}
}

func TestValidateBundleSource_N1C_MissingNamespace(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeN1C, URL: "https://tenant.console.ves.volterra.io", Name: "P"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) == 0 {
		t.Error("expected error for missing namespace on N1C")
	}
}

func TestValidateBundleSource_URL_HTTP_Rejected(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "http://example.com/p.tgz"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) == 0 {
		t.Error("expected error for http:// URL")
	}
}

func TestValidateBundleSource_URL_DangerousChars(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p;rm -rf"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) == 0 {
		t.Error("expected error for dangerous chars in URL")
	}
}

func TestValidateBundleSource_PollInterval_TooShort_WhenPollingEnabled(t *testing.T) {
	t.Parallel()
	dur := metav1.Duration{Duration: 30 * time.Second}
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", EnablePolling: true, PollInterval: &dur}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) == 0 {
		t.Error("expected error for pollInterval < 1m when enablePolling is true")
	}
}

func TestValidateBundleSource_PollInterval_TooShort_IgnoredWhenPollingDisabled(t *testing.T) {
	t.Parallel()
	dur := metav1.Duration{Duration: 30 * time.Second}
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", EnablePolling: false, PollInterval: &dur}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) != 0 {
		t.Errorf("expected no error for short pollInterval when enablePolling is false, got: %v", errs)
	}
}

func TestValidateBundleSource_PollInterval_Valid(t *testing.T) {
	t.Parallel()
	dur := metav1.Duration{Duration: 5 * time.Minute}
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", EnablePolling: true, PollInterval: &dur}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestValidateBundleSource_NIM_Valid(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeNIM, URL: "https://nim.example.com", Name: "TestPolicy"}
	if errs := validateBundleSource(bs, field.NewPath("apBundleSource")); len(errs) != 0 {
		t.Errorf("unexpected errors for valid NIM source: %v", errs)
	}
}

func TestValidateWAF_MutualExclusivity_AllThree(t *testing.T) {
	t.Parallel()
	waf := &v1.WAF{
		Enable: true, ApPolicy: "some/policy", ApBundle: "bundle.tgz",
		ApBundleSource: &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz"},
	}
	if errs := validateWAF(waf, field.NewPath("waf")); len(errs) == 0 {
		t.Error("expected error when all three WAF source fields set")
	}
}

func TestValidateWAF_ApBundleSource_N1C_Valid(t *testing.T) {
	t.Parallel()
	waf := &v1.WAF{
		Enable: true,
		ApBundleSource: &v1.BundleSource{
			Type: v1.BundleSourceTypeN1C, URL: "https://tenant.console.ves.volterra.io",
			Name: "Strict", Namespace: "default",
		},
	}
	if errs := validateWAF(waf, field.NewPath("waf")); len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestValidateLogConf_ApLogBundleSource_RequiresBundleMode(t *testing.T) {
	t.Parallel()
	logConf := &v1.SecurityLog{
		ApLogBundleSource: &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/log.tgz"},
		LogDest:           "stderr",
	}
	if errs := validateLogConf(logConf, field.NewPath("securityLogs").Index(0), false); len(errs) == 0 {
		t.Error("expected error: apLogBundleSource requires bundle mode")
	}
}

func TestValidateLogConf_ApLogBundleSource_BundleMode_Valid(t *testing.T) {
	t.Parallel()
	logConf := &v1.SecurityLog{
		ApLogBundleSource: &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/log.tgz"},
		LogDest:           "stderr",
	}
	if errs := validateLogConf(logConf, field.NewPath("securityLogs").Index(0), true); len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestValidateBundleSource_NIM_MissingName(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeNIM, URL: "https://nim.example.com"}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for missing name on NIM")
	}
}

func TestValidateBundleSource_NIM_ForbiddenNamespace(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeNIM, URL: "https://nim.example.com", Name: "TestPolicy", Namespace: "nope"}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for namespace on NIM")
	}
}

func TestValidateBundleSource_EmptyURL(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: ""}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for empty URL")
	}
}

func TestValidateBundleSource_NegativeTimeout(t *testing.T) {
	t.Parallel()
	dur := metav1.Duration{Duration: -5 * time.Second}
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", Timeout: &dur}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for negative timeout")
	}
}

func TestValidateBundleSource_ZeroTimeout(t *testing.T) {
	t.Parallel()
	dur := metav1.Duration{Duration: 0}
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", Timeout: &dur}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for zero timeout")
	}
}

func TestValidateBundleSource_TrustedCertSecretValidated(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", TrustedCertSecret: "INVALID_NAME"}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for invalid trustedCertSecret name")
	}
}

func TestValidateBundleSource_TrustedCertSecretValid(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/p.tgz", TrustedCertSecret: "my-ca-secret"}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
}

func TestValidateBundleSource_VerifyChecksum_NIM_Rejected(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeNIM, URL: "https://nim.example.com", Name: "P", VerifyChecksum: true}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for verifyChecksum on NIM type")
	}
}

func TestValidateBundleSource_VerifyChecksum_N1C_Rejected(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeN1C, URL: "https://example.com", Name: "P", Namespace: "ns", VerifyChecksum: true}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for verifyChecksum on N1C type")
	}
}

func TestValidateBundleSource_DangerousName(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeNIM, URL: "https://nim.example.com", Name: "bad;policy"}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for dangerous chars in name")
	}
}

func TestValidateBundleSource_DangerousNamespace(t *testing.T) {
	t.Parallel()
	bs := &v1.BundleSource{Type: v1.BundleSourceTypeN1C, URL: "https://example.com", Name: "P", Namespace: "ns{bad}"}
	errs := validateBundleSource(bs, field.NewPath("apBundleSource"))
	if len(errs) == 0 {
		t.Error("expected error for dangerous chars in namespace")
	}
}

func TestValidateLogConf_ThreeWayMutualExclusivity(t *testing.T) {
	t.Parallel()
	logConf := &v1.SecurityLog{
		ApLogConf:         "some/logconf",
		ApLogBundleSource: &v1.BundleSource{Type: v1.BundleSourceTypeHTTPS, URL: "https://example.com/log.tgz"},
		LogDest:           "stderr",
	}
	errs := validateLogConf(logConf, field.NewPath("securityLogs").Index(0), true)
	if len(errs) == 0 {
		t.Error("expected error when both apLogConf and apLogBundleSource are set")
	}
}

func TestContainsWhitespace(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  bool
	}{
		{"hello", false},
		{"https://example.com/path", false},
		{"hello world", true},
		{"hello\tworld", true},
		{"hello\nworld", true},
		{"hello\rworld", true},
		{"", false},
	}
	for _, tc := range tests {
		if got := ContainsWhitespace(tc.input); got != tc.want {
			t.Errorf("ContainsWhitespace(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestContainsWhitespaceOrQuotes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  bool
	}{
		{"https://accounts.google.com", false},
		{"https://idp.example.com/realms/master", false},
		{"https://idp.example.com/realms/master\"", true},
		{"https://idp.example.com/realms/master'", true},
		{"https://idp.example.com/realms/master\\", true},
		{"https://idp.example.com/realms/master\t", true},
		{"https://idp.example.com/realms/master\n", true},
		{"https://idp.example.com/realms/master\r", true},
		{"https://idp.example.com/realms/master;inject", true},
		{"https://idp.example.com/realms/${eval}", true},
		{"https://idp.example.com/{block}", true},
		{"https://idp.example.com/`cmd`", true},
		{"", false},
	}
	for _, tc := range tests {
		if got := ContainsWhitespaceOrQuotes(tc.input); got != tc.want {
			t.Errorf("ContainsWhitespaceOrQuotes(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}
