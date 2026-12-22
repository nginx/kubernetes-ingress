package configs

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	api_v1 "k8s.io/api/core/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestGeneratePolicies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ownerDetails := policyOwnerDetails{
		owner:           nil, // nil is OK for the unit test
		ownerNamespace:  "default",
		parentNamespace: "default",
		parentName:      "test",
		ownerName:       "test",
		parentType:      "vs",
	}
	mTLSCertPath := "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crt"
	mTLSCrlPath := "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crl"
	policyOpts := policyOptions{
		tls:            true,
		zoneSync:       false,
		replicas:       2,
		oidcPolicyName: "",
		secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
				Secret: &api_v1.Secret{},
				Path:   mTLSCertPath,
			},
			secrets.RefKey("default/ingress-mtls-secret-crl", secrets.RoleCA): {
				Secret: &api_v1.Secret{
					Data: map[string][]byte{
						"ca.crl": []byte("base64crl"),
					},
				},
				Path:    mTLSCertPath,
				CRLPath: mTLSCrlPath,
			},
			secrets.RefKey("default/egress-mtls-secret", secrets.RoleTLS): {
				Secret: &api_v1.Secret{},
				Path:   "/etc/nginx/secrets/default-egress-mtls-secret",
			},
			secrets.RefKey("default/egress-trusted-ca-secret", secrets.RoleCA): {
				Secret: &api_v1.Secret{},
				Path:   "/etc/nginx/secrets/default-egress-trusted-ca-secret",
			},
			secrets.RefKey("default/egress-trusted-ca-secret-crl", secrets.RoleCA): {
				Secret:  &api_v1.Secret{},
				Path:    mTLSCertPath,
				CRLPath: mTLSCrlPath,
			},
			secrets.RefKey("default/jwt-secret", secrets.RoleJWK): {
				Secret: &api_v1.Secret{},
				Path:   "/etc/nginx/secrets/default-jwt-secret",
			},
			secrets.RefKey("default/htpasswd-secret", secrets.RoleHtpasswd): {
				Secret: &api_v1.Secret{},
				Path:   "/etc/nginx/secrets/default-htpasswd-secret",
			},
			secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
				Secret: &api_v1.Secret{
					Data: map[string][]byte{
						"client-secret": []byte("super_secret_123"),
					},
				},
			},
			secrets.RefKey("default/api-key-secret", secrets.RoleAPIKey): {
				Secret: &api_v1.Secret{
					Data: map[string][]byte{
						"client1": []byte("password"),
					},
				},
			},
			secrets.RefKey("default/api-key-secret-2", secrets.RoleAPIKey): {
				Secret: &api_v1.Secret{
					Data: map[string][]byte{
						"client2": []byte("password2"),
					},
				},
			},
		},
		defaultCABundle: "/etc/ssl/certs/ca-certificate.crt",
		apResources: &appProtectPolicyResources{
			Policies: map[string]string{
				"default/dataguard-alarm": "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
			},
			LogConfs: map[string]string{
				"default/logconf": "/etc/nginx/waf/nac-logconfs/default-logconf",
			},
		},
	}

	tests := []struct {
		policyRefs []conf_v1.PolicyReference
		policies   map[string]*conf_v1.Policy
		context    string
		path       string
		expected   policiesCfg
		msg        string
	}{
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "allow-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/allow-policy": {
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expected: policiesCfg{
				Allow:   []string{"127.0.0.1"},
				Context: ctx,
			},
			msg: "explicit reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name: "allow-policy",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/allow-policy": {
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expected: policiesCfg{
				Allow:   []string{"127.0.0.1"},
				Context: ctx,
			},
			msg: "implicit reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name: "allow-policy-1",
				},
				{
					Name: "allow-policy-2",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/allow-policy-1": {
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
				"default/allow-policy-2": {
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.2"},
						},
					},
				},
			},
			expected: policiesCfg{
				Allow:   []string{"127.0.0.1", "127.0.0.2"},
				Context: ctx,
			},
			msg: "merging",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimit-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							LogLevel: "notice",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				RateLimit: rateLimit{
					Reqs: []version2.LimitReq{
						{
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
					},
					Zones: []version2.LimitReqZone{
						{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
					},
					Options: version2.LimitReqOptions{
						LogLevel:   "notice",
						RejectCode: 503,
					},
				},
			},
			msg: "rate limit reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "connection-limit-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/connection-limit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "connection-limit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						ConnectionLimit: &conf_v1.ConnectionLimit{
							Connections: 10,
							Key:         "total",
							ZoneSize:    "10m",
							RejectCode:  new(503),
							LogLevel:    "error",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				ConnectionLimit: connectionLimit{
					Zones: []version2.LimitConnZone{
						{
							Key:      "total",
							ZoneName: "pol_cl_default_connection-limit-policy_vs_default_test_" + clKeyHashTotal,
							ZoneSize: "10m",
						},
					},
					Conns: []version2.LimitConn{
						{
							ZoneName:    "pol_cl_default_connection-limit-policy_vs_default_test_" + clKeyHashTotal,
							Connections: 10,
						},
					},
					Options: version2.LimitConnOptions{
						LogLevel:   "error",
						RejectCode: 503,
					},
				},
			},
			msg: "connection limit reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimit-policy",
					Namespace: "default",
				},
				{
					Name:      "connection-limit-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
						},
					},
				},
				"default/connection-limit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "connection-limit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						ConnectionLimit: &conf_v1.ConnectionLimit{
							Connections: 10,
							Key:         "${binary_remote_addr}",
							ZoneSize:    "10m",
							RejectCode:  new(503),
							LogLevel:    "error",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				RateLimit: rateLimit{
					Reqs: []version2.LimitReq{
						{
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
					},
					Zones: []version2.LimitReqZone{
						{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
					},
					Options: version2.LimitReqOptions{
						LogLevel:   "error",
						RejectCode: 503,
					},
				},
				ConnectionLimit: connectionLimit{
					Zones: []version2.LimitConnZone{
						{
							Key:      "${binary_remote_addr}",
							ZoneName: "pol_cl_default_connection-limit-policy_vs_default_test_" + clKeyHashBinaryRemoteAddr,
							ZoneSize: "10m",
						},
					},
					Conns: []version2.LimitConn{
						{
							ZoneName:    "pol_cl_default_connection-limit-policy_vs_default_test_" + clKeyHashBinaryRemoteAddr,
							Connections: 10,
						},
					},
					Options: version2.LimitConnOptions{
						LogLevel:   "error",
						RejectCode: 503,
					},
				},
			},
			msg: "rate limit and connection limit references",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimit-policy",
					Namespace: "default",
				},
				{
					Name:      "rateLimit-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
						},
					},
				},
				"default/rateLimit-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test2",
							ZoneSize: "20M",
							Rate:     "20r/s",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				RateLimit: rateLimit{
					Zones: []version2.LimitReqZone{
						{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
						{
							Key:      "test2",
							ZoneSize: "20M",
							Rate:     "20r/s",
							ZoneName: "pol_rl_default_rateLimit_policy2_default_test_vs",
						},
					},
					Options: version2.LimitReqOptions{
						LogLevel:   "error",
						RejectCode: 503,
					},
					Reqs: []version2.LimitReq{
						{
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
						{
							ZoneName: "pol_rl_default_rateLimit_policy2_default_test_vs",
						},
					},
				},
			},
			msg: "multi rate limit reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimitScale-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimitScale-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimitScale-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							LogLevel: "notice",
							Scale:    true,
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				RateLimit: rateLimit{
					Zones: []version2.LimitReqZone{
						{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "5r/s",
							ZoneName: "pol_rl_default_rateLimitScale_policy_default_test_vs",
						},
					},
					Options: version2.LimitReqOptions{
						LogLevel:   "notice",
						RejectCode: 503,
					},
					Reqs: []version2.LimitReq{
						{
							ZoneName: "pol_rl_default_rateLimitScale_policy_default_test_vs",
						},
					},
				},
			},
			msg: "rate limit reference with scale",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimit-basic-policy",
					Namespace: "default",
				},
				{
					Name:      "rateLimit-premium-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimit-basic-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-basic-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "$apikey_client_name",
							ZoneSize: "10M",
							Rate:     "10r/s",
							LogLevel: "notice",
							Condition: &conf_v1.RateLimitCondition{
								Variables: &[]conf_v1.VariableCondition{
									{
										Name:  "$apikey_client_name",
										Match: "basic",
									},
								},
								Default: true,
							},
						},
					},
				},
				"default/rateLimit-premium-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-premium-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "$apikey_client_name",
							ZoneSize: "10M",
							Rate:     "100r/s",
							LogLevel: "notice",
							Condition: &conf_v1.RateLimitCondition{
								Variables: &[]conf_v1.VariableCondition{
									{
										Name:  "$apikey_client_name",
										Match: "premium",
									},
								},
							},
						},
					},
				},
			},
			context: "route",
			path:    "/coffee",
			expected: policiesCfg{
				Context: ctx,
				RateLimit: rateLimit{
					Zones: []version2.LimitReqZone{
						{
							Key:           "$pol_rl_default_rateLimit_basic_policy_default_test_vs",
							ZoneSize:      "10M",
							Rate:          "10r/s",
							ZoneName:      "pol_rl_default_rateLimit_basic_policy_default_test_vs",
							GroupValue:    `"basic"`,
							GroupVariable: "$rl_default_test_vs_variable_apikey_client_name_route_L2NvZmZlZQ",
							PolicyValue:   "rl_default_test_vs_match_ratelimit_basic_policy",
							PolicyResult:  "$apikey_client_name",
							GroupSource:   "$apikey_client_name",
							GroupDefault:  true,
						},
						{
							Key:           "$pol_rl_default_rateLimit_premium_policy_default_test_vs",
							ZoneSize:      "10M",
							Rate:          "100r/s",
							ZoneName:      "pol_rl_default_rateLimit_premium_policy_default_test_vs",
							GroupValue:    `"premium"`,
							GroupVariable: "$rl_default_test_vs_variable_apikey_client_name_route_L2NvZmZlZQ",
							PolicyValue:   "rl_default_test_vs_match_ratelimit_premium_policy",
							PolicyResult:  "$apikey_client_name",
							GroupSource:   "$apikey_client_name",
						},
					},
					Options: version2.LimitReqOptions{
						LogLevel:   "notice",
						RejectCode: 503,
					},
					Reqs: []version2.LimitReq{
						{
							ZoneName: "pol_rl_default_rateLimit_basic_policy_default_test_vs",
						},
						{
							ZoneName: "pol_rl_default_rateLimit_premium_policy_default_test_vs",
						},
					},
					GroupMaps: []version2.Map{
						{
							Source:   "$apikey_client_name",
							Variable: "$rl_default_test_vs_variable_apikey_client_name_route_L2NvZmZlZQ",
							Parameters: []version2.Parameter{
								{Value: `"premium"`, Result: "rl_default_test_vs_match_ratelimit_premium_policy"},
								{Value: `"basic"`, Result: "rl_default_test_vs_match_ratelimit_basic_policy"},
								{Value: "default", Result: "rl_default_test_vs_match_ratelimit_basic_policy"},
							},
						},
					},
					PolicyGroupMaps: []version2.Map{
						{
							Source:   "$rl_default_test_vs_variable_apikey_client_name_route_L2NvZmZlZQ",
							Variable: "$pol_rl_default_rateLimit_basic_policy_default_test_vs",
							Parameters: []version2.Parameter{
								{Value: "default", Result: "''"},
								{Value: "rl_default_test_vs_match_ratelimit_basic_policy", Result: "Val$apikey_client_name"},
							},
						},
						{
							Source:   "$rl_default_test_vs_variable_apikey_client_name_route_L2NvZmZlZQ",
							Variable: "$pol_rl_default_rateLimit_premium_policy_default_test_vs",
							Parameters: []version2.Parameter{
								{Value: "default", Result: "''"},
								{Value: "rl_default_test_vs_match_ratelimit_premium_policy", Result: "Val$apikey_client_name"},
							},
						},
					},
				},
			},
			msg: "tiered rate limits",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:  "My Test API",
							Secret: "jwt-secret",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Secret: "/etc/nginx/secrets/default-jwt-secret",
						Realm:  "My Test API",
					},
					JWKSEnabled: false,
				},
			},
			msg: "jwt reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:    "My Test API",
							JwksURI:  "https://idp.example.com:443/keys",
							KeyCache: "1h",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Key:   "default/jwt-policy-2",
						Realm: "My Test API",
						JwksURI: version2.JwksURI{
							JwksScheme:     "https",
							JwksHost:       "idp.example.com",
							JwksPort:       "443",
							JwksPath:       "/keys",
							JwksSNIName:    "",
							JwksSNIEnabled: false,
							SSLVerify:      false,
							TrustedCert:    "",
							SSLVerifyDepth: 1,
						},
						KeyCache: "1h",
					},
					JWKSEnabled: true,
				},
			},
			msg: "Basic jwks example",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:    "My Test API",
							JwksURI:  "https://idp.example.com/keys",
							KeyCache: "1h",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Key:   "default/jwt-policy-2",
						Realm: "My Test API",
						JwksURI: version2.JwksURI{
							JwksScheme:     "https",
							JwksHost:       "idp.example.com",
							JwksPort:       "",
							JwksPath:       "/keys",
							JwksSNIName:    "",
							JwksSNIEnabled: false,
							SSLVerify:      false,
							TrustedCert:    "",
							SSLVerifyDepth: 1,
						},
						KeyCache: "1h",
					},
					JWKSEnabled: true,
				},
			},
			msg: "Basic jwks example, no port in JwksURI",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy-refresh",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy-refresh": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-refresh",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:         "My Test API",
							JwksURI:       "https://idp.example.com/keys",
							KeyCache:      "1h",
							RefreshOnMiss: true,
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Key:   "default/jwt-policy-refresh",
						Realm: "My Test API",
						JwksURI: version2.JwksURI{
							JwksScheme:     "https",
							JwksHost:       "idp.example.com",
							JwksPort:       "",
							JwksPath:       "/keys",
							JwksSNIName:    "",
							JwksSNIEnabled: false,
							SSLVerify:      false,
							TrustedCert:    "",
							SSLVerifyDepth: 1,
						},
						KeyCache:      "1h",
						RefreshOnMiss: true,
					},
					JWKSEnabled: true,
				},
			},
			msg: "JWKS example with refreshOnMiss enabled",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy-spaced-keycache",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy-spaced-keycache": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-spaced-keycache",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:         "My Test API",
							JwksURI:       "https://idp.example.com/keys",
							KeyCache:      "0h 30m",
							RefreshOnMiss: true,
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Key:   "default/jwt-policy-spaced-keycache",
						Realm: "My Test API",
						JwksURI: version2.JwksURI{
							JwksScheme:     "https",
							JwksHost:       "idp.example.com",
							JwksPort:       "",
							JwksPath:       "/keys",
							JwksSNIName:    "",
							JwksSNIEnabled: false,
							SSLVerify:      false,
							TrustedCert:    "",
							SSLVerifyDepth: 1,
						},
						KeyCache:      "0h30m",
						RefreshOnMiss: true,
					},
					JWKSEnabled: true,
				},
			},
			msg: "JWKS example with spaced keyCache and refreshOnMiss enabled normalizes keyCache",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "basic-auth-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/basic-auth-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Realm:  "My Test API",
							Secret: "htpasswd-secret",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				BasicAuth: &version2.BasicAuth{
					Secret: "/etc/nginx/secrets/default-htpasswd-secret",
					Realm:  "My Test API",
				},
			},
			msg: "basic auth reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
							VerifyClient:     "off",
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				Context: ctx,
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   mTLSCertPath,
					VerifyClient: "off",
					VerifyDepth:  1,
				},
			},
			msg: "ingressMTLS reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy-crl",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy-crl": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy-crl",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret-crl",
							VerifyClient:     "off",
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				Context: ctx,
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   mTLSCertPath,
					ClientCrl:    mTLSCrlPath,
					VerifyClient: "off",
					VerifyDepth:  1,
				},
			},
			msg: "ingressMTLS reference with ca.crl field in secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy-crl",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy-crl": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy-crl",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
							CrlFileName:      "default-ingress-mtls-secret-ca.crl",
							VerifyClient:     "off",
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				Context: ctx,
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   mTLSCertPath,
					ClientCrl:    mTLSCrlPath,
					VerifyClient: "off",
					VerifyDepth:  1,
				},
			},
			msg: "ingressMTLS reference with crl field in policy",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret:         "egress-mtls-secret",
							ServerName:        true,
							SessionReuse:      new(false),
							TrustedCertSecret: "egress-trusted-ca-secret",
						},
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				Context: ctx,
				EgressMTLS: &version2.EgressMTLS{
					Certificate:    "/etc/nginx/secrets/default-egress-mtls-secret",
					CertificateKey: "/etc/nginx/secrets/default-egress-mtls-secret",
					Ciphers:        "DEFAULT",
					Protocols:      "TLSv1 TLSv1.1 TLSv1.2",
					ServerName:     true,
					SessionReuse:   false,
					VerifyDepth:    1,
					VerifyServer:   false,
					TrustedCert:    "/etc/nginx/secrets/default-egress-trusted-ca-secret",
					SSLName:        "$proxy_host",
				},
			},
			msg: "egressMTLS reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret:         "egress-mtls-secret",
							ServerName:        true,
							SessionReuse:      new(false),
							TrustedCertSecret: "egress-trusted-ca-secret-crl",
						},
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				Context: ctx,
				EgressMTLS: &version2.EgressMTLS{
					Certificate:    "/etc/nginx/secrets/default-egress-mtls-secret",
					CertificateKey: "/etc/nginx/secrets/default-egress-mtls-secret",
					Ciphers:        "DEFAULT",
					Protocols:      "TLSv1 TLSv1.1 TLSv1.2",
					ServerName:     true,
					SessionReuse:   false,
					VerifyDepth:    1,
					VerifyServer:   false,
					TrustedCert:    mTLSCertPath,
					SSLName:        "$proxy_host",
				},
			},
			msg: "egressMTLS with crt and crl",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							AuthEndpoint:          "http://example.com/auth",
							TokenEndpoint:         "http://example.com/token",
							JWKSURI:               "http://example.com/jwks",
							ClientID:              "client-id",
							ClientSecret:          "oidc-secret",
							Scope:                 "scope",
							RedirectURI:           "/redirect",
							ZoneSyncLeeway:        new(20),
							AccessTokenEnable:     true,
							EndSessionEndpoint:    "http://example.com/logout",
							PostLogoutRedirectURI: "/_logout",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				OIDC: &version2.OIDC{
					AuthEndpoint:          "http://example.com/auth",
					TokenEndpoint:         "http://example.com/token",
					JwksURI:               "http://example.com/jwks",
					ClientID:              "client-id",
					ClientSecret:          "super_secret_123",
					Scope:                 "scope",
					RedirectURI:           "/redirect",
					EndSessionEndpoint:    "http://example.com/logout",
					PostLogoutRedirectURI: "/_logout",
					ZoneSyncLeeway:        20,
					AccessTokenEnable:     true,
					VerifyDepth:           1,
					CAFile:                "/etc/ssl/certs/ca-certificate.crt",
					PolicyName:            "default/oidc-policy",
				},
			},
			msg: "oidc reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:         "https://accounts.google.com",
							ClientID:       "my-client-id",
							ClientSecret:   "oidc-secret",
							Scope:          "openid+profile",
							RedirectURI:    "/callback",
							LogoutURI:      "/logout",
							SessionTimeout: "4h",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				OIDCProvider: &version2.OIDCProvider{
					Name:                 "oidc_default_oidc_native_policy_default_test_vs",
					PolicyKey:            "default/oidc-native-policy",
					Issuer:               "https://accounts.google.com",
					ClientID:             "my-client-id",
					ClientSecret:         "super_secret_123",
					Scope:                "openid profile",
					RedirectURI:          "/callback",
					CookieName:           "NGX_OIDC_oidc_default_oidc_native_policy_default_test_vs",
					SessionStore:         "oidc_sessions_oidc_default_oidc_native_policy_default_test_vs",
					LogoutURI:            "/logout",
					SessionTimeout:       "4h",
					SSLTrustedCert:       "/etc/ssl/certs/ca-certificate.crt",
					SSLVerify:            true,
					SSLName:              "",
					SSLVerifyDepth:       1,
					ProxyLocation:        "/_oidc_idp_oidc_default_oidc_native_policy_default_test_vs",
					ProxyBufferSize:      "32k",
					ProxyTrustedCertPath: "/etc/ssl/certs/ca-certificate.crt",
				},
			},
			msg: "oidcNative reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-minimal",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-minimal": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-minimal",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:   "https://keycloak.example.com/realms/master",
							ClientID: "nginx-plus",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				OIDCProvider: &version2.OIDCProvider{
					Name:                 "oidc_default_oidc_native_minimal_default_test_vs",
					PolicyKey:            "default/oidc-native-minimal",
					Issuer:               "https://keycloak.example.com/realms/master",
					ClientID:             "nginx-plus",
					RedirectURI:          "/oidc_callback_oidc_default_oidc_native_minimal_default_test_vs",
					CookieName:           "NGX_OIDC_oidc_default_oidc_native_minimal_default_test_vs",
					SessionStore:         "oidc_sessions_oidc_default_oidc_native_minimal_default_test_vs",
					SSLTrustedCert:       "/etc/ssl/certs/ca-certificate.crt",
					SSLVerify:            true,
					SSLName:              "",
					SSLVerifyDepth:       1,
					ProxyLocation:        "/_oidc_idp_oidc_default_oidc_native_minimal_default_test_vs",
					ProxyBufferSize:      "32k",
					ProxyTrustedCertPath: "/etc/ssl/certs/ca-certificate.crt",
				},
			},
			msg: "oidcNative minimal reference without secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-full",
					Namespace: "default",
				},
			},
			policies: func() map[string]*conf_v1.Policy {
				sslVerifyTrue := true
				sslVerifyDepth := 3
				return map[string]*conf_v1.Policy{
					"default/oidc-native-full": {
						ObjectMeta: meta_v1.ObjectMeta{
							Name:      "oidc-native-full",
							Namespace: "default",
						},
						Spec: conf_v1.PolicySpec{
							OIDCNative: &conf_v1.OIDCNative{
								Issuer:                "https://keycloak.example.com/realms/master",
								ClientID:              "nginx-plus",
								ClientSecret:          "oidc-secret",
								ConfigURL:             "https://keycloak.example.com/realms/master/.well-known/openid-configuration",
								Scope:                 "openid+profile+email",
								RedirectURI:           "/oidc_callback",
								CookieName:            "MY_SESSION",
								ExtraAuthArgs:         "prompt=login",
								PKCE:                  "on",
								LogoutURI:             "/logout",
								PostLogoutRedirectURI: "/_logout",
								FrontChannelLogoutURI: "/frontchannel_logout",
								LogoutTokenHint:       true,
								SessionTimeout:        "8h",
								UserInfoEnable:        true,
								TrustedCertSecret:     "ingress-mtls-secret-crl",
								SSLName:               "custom-sni.example.com",
								SSLVerify:             &sslVerifyTrue,
								SSLVerifyDepth:        &sslVerifyDepth,
								ProxyBufferSize:       "16k",
							},
						},
					},
				}
			}(),
			expected: policiesCfg{
				Context: ctx,
				OIDCProvider: &version2.OIDCProvider{
					Name:          "oidc_default_oidc_native_full_default_test_vs",
					PolicyKey:     "default/oidc-native-full",
					Issuer:        "https://keycloak.example.com/realms/master",
					ClientID:      "nginx-plus",
					ClientSecret:  "super_secret_123",
					ConfigURL:     "https://keycloak.example.com/realms/master/.well-known/openid-configuration",
					Scope:         "openid profile email",
					RedirectURI:   "/oidc_callback",
					CookieName:    "MY_SESSION",
					ExtraAuthArgs: "prompt=login",
					PKCE:          "on",
					LogoutURI:     "/logout",
					PostLogoutURI: "/_logout",
					PostLogoutLocation: &version2.AuthOIDCReturnLocation{
						Path:        "/_logout",
						DefaultType: "text/plain",
						Return: version2.Return{
							Code: 200,
							Text: "You have been logged out.\n",
						},
					},
					FrontChannelLogoutURI: "/frontchannel_logout",
					LogoutTokenHint:       true,
					SessionStore:          "oidc_sessions_oidc_default_oidc_native_full_default_test_vs",
					SessionTimeout:        "8h",
					UserInfoEnable:        true,
					SSLTrustedCert:        "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crt",
					SSLCrl:                "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crl",
					SSLVerify:             true,
					SSLName:               "custom-sni.example.com",
					SSLVerifyDepth:        3,
					ProxyLocation:         "/_oidc_idp_oidc_default_oidc_native_full_default_test_vs",
					ProxyBufferSize:       "16k",
					ProxyTrustedCertPath:  "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crt",
				},
			},
			msg: "oidcNative full reference with all fields, trusted CA + CRL, and custom SSL settings",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "hsts-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/hsts-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "hsts-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						HSTS: &conf_v1.HSTS{
							MaxAge:            new(2592000),
							IncludeSubDomains: true,
							BehindProxy:       true,
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				Context: ctx,
				HSTS: &version2.HSTS{
					MaxAge:            2592000,
					IncludeSubDomains: true,
					BehindProxy:       true,
				},
			},
			msg: "hsts reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "api-key-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/api-key-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
								Query:  []string{"api-key"},
							},
							ClientSecret: "api-key-secret",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				APIKey: apiKeyAuth{
					Key: &version2.APIKey{
						Header:  []string{"X-API-Key"},
						Query:   []string{"api-key"},
						MapName: "apikey_auth_client_name_default_test_vs_api_key_policy",
					},
					Enabled:   true,
					ClientMap: nil,
					Clients: []apiKeyClient{
						{
							ClientID:  "client1",
							HashedKey: "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
						},
					},
				},
			},
			msg: "api key reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "api-key-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/api-key-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
								Query:  []string{"api-key"},
							},
							ClientSecret: "api-key-secret",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				APIKey: apiKeyAuth{
					Key: &version2.APIKey{
						Header:  []string{"X-API-Key"},
						Query:   []string{"api-key"},
						MapName: "apikey_auth_client_name_default_test_vs_api_key_policy",
					},
					Enabled:   true,
					ClientMap: nil,
					Clients: []apiKeyClient{
						{
							ClientID:  "client1",
							HashedKey: "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
						},
					},
				},
			},
			msg: "api key same secrets for different policies",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "waf-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/waf-policy": {
					Spec: conf_v1.PolicySpec{
						WAF: &conf_v1.WAF{
							Enable:   true,
							ApPolicy: "default/dataguard-alarm",
							SecurityLog: &conf_v1.SecurityLog{
								Enable:    true,
								ApLogConf: "default/logconf",
								LogDest:   "syslog:server=127.0.0.1:514",
							},
						},
					},
				},
			},
			context: "route",
			path:    "/coffee",
			expected: policiesCfg{
				Context: ctx,
				WAF: &version2.WAF{
					Enable:              "on",
					ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
					ApSecurityLogEnable: true,
					ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf syslog:server=127.0.0.1:514"},
				},
			},
			msg: "WAF reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "cache-policy-basic",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cache-policy-basic": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cache-policy-basic",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						Cache: &conf_v1.Cache{
							CacheZoneName: "basic-cache",
							CacheZoneSize: "10m",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				Cache: &version2.Cache{
					ZoneName: "default_test_vs_basic-cache",
					ZoneSize: "10m",
					Valid:    map[string]string{},
					CacheKey: "$scheme$proxy_host$request_uri",
				},
			},
			msg: "basic cache policy reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "cache-policy-full",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cache-policy-full": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cache-policy-full",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						Cache: &conf_v1.Cache{
							CacheZoneName:         "full-cache",
							CacheZoneSize:         "100m",
							AllowedCodes:          []intstr.IntOrString{intstr.FromString("any")},
							AllowedMethods:        []string{"GET", "HEAD", "POST"},
							Time:                  "1h",
							OverrideUpstreamCache: true,
							Levels:                "1:2",
							Inactive:              "2d",
							UseTempPath:           false,
							MaxSize:               "5g",
							MinFree:               "500m",
							Manager: &conf_v1.CacheManager{
								Files:     &[]int{1000}[0],
								Sleep:     "50ms",
								Threshold: "150ms",
							},
							CacheKey:              "$scheme$proxy_host$request_uri$is_args$args",
							CacheUseStale:         []string{"error", "timeout", "invalid_header", "updating", "http_500", "http_502", "http_503"},
							CacheRevalidate:       true,
							CacheBackgroundUpdate: true,
							CacheMinUses:          &[]int{3}[0],
							Lock: &conf_v1.CacheLock{
								Enable:  true,
								Timeout: "10s",
								Age:     "30s",
							},
							CachePurgeAllow: []string{"127.0.0.1", "10.0.0.0/8"},
							Conditions: &conf_v1.CacheConditions{
								NoCache: []string{"$http_pragma", "$http_authorization"},
								Bypass:  []string{"$cookie_nocache", "$arg_nocache", "$arg_comment"},
							},
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				Cache: &version2.Cache{
					ZoneName:              "default_test_vs_full-cache",
					ZoneSize:              "100m",
					Time:                  "1h",
					Valid:                 map[string]string{"any": "1h"},
					AllowedMethods:        []string{"GET", "HEAD", "POST"},
					OverrideUpstreamCache: true,
					Levels:                "1:2",
					Inactive:              "2d",
					UseTempPath:           false,
					MaxSize:               "5g",
					MinFree:               "500m",
					ManagerFiles:          &[]int{1000}[0],
					ManagerSleep:          "50ms",
					ManagerThreshold:      "150ms",
					CacheKey:              "$scheme$proxy_host$request_uri$is_args$args",
					CacheUseStale:         []string{"error", "timeout", "invalid_header", "updating", "http_500", "http_502", "http_503"},
					CacheRevalidate:       true,
					CacheBackgroundUpdate: true,
					CacheMinUses:          &[]int{3}[0],
					CacheLock:             true,
					CacheLockTimeout:      "10s",
					CacheLockAge:          "30s",
					CachePurgeAllow:       []string{"127.0.0.1", "10.0.0.0/8"},
					NoCacheConditions:     []string{"$http_pragma", "$http_authorization"},
					CacheBypassConditions: []string{"$cookie_nocache", "$arg_nocache", "$arg_comment"},
				},
			},
			msg: "full cache policy with all options",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "cache-policy-status-codes",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cache-policy-status-codes": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cache-policy-status-codes",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						Cache: &conf_v1.Cache{
							CacheZoneName: "status-cache",
							CacheZoneSize: "50m",
							AllowedCodes: []intstr.IntOrString{
								intstr.FromInt(200),
								intstr.FromInt(301),
								intstr.FromInt(404),
							},
							Time: "30m",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				Cache: &version2.Cache{
					ZoneName: "default_test_vs_status-cache",
					ZoneSize: "50m",
					Time:     "30m",
					Valid: map[string]string{
						"200": "30m",
						"301": "30m",
						"404": "30m",
					},
					CacheKey: "$scheme$proxy_host$request_uri",
				},
			},
			msg: "cache policy with specific status codes",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "cache-policy-methods",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cache-policy-methods": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cache-policy-methods",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						Cache: &conf_v1.Cache{
							CacheZoneName:  "methods-cache",
							CacheZoneSize:  "25m",
							AllowedMethods: []string{"GET", "HEAD"},
							Levels:         "2:2",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				Cache: &version2.Cache{
					ZoneName:       "default_test_vs_methods-cache",
					ZoneSize:       "25m",
					Valid:          map[string]string{},
					AllowedMethods: []string{"GET", "HEAD"},
					Levels:         "2:2",
					CacheKey:       "$scheme$proxy_host$request_uri",
				},
			},
			msg: "cache policy with allowed methods and levels",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "cache-policy-purge",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cache-policy-purge": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cache-policy-purge",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						Cache: &conf_v1.Cache{
							CacheZoneName:   "purge-cache",
							CacheZoneSize:   "75m",
							CachePurgeAllow: []string{"192.168.1.0/24", "10.0.0.1"},
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				Cache: &version2.Cache{
					ZoneName:        "default_test_vs_purge-cache",
					ZoneSize:        "75m",
					Valid:           map[string]string{},
					CachePurgeAllow: []string{"192.168.1.0/24", "10.0.0.1"},
					CacheKey:        "$scheme$proxy_host$request_uri",
				},
			},
			msg: "cache policy with purge allow IPs",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name: "cache-policy-implicit",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cache-policy-implicit": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cache-policy-implicit",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						Cache: &conf_v1.Cache{
							CacheZoneName: "implicit-cache",
							CacheZoneSize: "15m",
							Time:          "45m",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				Cache: &version2.Cache{
					ZoneName: "default_test_vs_implicit-cache",
					ZoneSize: "15m",
					Time:     "45m",
					Valid:    map[string]string{},
					CacheKey: "$scheme$proxy_host$request_uri",
				},
			},
			msg: "implicit cache policy reference",
		},
	}

	vsc := newVirtualServerConfigurator(&ConfigParams{Context: ctx}, false, false, &StaticConfigParams{}, false, &fakeBV)
	// required to test the scaling of the ratelimit
	vsc.IngressControllerReplicas = 2

	for _, tc := range tests {
		t.Run(tc.msg, func(t *testing.T) {
			result, warnings := generatePolicies(ctx, ownerDetails, tc.policyRefs, tc.policies, tc.context, tc.path, policyOpts, vsc.bundleValidator, nil)

			result.BundleValidator = nil

			if diff := cmp.Diff(tc.expected, result, cmpopts.IgnoreFields(policiesCfg{}, "Context")); diff != "" {
				t.Error(diff)
			}
			if len(warnings) > 0 {
				t.Errorf("generatePolicies() returned unexpected warnings %v for the case of %s", warnings, tc.msg)
			}
		})
	}
}

func TestAddCORSConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cors     *conf_v1.CORS
		expected policiesCfg
	}{
		{
			name: "single origin CORS",
			cors: &conf_v1.CORS{
				AllowOrigin:  []string{"https://example.com"},
				AllowMethods: []string{"GET", "POST"},
				AllowHeaders: []string{"Content-Type", "Authorization"},
				MaxAge:       new(3600),
			},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "https://example.com"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type, Authorization"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Max-Age", Value: "3600"}, Always: true},
				},
				CORSMap: nil,
			},
		},
		{
			name: "wildcard CORS without credentials",
			cors: &conf_v1.CORS{
				AllowOrigin:  []string{"*"},
				AllowMethods: []string{"GET", "POST", "OPTIONS"},
			},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "*"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, OPTIONS"}, Always: true},
				},
				CORSMap: nil,
			},
		},
		{
			name: "multiple origins with credentials",
			cors: &conf_v1.CORS{
				AllowOrigin:      []string{"https://app.example.com", "https://admin.example.com"},
				AllowMethods:     []string{"GET", "POST", "PUT", "DELETE"},
				AllowHeaders:     []string{"Content-Type"},
				ExposeHeaders:    []string{"X-Total-Count"},
				AllowCredentials: new(true),
				MaxAge:           new(86400),
			},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, PUT, DELETE"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Credentials", Value: "true"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Expose-Headers", Value: "X-Total-Count"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Max-Age", Value: "86400"}, Always: true},
				},
				CORSMap: &version2.Map{
					Source:   "$http_origin",
					Variable: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy",
					Parameters: []version2.Parameter{
						{Value: "default", Result: `""`},
						{Value: `"https://app.example.com"`, Result: "https://app.example.com"},
						{Value: `"https://admin.example.com"`, Result: "https://admin.example.com"},
					},
				},
			},
		},
		{
			name: "empty CORS policy",
			cors: &conf_v1.CORS{},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{}, // Will be overwritten with empty slice
				CORSMap:     nil,
			},
		},
		{
			name: "single wildcard subdomain CORS",
			cors: &conf_v1.CORS{
				AllowOrigin:  []string{"https://*.example.com"},
				AllowMethods: []string{"GET", "POST"},
			},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST"}, Always: true},
				},
				CORSMap: &version2.Map{
					Source:   "$http_origin",
					Variable: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy",
					Parameters: []version2.Parameter{
						{Value: "default", Result: `""`},
						{Value: "~^https://[^.]+\\.example\\.com$", Result: "$http_origin"},
					},
				},
			},
		},
		{
			name: "mixed exact and wildcard origins",
			cors: &conf_v1.CORS{
				AllowOrigin:  []string{"https://api.example.com", "https://*.dev.example.com"},
				AllowMethods: []string{"GET", "POST", "PUT"},
				AllowHeaders: []string{"Content-Type", "Authorization"},
			},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, PUT"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type, Authorization"}, Always: true},
				},
				CORSMap: &version2.Map{
					Source:   "$http_origin",
					Variable: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy",
					Parameters: []version2.Parameter{
						{Value: "default", Result: `""`},
						{Value: `"https://api.example.com"`, Result: "https://api.example.com"},
						{Value: "~^https://[^.]+\\.dev\\.example\\.com$", Result: "$http_origin"},
					},
				},
			},
		},
		{
			name: "HTTP wildcard subdomain CORS",
			cors: &conf_v1.CORS{
				AllowOrigin: []string{"http://*.localhost.dev"},
			},
			expected: policiesCfg{
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy"}, Always: true},
				},
				CORSMap: &version2.Map{
					Source:   "$http_origin",
					Variable: "$cors_origin_default_test_vs_vs_default_cors_policy_default_cors_policy",
					Parameters: []version2.Parameter{
						{Value: "default", Result: `""`},
						{Value: "~^http://[^.]+\\.localhost\\.dev$", Result: "$http_origin"},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			config := &policiesCfg{}
			polKey := "default/cors-policy"
			res := config.addCORSConfig(test.cors, polKey, policyOwnerDetails{
				parentNamespace: "default",
				parentName:      "test-vs",
				ownerNamespace:  "default",
				ownerName:       "cors-policy",
				parentType:      "vs",
			})

			// Check that no validation errors occurred
			if len(res.warnings) > 0 {
				t.Errorf("Unexpected warnings: %v", res.warnings)
			}

			// Compare CORS headers - handle nil vs empty slice
			expectedCORS := test.expected.CORSHeaders
			actualCORS := config.CORSHeaders

			// For empty CORS policy
			if test.name == "empty CORS policy" {
				if len(actualCORS) != 0 || len(expectedCORS) != 0 {
					t.Errorf("Expected both CORS headers to be empty, but got actual=%d expected=%d", len(actualCORS), len(expectedCORS))
				}
			} else {
				if diff := cmp.Diff(expectedCORS, actualCORS); diff != "" {
					t.Errorf("CORS headers mismatch (-want +got):\n%s", diff)
				}
			}

			// Compare CORS map
			if diff := cmp.Diff(test.expected.CORSMap, config.CORSMap); diff != "" {
				t.Errorf("CORS map mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGenerateCORSPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	tests := []struct {
		name       string
		owner      policyOwnerDetails
		path       string
		policyRefs []conf_v1.PolicyReference
		policies   map[string]*conf_v1.Policy
		expected   policiesCfg
		msg        string
	}{
		{
			name: "VirtualServer with single origin CORS policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "default",
				ownerName:       "test-vs",
				parentNamespace: "default",
				parentName:      "test-vs",
				parentType:      "vs",
			},
			path: "/",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "cors-policy", Namespace: "default"},
			},
			policies: map[string]*conf_v1.Policy{
				"default/cors-policy": {
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{
							AllowOrigin:  []string{"https://trusted.example.com"},
							AllowMethods: []string{"GET", "POST"},
							AllowHeaders: []string{"Content-Type"},
							MaxAge:       new(3600),
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "https://trusted.example.com"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Max-Age", Value: "3600"}, Always: true},
				},
			},
			msg: "VirtualServer CORS policy with single origin",
		},
		{
			name: "VirtualServer with multiple origins CORS policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "default",
				ownerName:       "test-vs",
				parentNamespace: "default",
				parentName:      "test-vs",
				parentType:      "vs",
			},
			path: "/",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "multi-origin-cors"},
			},
			policies: map[string]*conf_v1.Policy{
				"default/multi-origin-cors": {
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{
							AllowOrigin:      []string{"https://app.example.com", "https://admin.example.com"},
							AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
							AllowHeaders:     []string{"Content-Type", "Authorization", "X-Requested-With"},
							ExposeHeaders:    []string{"X-Total-Count", "X-RateLimit-Remaining"},
							AllowCredentials: new(true),
							MaxAge:           new(86400),
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_test_vs_vs_default_multi_origin_cors"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, PUT, DELETE, OPTIONS"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type, Authorization, X-Requested-With"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Credentials", Value: "true"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Expose-Headers", Value: "X-Total-Count, X-RateLimit-Remaining"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Max-Age", Value: "86400"}, Always: true},
				},
				CORSMap: &version2.Map{
					Source:   "$http_origin",
					Variable: "$cors_origin_default_test_vs_vs_default_multi_origin_cors",
					Parameters: []version2.Parameter{
						{Value: "default", Result: `""`},
						{Value: `"https://app.example.com"`, Result: "https://app.example.com"},
						{Value: `"https://admin.example.com"`, Result: "https://admin.example.com"},
					},
				},
			},
			msg: "VirtualServer CORS policy with multiple origins generates map",
		},
		{
			name: "VirtualServer with wildcard CORS policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "default",
				ownerName:       "test-vs",
				parentNamespace: "default",
				parentName:      "test-vs",
				parentType:      "vs",
			},
			path: "/",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "wildcard-cors", Namespace: "default"},
			},
			policies: map[string]*conf_v1.Policy{
				"default/wildcard-cors": {
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{
							AllowOrigin:  []string{"*"},
							AllowMethods: []string{"GET", "POST", "OPTIONS"},
							AllowHeaders: []string{"Content-Type", "Accept"},
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "*"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, OPTIONS"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type, Accept"}, Always: true},
				},
			},
			msg: "VirtualServer wildcard CORS policy does not generate map",
		},
		{
			name: "VirtualServerRoute with CORS policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "app-namespace",
				ownerName:       "test-vsr",
				parentNamespace: "default",
				parentName:      "parent-vs",
				parentType:      "vs",
			},
			path: "/api/v1",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "vsr-cors-policy", Namespace: "app-namespace"},
			},
			policies: map[string]*conf_v1.Policy{
				"app-namespace/vsr-cors-policy": {
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{
							AllowOrigin:   []string{"https://app.example.com"},
							AllowMethods:  []string{"GET", "POST", "PUT"},
							AllowHeaders:  []string{"Content-Type", "X-API-Key"},
							ExposeHeaders: []string{"X-Request-ID"},
							MaxAge:        new(7200),
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "https://app.example.com"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, PUT"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Content-Type, X-API-Key"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Expose-Headers", Value: "X-Request-ID"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Max-Age", Value: "7200"}, Always: true},
				},
			},
			msg: "VirtualServerRoute CORS policy with single origin",
		},
		{
			name: "VirtualServerRoute with cross-namespace CORS policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "app-namespace",
				ownerName:       "test-vsr",
				parentNamespace: "default",
				parentName:      "parent-vs",
				parentType:      "vs",
			},
			path: "/api/v1",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "shared-cors", Namespace: "shared-policies"},
			},
			policies: map[string]*conf_v1.Policy{
				"shared-policies/shared-cors": {
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{
							AllowOrigin:      []string{"https://api.example.com", "https://dashboard.example.com"},
							AllowMethods:     []string{"GET", "POST", "DELETE"},
							AllowHeaders:     []string{"Authorization", "Content-Type"},
							AllowCredentials: new(true),
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				CORSHeaders: []version2.AddHeader{
					{Header: version2.Header{Name: "Vary", Value: "Origin"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_parent_vs_vs_app_namespace_test_vsr_shared_policies_shared_cors"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, DELETE"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: "Authorization, Content-Type"}, Always: true},
					{Header: version2.Header{Name: "Access-Control-Allow-Credentials", Value: "true"}, Always: true},
				},
				CORSMap: &version2.Map{
					Source:   "$http_origin",
					Variable: "$cors_origin_default_parent_vs_vs_app_namespace_test_vsr_shared_policies_shared_cors",
					Parameters: []version2.Parameter{
						{Value: "default", Result: `""`},
						{Value: `"https://api.example.com"`, Result: "https://api.example.com"},
						{Value: `"https://dashboard.example.com"`, Result: "https://dashboard.example.com"},
					},
				},
			},
			msg: "VirtualServerRoute cross-namespace CORS policy with multiple origins",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result, _ := generatePolicies(
				ctx,
				test.owner,
				test.policyRefs,
				test.policies,
				"http",
				test.path,
				policyOptions{tls: false},
				nil,
				nil,
			)

			if diff := cmp.Diff(test.expected.CORSHeaders, result.CORSHeaders); diff != "" {
				t.Errorf("%s: CORS headers mismatch (-want +got):\n%s", test.msg, diff)
			}

			if diff := cmp.Diff(test.expected.CORSMap, result.CORSMap); diff != "" {
				t.Errorf("%s: CORS map mismatch (-want +got):\n%s", test.msg, diff)
			}

			if result.Context != test.expected.Context {
				t.Errorf("%s: Context mismatch.\nExpected: %+v\nGot: %+v", test.msg, test.expected.Context, result.Context)
			}
		})
	}
}

func TestAddExternalAuthConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		extAuth     *conf_v1.ExternalAuth
		expected    *version2.ExternalAuth
		wantWarning bool
		msg         string
	}{
		{
			name: "basic auth URI only",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				ServicePorts: nil,
			},
			msg: "basic external auth with URI only",
		},
		{
			name: "auth URI with signin URI",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/oauth2/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/oauth2/signin",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/oauth2/auth",
					InternalPath: "/_external_auth/oauth2/auth",
				},
				SigninURL:              "/oauth2/signin",
				ServicePorts:           nil,
				SigninRedirectBasePath: DefaultSigninRedirectBasePath,
			},
			msg: "external auth with signin URI",
		},
		{
			name: "auth URI with snippets",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/check",
				AuthServiceName: "auth-svc",
				AuthSnippets:    "proxy_set_header X-Forwarded-Host $host;",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/check",
					InternalPath: "/_external_auth/check",
				},
				Snippets:     "proxy_set_header X-Forwarded-Host $host;",
				ServicePorts: nil,
			},
			msg: "external auth with snippets",
		},
		{
			name: "full external auth config",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/oauth2/auth",
				AuthServiceName: "oauth2-proxy",
				AuthSigninURI:   "/oauth2/start",
				AuthSnippets:    "proxy_set_header X-Auth-Request-Redirect $request_uri;",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "oauth2-proxy",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/oauth2/auth",
					InternalPath: "/_external_auth/oauth2/auth",
				},
				SigninURL:              "/oauth2/start",
				Snippets:               "proxy_set_header X-Auth-Request-Redirect $request_uri;",
				ServicePorts:           nil,
				SigninRedirectBasePath: DefaultSigninRedirectBasePath,
			},
			msg: "full external auth with URI, signin URI, and snippets",
		},
		{
			name: "auth URI with service name containing namespace",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/validate",
				AuthServiceName: "auth-ns/auth-svc",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-ns/auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/validate",
					InternalPath: "/_external_auth/validate",
				},
				ServicePorts: nil,
			},
			msg: "external auth with namespaced service name",
		},
		{
			name: "empty signin URI is not set",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				ServicePorts: nil,
			},
			msg: "empty signin URI should not be set",
		},
		{
			name: "empty snippets are not set",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSnippets:    "",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				ServicePorts: nil,
			},
			msg: "empty snippets should not be set",
		},
		{
			name: "duplicate external auth produces warning",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:  "first-auth-svc",
					Upstream: "first-auth-svc",
					Path:     "/first",
				},
				ServicePorts: nil,
			},
			wantWarning: true,
			msg:         "duplicate external auth policy should produce warning and be ignored",
		},
		{
			name: "auth with single AuthServicePort",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:          "/check",
				AuthServiceName:  "auth-svc",
				AuthServicePorts: []int{9000},
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/check",
					InternalPath: "/_external_auth/check",
				},
				ServicePorts: []int{9000},
			},
			msg: "external auth with single AuthServicePort",
		},
		{
			name: "auth with multiple AuthServicePorts",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:          "/check",
				AuthServiceName:  "auth-svc",
				AuthServicePorts: []int{80, 9000},
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/check",
					InternalPath: "/_external_auth/check",
				},
				ServicePorts: []int{80, 9000},
			},
			msg: "external auth with multiple AuthServicePorts",
		},
		{
			name: "auth with empty AuthServicePorts",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:          "/check",
				AuthServiceName:  "auth-svc",
				AuthServicePorts: []int{},
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/check",
					InternalPath: "/_external_auth/check",
				},
				ServicePorts: []int{},
			},
			msg: "external auth with empty AuthServicePorts should still be set",
		},
		{
			name: "custom AuthSigninRedirectBasePath",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:                    "/auth",
				AuthServiceName:            "auth-svc",
				AuthSigninURI:              "/signin",
				AuthSigninRedirectBasePath: "/custom-signin",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				SigninURL:              "/signin",
				ServicePorts:           nil,
				SigninRedirectBasePath: "/custom-signin",
			},
			msg: "custom AuthSigninRedirectBasePath should be set",
		},
		{
			name: "empty AuthSigninRedirectBasePath defaults to /oauth2",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-svc",
				AuthSigninURI:   "/signin",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				SigninURL:              "/signin",
				ServicePorts:           nil,
				SigninRedirectBasePath: DefaultSigninRedirectBasePath,
			},
			msg: "empty AuthSigninRedirectBasePath should default to /oauth2",
		},
		{
			name: "SSL verify derives SNIName from authServiceName in same namespace",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-tls-svc",
				SSLEnabled:      true,
				SSLVerify:       true,
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-tls-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				SSLEnabled:     true,
				SSLVerify:      true,
				SSLVerifyDepth: 1,
				SNIName:        "auth-tls-svc.default.svc",
			},
			msg: "SNIName should be derived as <svc>.<ns>.svc when not explicitly set",
		},
		{
			name: "SSL verify derives SNIName from cross-namespace authServiceName",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "other-ns/auth-tls-svc",
				SSLEnabled:      true,
				SSLVerify:       true,
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "other-ns/auth-tls-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				SSLEnabled:     true,
				SSLVerify:      true,
				SSLVerifyDepth: 1,
				SNIName:        "auth-tls-svc.other-ns.svc",
			},
			msg: "SNIName should use the namespace from the cross-namespace service reference",
		},
		{
			name: "SSL verify uses explicit SNIName when set",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:         "/auth",
				AuthServiceName: "auth-tls-svc",
				SSLEnabled:      true,
				SSLVerify:       true,
				SNIName:         "auth.example.com",
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-tls-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				SSLEnabled:     true,
				SSLVerify:      true,
				SSLVerifyDepth: 1,
				SNIName:        "auth.example.com",
			},
			msg: "explicit SNIName should override the derived default",
		},
		{
			name: "auth response headers",
			extAuth: &conf_v1.ExternalAuth{
				AuthURI:             "/auth",
				AuthServiceName:     "auth-svc",
				AuthResponseHeaders: []string{"Tenant-UUID", "X-Session-ID"},
			},
			expected: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Service:      "auth-svc",
					Upstream:     "vs_exauth_default_ext-auth-policy",
					Path:         "/auth",
					InternalPath: "/_external_auth/auth",
				},
				ResponseHeaders: &version2.AuthResponseHeaders{
					Policy: "default/ext-auth-policy",
					Headers: []version2.AuthResponseHeader{
						{Name: "Tenant-UUID", Variable: "$auth_resp_tenant_uuid", Source: "$upstream_http_tenant_uuid"},
						{Name: "X-Session-ID", Variable: "$auth_resp_x_session_id", Source: "$upstream_http_x_session_id"},
					},
				},
			},
			msg: "the listed auth response headers should be derived and keyed by the Policy",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			config := &policiesCfg{}
			polNamespace := "default"
			polName := "ext-auth-policy"

			// For the duplicate test, set up a pre-existing ExternalAuth
			if test.wantWarning {
				config.ExternalAuth = &version2.ExternalAuth{
					URI: &version2.AuthURI{
						Service:  "first-auth-svc",
						Upstream: "first-auth-svc",
						Path:     "/first",
					},
				}
			}

			polKey := polNamespace + "/" + polName
			res := config.addExternalAuthConfig(test.extAuth, polKey, polNamespace, polName, nil, policyOptions{}, policyOwnerDetails{parentType: "vs"})

			if test.wantWarning {
				if len(res.warnings) == 0 {
					t.Errorf("%s: expected warnings but got none", test.msg)
				}
			} else {
				if len(res.warnings) > 0 {
					t.Errorf("%s: unexpected warnings: %v", test.msg, res.warnings)
				}
			}

			if diff := cmp.Diff(test.expected, config.ExternalAuth); diff != "" {
				t.Errorf("%s: ExternalAuth mismatch (-want +got):\n%s", test.msg, diff)
			}
		})
	}
}

func TestGenerateExternalAuthPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	tests := []struct {
		name       string
		owner      policyOwnerDetails
		path       string
		policyRefs []conf_v1.PolicyReference
		policies   map[string]*conf_v1.Policy
		expected   policiesCfg
		msg        string
	}{
		{
			name: "VirtualServer with basic external auth policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "default",
				ownerName:       "test-vs",
				parentNamespace: "default",
				parentName:      "test-vs",
				parentType:      "vs",
			},
			path: "/",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "ext-auth-policy", Namespace: "default"},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ext-auth-policy": {
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthURI:         "/auth",
							AuthServiceName: "auth-svc",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				ExternalAuth: &version2.ExternalAuth{
					URI: &version2.AuthURI{
						Service:      "auth-svc",
						Upstream:     "vs_exauth_default_ext-auth-policy",
						Path:         "/auth",
						InternalPath: "/_external_auth/auth",
					},
					ServicePorts: nil,
				},
			},
			msg: "VirtualServer with basic external auth URI",
		},
		{
			name: "VirtualServer with full external auth policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "default",
				ownerName:       "test-vs",
				parentNamespace: "default",
				parentName:      "test-vs",
				parentType:      "vs",
			},
			path: "/",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "full-ext-auth"},
			},
			policies: map[string]*conf_v1.Policy{
				"default/full-ext-auth": {
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthURI:         "/oauth2/auth",
							AuthServiceName: "oauth2-proxy",
							AuthSigninURI:   "/oauth2/start",
							AuthSnippets:    "proxy_set_header X-Auth-Request-Redirect $request_uri;",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				ExternalAuth: &version2.ExternalAuth{
					URI: &version2.AuthURI{
						Service:      "oauth2-proxy",
						Upstream:     "vs_exauth_default_full-ext-auth",
						Path:         "/oauth2/auth",
						InternalPath: "/_external_auth/oauth2/auth",
					},
					SigninURL:              "/oauth2/start",
					Snippets:               "proxy_set_header X-Auth-Request-Redirect $request_uri;",
					ServicePorts:           nil,
					SigninRedirectBasePath: DefaultSigninRedirectBasePath,
				},
			},
			msg: "VirtualServer with full external auth including signin URI and snippets",
		},
		{
			name: "VirtualServer with HTTPS external auth",
			owner: policyOwnerDetails{
				ownerNamespace:  "default",
				ownerName:       "test-vs",
				parentNamespace: "default",
				parentName:      "test-vs",
				parentType:      "vs",
			},
			path: "/",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "https-ext-auth", Namespace: "default"},
			},
			policies: map[string]*conf_v1.Policy{
				"default/https-ext-auth": {
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthURI:         "/validate",
							AuthServiceName: "auth-svc",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				ExternalAuth: &version2.ExternalAuth{
					URI: &version2.AuthURI{
						Service:      "auth-svc",
						Upstream:     "vs_exauth_default_https-ext-auth",
						Path:         "/validate",
						InternalPath: "/_external_auth/validate",
					},
					ServicePorts: nil,
				},
			},
			msg: "VirtualServer with external auth URI",
		},
		{
			name: "VirtualServerRoute with external auth policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "app-namespace",
				ownerName:       "test-vsr",
				parentNamespace: "default",
				parentName:      "parent-vs",
				parentType:      "vs",
			},
			path: "/api/v1",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "vsr-ext-auth", Namespace: "app-namespace"},
			},
			policies: map[string]*conf_v1.Policy{
				"app-namespace/vsr-ext-auth": {
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthURI:         "/oauth2/auth",
							AuthServiceName: "auth-svc",
							AuthSigninURI:   "/oauth2/signin",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				ExternalAuth: &version2.ExternalAuth{
					URI: &version2.AuthURI{
						Service:      "auth-svc",
						Upstream:     "vs_exauth_app-namespace_vsr-ext-auth",
						Path:         "/oauth2/auth",
						InternalPath: "/_external_auth/oauth2/auth",
					},
					SigninURL:              "/oauth2/signin",
					ServicePorts:           nil,
					SigninRedirectBasePath: DefaultSigninRedirectBasePath,
				},
			},
			msg: "VirtualServerRoute with external auth policy including signin URI",
		},
		{
			name: "VirtualServerRoute with cross-namespace external auth policy",
			owner: policyOwnerDetails{
				ownerNamespace:  "app-namespace",
				ownerName:       "test-vsr",
				parentNamespace: "default",
				parentName:      "parent-vs",
				parentType:      "vs",
			},
			path: "/api/v1",
			policyRefs: []conf_v1.PolicyReference{
				{Name: "shared-ext-auth", Namespace: "shared-policies"},
			},
			policies: map[string]*conf_v1.Policy{
				"shared-policies/shared-ext-auth": {
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthURI:         "/oauth2/auth",
							AuthServiceName: "central-auth",
							AuthSnippets:    "proxy_set_header X-Original-URI $request_uri;\nproxy_set_header X-Forwarded-Host $host;",
						},
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				ExternalAuth: &version2.ExternalAuth{
					URI: &version2.AuthURI{
						Service:      "central-auth",
						Upstream:     "vs_exauth_shared-policies_shared-ext-auth",
						Path:         "/oauth2/auth",
						InternalPath: "/_external_auth/oauth2/auth",
					},
					Snippets:     "proxy_set_header X-Original-URI $request_uri;\nproxy_set_header X-Forwarded-Host $host;",
					ServicePorts: nil,
				},
			},
			msg: "VirtualServerRoute cross-namespace external auth policy with snippets",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result, _ := generatePolicies(
				ctx,
				test.owner,
				test.policyRefs,
				test.policies,
				"http",
				test.path,
				policyOptions{tls: false},
				nil,
				nil,
			)

			if diff := cmp.Diff(test.expected.ExternalAuth, result.ExternalAuth); diff != "" {
				t.Errorf("%s: ExternalAuth mismatch (-want +got):\n%s", test.msg, diff)
			}

			if result.Context != test.expected.Context {
				t.Errorf("%s: Context mismatch.\nExpected: %+v\nGot: %+v", test.msg, test.expected.Context, result.Context)
			}
		})
	}
}

func TestAddHSTSConfig(t *testing.T) {
	t.Parallel()

	polKey := "default/hsts-policy"

	tests := []struct {
		name          string
		hsts          *conf_v1.HSTS
		context       string
		tls           bool
		expectedHSTS  *version2.HSTS
		expectError   bool
		expectWarning bool
	}{
		{
			name: "hsts policy with maxAge only",
			hsts: &conf_v1.HSTS{
				MaxAge: new(2592000),
			},
			context: specContext,
			tls:     true,
			expectedHSTS: &version2.HSTS{
				MaxAge: 2592000,
			},
		},
		{
			name: "hsts policy with max age and includeSubDomains",
			hsts: &conf_v1.HSTS{
				MaxAge:            new(2592000),
				IncludeSubDomains: true,
			},
			context: specContext,
			tls:     true,
			expectedHSTS: &version2.HSTS{
				MaxAge:            2592000,
				IncludeSubDomains: true,
			},
		},
		{
			name: "hsts policy with max age and behindProxy",
			hsts: &conf_v1.HSTS{
				MaxAge:      new(2592000),
				BehindProxy: true,
			},
			context: specContext,
			tls:     true,
			expectedHSTS: &version2.HSTS{
				MaxAge:      2592000,
				BehindProxy: true,
			},
		},
		{
			name: "hsts policy with all fields set",
			hsts: &conf_v1.HSTS{
				MaxAge:            new(31536000),
				IncludeSubDomains: true,
				BehindProxy:       true,
				Preload:           true,
			},
			context: specContext,
			tls:     true,
			expectedHSTS: &version2.HSTS{
				MaxAge:            31536000,
				IncludeSubDomains: true,
				BehindProxy:       true,
				Preload:           true,
			},
		},
		{
			name: "hsts policy with maxAge of zero",
			hsts: &conf_v1.HSTS{
				MaxAge: new(0),
			},
			context: specContext,
			tls:     true,
			expectedHSTS: &version2.HSTS{
				MaxAge: 0,
			},
		},
		{
			name:          "hsts policy with nil maxAge",
			hsts:          &conf_v1.HSTS{},
			tls:           true,
			expectedHSTS:  nil,
			expectError:   true,
			expectWarning: true,
		},
		{
			name:          "hsts policy without TLS enabled",
			hsts:          &conf_v1.HSTS{MaxAge: new(2592000)},
			context:       specContext,
			tls:           false,
			expectedHSTS:  nil,
			expectError:   true,
			expectWarning: true,
		},
		{
			name: "hsts policy with behindProxy set to true without TLS enabled",
			hsts: &conf_v1.HSTS{
				MaxAge:      new(2592000),
				BehindProxy: true,
			},
			context: specContext,
			tls:     false,
			expectedHSTS: &version2.HSTS{
				MaxAge:      2592000,
				BehindProxy: true,
			},
		},
		{
			name: "hsts policy in the route context",
			hsts: &conf_v1.HSTS{
				MaxAge: new(2592000),
			},
			context:       routeContext,
			tls:           true,
			expectedHSTS:  nil,
			expectError:   true,
			expectWarning: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			config := &policiesCfg{}
			res := config.addHSTSConfig(test.hsts, polKey, test.context, test.tls)
			if test.expectError && !res.isError {
				t.Errorf("addHSTSConfig() expected error but got none")
			}
			if !test.expectError && res.isError {
				t.Errorf("addHSTSConfig() unexpected error")
			}
			if test.expectWarning && len(res.warnings) == 0 {
				t.Errorf("addHSTSConfig() expected warning but got none")
			}
			if diff := cmp.Diff(test.expectedHSTS, config.HSTS); diff != "" {
				t.Errorf("addHSTSConfig() HSTS mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAddHSTSConfig_MultiplePolicy(t *testing.T) {
	t.Parallel()

	config := &policiesCfg{}
	polKey1 := "default/hsts-policy-one"
	polKey2 := "default/hsts-policy-two"

	first := &conf_v1.HSTS{MaxAge: new(2592000)}
	second := &conf_v1.HSTS{MaxAge: new(7200)}

	config.addHSTSConfig(first, polKey1, specContext, true)
	res := config.addHSTSConfig(second, polKey2, specContext, true)

	if res.isError {
		t.Error("addHSTSConfig() expected no error for ignored duplicate but got isError=true")
	}
	if len(res.warnings) == 0 {
		t.Error("addHSTSConfig() expected warning for duplicate policy, got none")
	}
	if config.HSTS.MaxAge != 2592000 {
		t.Errorf("addHSTSConfig() first policy should be preserved, got MaxAge=%d", config.HSTS.MaxAge)
	}
}

const (
	clKeyHashBinaryRemoteAddr = "666c983e93f9457d8016308ec730332d1bb1d990f59522a4e5a63f264620399a"
	clKeyHashTotal            = "11239872d178729acc9e5aeaf7fc001a0ffd878c922330be43712b9b3be043a7"
)

func TestConnectionLimitZoneName(t *testing.T) {
	t.Parallel()

	vsCafe := policyOwnerDetails{parentType: "vs", parentNamespace: "default", parentName: "cafe", ownerNamespace: "default", ownerName: "cafe"}
	tests := []struct {
		name       string
		policyName string
		owner      policyOwnerDetails
		key        string
		want       string
	}{
		{
			name:       "VirtualServer",
			policyName: "per-client",
			owner:      vsCafe,
			key:        "${binary_remote_addr}",
			want:       "pol_cl_default_per-client_vs_default_cafe_" + clKeyHashBinaryRemoteAddr,
		},
		{
			name:       "constant key",
			policyName: "downloads-total",
			owner:      vsCafe,
			key:        "total",
			want:       "pol_cl_default_downloads-total_vs_default_cafe_" + clKeyHashTotal,
		},
		{
			name:       "VirtualServerRoute",
			policyName: "per-client",
			owner:      policyOwnerDetails{parentType: "vs", parentNamespace: "default", parentName: "cafe", ownerType: "vsr", ownerNamespace: "tea", ownerName: "tea-routes"},
			key:        "${binary_remote_addr}",
			want:       "pol_cl_default_per-client_vs_default_cafe_vsr_tea_tea-routes_" + clKeyHashBinaryRemoteAddr,
		},
		{
			name:       "VirtualServerRoute with the namespace and name of its VirtualServer",
			policyName: "per-client",
			owner:      policyOwnerDetails{parentType: "vs", parentNamespace: "default", parentName: "cafe", ownerType: "vsr", ownerNamespace: "default", ownerName: "cafe"},
			key:        "${binary_remote_addr}",
			want:       "pol_cl_default_per-client_vs_default_cafe_vsr_default_cafe_" + clKeyHashBinaryRemoteAddr,
		},
		{
			name:       "Ingress",
			policyName: "per-client",
			owner:      policyOwnerDetails{parentType: "ing", parentNamespace: "default", parentName: "cafe-master", ownerNamespace: "default", ownerName: "cafe-master"},
			key:        "${binary_remote_addr}",
			want:       "pol_cl_default_per-client_ing_default_cafe-master_" + clKeyHashBinaryRemoteAddr,
		},
		{
			name:       "minion",
			policyName: "per-client",
			owner:      policyOwnerDetails{parentType: "ing", parentNamespace: "default", parentName: "cafe-master", ownerType: "ing", ownerNamespace: "coffee", ownerName: "coffee-minion"},
			key:        "${binary_remote_addr}",
			want:       "pol_cl_default_per-client_ing_default_cafe-master_ing_coffee_coffee-minion_" + clKeyHashBinaryRemoteAddr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := &conf_v1.Policy{ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: tc.policyName}}
			if got := connectionLimitZoneName(policy, tc.owner, tc.key); got != tc.want {
				t.Errorf("connectionLimitZoneName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func connectionLimitPolicy(name string, cl conf_v1.ConnectionLimit) *conf_v1.Policy {
	return &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: name},
		Spec:       conf_v1.PolicySpec{ConnectionLimit: &cl},
	}
}

var connectionLimitTestOwner = policyOwnerDetails{parentType: "vs", parentNamespace: "default", parentName: "cafe", ownerNamespace: "default", ownerName: "cafe"}

func TestAddConnectionLimitConfig(t *testing.T) {
	t.Parallel()

	zone := "pol_cl_default_cl_vs_default_cafe_" + clKeyHashTotal
	want := connectionLimit{
		Zones:   []version2.LimitConnZone{{Key: "total", ZoneName: zone, ZoneSize: "1m"}},
		Conns:   []version2.LimitConn{{ZoneName: zone, Connections: 10}},
		Options: version2.LimitConnOptions{DryRun: true, LogLevel: "warn", RejectCode: 429},
	}

	cfg := newPoliciesConfig(nil)
	cl := conf_v1.ConnectionLimit{Connections: 10, Key: "total", ZoneSize: "1m", RejectCode: new(429), LogLevel: "warn", DryRun: true}
	res := cfg.addConnectionLimitConfig(connectionLimitPolicy("cl", cl), connectionLimitTestOwner, 0)
	if diff := cmp.Diff(want, cfg.ConnectionLimit); diff != "" {
		t.Errorf("addConnectionLimitConfig() mismatch (-want +got):\n%s", diff)
	}
	if len(res.warnings) != 0 || res.isError {
		t.Errorf("addConnectionLimitConfig() returned warnings %v, isError %v", res.warnings, res.isError)
	}
}

func TestAddConnectionLimitConfig_Scale(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		connections int
		scale       bool
		replicas    int
		want        int
		warnings    []string
	}{
		{name: "scale off", connections: 10, replicas: 3, want: 10},
		{name: "unknown replica count", connections: 10, scale: true, replicas: 0, want: 10},
		{name: "one replica", connections: 10, scale: true, replicas: 1, want: 10},
		{name: "rounded down", connections: 10, scale: true, replicas: 3, want: 3},
		{name: "one per replica", connections: 10, scale: true, replicas: 10, want: 1},
		{
			name: "clamped to one", connections: 2, scale: true, replicas: 3, want: 1,
			warnings: []string{"ConnectionLimit policy default/cl: scaling 2 connections across 3 replicas gives less than one connection per replica; using 1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := newPoliciesConfig(nil)
			policy := connectionLimitPolicy("cl", conf_v1.ConnectionLimit{Connections: tc.connections, Scale: tc.scale})
			res := cfg.addConnectionLimitConfig(policy, connectionLimitTestOwner, tc.replicas)
			if got := cfg.ConnectionLimit.Conns[0].Connections; got != tc.want {
				t.Errorf("addConnectionLimitConfig() rendered %d connections, want %d", got, tc.want)
			}
			if diff := cmp.Diff(tc.warnings, res.warnings); diff != "" {
				t.Errorf("addConnectionLimitConfig() warnings mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAddConnectionLimitConfig_BlockOptions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		second   conf_v1.ConnectionLimit
		warnings []string
	}{
		{
			name:   "same options",
			second: conf_v1.ConnectionLimit{Connections: 20, Key: "total", LogLevel: "error", RejectCode: new(503)},
		},
		{
			name:   "different options",
			second: conf_v1.ConnectionLimit{Connections: 20, Key: "total", DryRun: true, LogLevel: "warn", RejectCode: new(429)},
			warnings: []string{
				"ConnectionLimit policy default/second with limit connection option dryRun='true' is overridden to dryRun='false' by the first policy reference in this context",
				"ConnectionLimit policy default/second with limit connection option logLevel='warn' is overridden to logLevel='error' by the first policy reference in this context",
				"ConnectionLimit policy default/second with limit connection option rejectCode='429' is overridden to rejectCode='503' by the first policy reference in this context",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := newPoliciesConfig(nil)
			first := conf_v1.ConnectionLimit{Connections: 10, LogLevel: "error", RejectCode: new(503)}
			cfg.addConnectionLimitConfig(connectionLimitPolicy("first", first), connectionLimitTestOwner, 0)
			res := cfg.addConnectionLimitConfig(connectionLimitPolicy("second", tc.second), connectionLimitTestOwner, 0)

			if diff := cmp.Diff(tc.warnings, res.warnings); diff != "" {
				t.Errorf("addConnectionLimitConfig() warnings mismatch (-want +got):\n%s", diff)
			}
			if want := (version2.LimitConnOptions{LogLevel: "error", RejectCode: 503}); cfg.ConnectionLimit.Options != want {
				t.Errorf("block options = %+v, want the first Policy's %+v", cfg.ConnectionLimit.Options, want)
			}
			if len(cfg.ConnectionLimit.Conns) != 2 || len(cfg.ConnectionLimit.Zones) != 2 {
				t.Errorf("got %d limits and %d zones, want 2 of each", len(cfg.ConnectionLimit.Conns), len(cfg.ConnectionLimit.Zones))
			}
		})
	}
}

func TestAddConnectionLimitConfig_ZoneNameFollowsKey(t *testing.T) {
	t.Parallel()

	zoneName := func(cl conf_v1.ConnectionLimit) string {
		cfg := newPoliciesConfig(nil)
		cfg.addConnectionLimitConfig(connectionLimitPolicy("cl", cl), connectionLimitTestOwner, 0)
		return cfg.ConnectionLimit.Zones[0].ZoneName
	}

	base := zoneName(conf_v1.ConnectionLimit{Connections: 10, Key: "total", ZoneSize: "1m"})
	if got := zoneName(conf_v1.ConnectionLimit{Connections: 10, Key: "total", ZoneSize: "2m"}); got != base {
		t.Errorf("a zone size change renamed the zone to %q, want %q", got, base)
	}
	if got := zoneName(conf_v1.ConnectionLimit{Connections: 10, Key: "total-2", ZoneSize: "1m"}); got == base {
		t.Errorf("a key change kept the zone name %q", got)
	}
}

func TestGeneratePolicies_GeneratesWAFPolicyOnValidApBundle(t *testing.T) {
	t.Parallel()

	ownerDetails := policyOwnerDetails{
		owner:           nil, // nil is OK for the unit test
		ownerNamespace:  "default",
		parentNamespace: "default",
		parentName:      "test",
	}

	tests := []struct {
		name       string
		policyRefs []conf_v1.PolicyReference
		policies   map[string]*conf_v1.Policy
		policyOpts policyOptions
		context    string
		path       string
		want       policiesCfg
	}{
		{
			name: "valid bundle",
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "waf-bundle",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/waf-bundle": {
					Spec: conf_v1.PolicySpec{
						WAF: &conf_v1.WAF{
							Enable:   true,
							ApBundle: "testWAFPolicyBundle.tgz",
						},
					},
				},
			},
			context: "route",
			want: policiesCfg{
				Context: ctx,
				WAF: &version2.WAF{
					Enable:   "on",
					ApBundle: "/fake/bundle/path/testWAFPolicyBundle.tgz",
				},
			},
		},
		{
			name: "valid bundle with logConf",
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "waf-bundle",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/waf-bundle": {
					Spec: conf_v1.PolicySpec{
						WAF: &conf_v1.WAF{
							Enable:   true,
							ApBundle: "testWAFPolicyBundle.tgz",
							SecurityLogs: []*conf_v1.SecurityLog{
								{
									Enable:      true,
									ApLogBundle: "secops_dashboard.tgz",
								},
							},
						},
					},
				},
			},
			context: "route",
			want: policiesCfg{
				Context: ctx,
				WAF: &version2.WAF{
					Enable:              "on",
					ApBundle:            "/fake/bundle/path/testWAFPolicyBundle.tgz",
					ApSecurityLogEnable: true,
					ApLogConf:           []string{"/fake/bundle/path/secops_dashboard.tgz syslog:server=localhost:514"},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, warnings := generatePolicies(ctx, ownerDetails, tc.policyRefs, tc.policies, tc.context, tc.path, policyOptions{apResources: &appProtectPolicyResources{}, replicas: 1, oidcPolicyName: ""}, &fakeBV, nil)
			res.BundleValidator = nil
			if diff := cmp.Diff(tc.want, res, cmpopts.IgnoreFields(policiesCfg{}, "Context")); diff != "" {
				t.Error(diff)
			}
			if len(warnings) > 0 {
				t.Errorf("generatePolicies() returned unexpected warnings %v for the case of %s", warnings, tc.name)
			}
		})
	}
}

func TestGeneratePoliciesFails(t *testing.T) {
	t.Parallel()
	ownerDetails := policyOwnerDetails{
		owner:           nil, // nil is OK for the unit test
		ownerName:       "test",
		ownerNamespace:  "default",
		parentNamespace: "default",
		parentName:      "test",
		parentType:      "vs",
	}

	ingressMTLSCertPath := "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crt"
	ingressMTLSCrlPath := "/etc/nginx/secrets/default-ingress-mtls-secret-ca.crl"

	tests := []struct {
		policyRefs        []conf_v1.PolicyReference
		policies          map[string]*conf_v1.Policy
		policyOpts        policyOptions
		trustedCAFileName string
		context           string
		path              string
		expected          policiesCfg
		expectedWarnings  Warnings
		msg               string
	}{
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "allow-policy",
					Namespace: "default",
				},
			},
			policies:   map[string]*conf_v1.Policy{},
			policyOpts: policyOptions{},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					"Policy default/allow-policy is missing or invalid",
				},
			},
			msg: "missing policy",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name: "allow-policy",
				},
				{
					Name: "deny-policy",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/allow-policy": {
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
				"default/deny-policy": {
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Deny: []string{"127.0.0.2"},
						},
					},
				},
			},
			policyOpts: policyOptions{},
			expected: policiesCfg{
				Context: ctx,
				Allow:   []string{"127.0.0.1"},
				Deny:    []string{"127.0.0.2"},
			},
			expectedWarnings: Warnings{
				nil: {
					"AccessControl policy (or policies) with deny rules is overridden by policy (or policies) with allow rules",
				},
			},
			msg: "conflicting policies",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimit-policy",
					Namespace: "default",
				},
				{
					Name:      "rateLimit-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
						},
					},
				},
				"default/rateLimit-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:        "test2",
							ZoneSize:   "20M",
							Rate:       "20r/s",
							DryRun:     new(true),
							LogLevel:   "info",
							RejectCode: new(505),
						},
					},
				},
			},
			policyOpts: policyOptions{},
			expected: policiesCfg{
				Context: ctx,
				RateLimit: rateLimit{
					Zones: []version2.LimitReqZone{
						{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
						{
							Key:      "test2",
							ZoneSize: "20M",
							Rate:     "20r/s",
							ZoneName: "pol_rl_default_rateLimit_policy2_default_test_vs",
						},
					},
					Options: version2.LimitReqOptions{
						LogLevel:   "error",
						RejectCode: 503,
					},
					Reqs: []version2.LimitReq{
						{
							ZoneName: "pol_rl_default_rateLimit_policy_default_test_vs",
						},
						{
							ZoneName: "pol_rl_default_rateLimit_policy2_default_test_vs",
						},
					},
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`RateLimit policy default/rateLimit-policy2 with limit request option dryRun='true' is overridden to dryRun='false' by the first policy reference in this context`,
					`RateLimit policy default/rateLimit-policy2 with limit request option logLevel='info' is overridden to logLevel='error' by the first policy reference in this context`,
					`RateLimit policy default/rateLimit-policy2 with limit request option rejectCode='505' is overridden to rejectCode='503' by the first policy reference in this context`,
				},
			},
			msg: "rate limit policy limit request option override",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "rateLimit-policy",
					Namespace: "default",
				},
				{
					Name:      "rateLimit-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/rateLimit-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test",
							ZoneSize: "10M",
							Rate:     "10r/s",
							Condition: &conf_v1.RateLimitCondition{
								JWT: &conf_v1.JWTCondition{
									Match: "Basic",
									Claim: "user_details.level",
								},
								Default: true,
							},
						},
					},
				},
				"default/rateLimit-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "rateLimit-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						RateLimit: &conf_v1.RateLimit{
							Key:      "test2",
							ZoneSize: "20M",
							Rate:     "20r/s",
							Condition: &conf_v1.RateLimitCondition{
								JWT: &conf_v1.JWTCondition{
									Match: "Premium",
									Claim: "user_details.level",
								},
								Default: true,
							},
						},
					},
				},
			},
			policyOpts: policyOptions{},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Tiered rate-limit Policies on [default/test] contain conflicting default values`,
				},
			},
			msg: "tiered rate limit policy with duplicate defaults",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:  "test",
							Secret: "jwt-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/jwt-secret", secrets.RoleJWK): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`JWT policy default/jwt-policy references an invalid secret default/jwt-secret: secret is invalid`,
				},
			},
			msg: "jwt reference missing secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:  "test",
							Secret: "jwt-secret-2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					// Earlier invalid same-type policy stopped reference collection; jwt-secret-2 has no map entry
					secrets.RefKey("default/jwt-secret-1", secrets.RoleJWK): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`JWT policy default/jwt-policy-2 references a secret default/jwt-secret-2 that could not be resolved`,
				},
			},
			msg: "jwt earlier invalid policy stops reference collection and later policy has no map entry",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:  "test",
							Secret: "jwt-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/jwt-secret", secrets.RoleJWK): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-jwt-secret",
					},
				},
			},
			expected: policiesCfg{
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Secret: "/etc/nginx/secrets/default-jwt-secret",
						Realm:  "test",
					},
				},
			},
			expectedWarnings: Warnings{},
			msg:              "jwt secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "jwt-policy",
					Namespace: "default",
				},
				{
					Name:      "jwt-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/jwt-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:  "test",
							Secret: "jwt-secret",
						},
					},
				},
				"default/jwt-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:  "test",
							Secret: "jwt-secret2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/jwt-secret", secrets.RoleJWK): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-jwt-secret",
					},
					secrets.RefKey("default/jwt-secret2", secrets.RoleJWK): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-jwt-secret2",
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				JWTAuth: jwtAuth{
					Auth: &version2.JWTAuth{
						Secret: "/etc/nginx/secrets/default-jwt-secret",
						Realm:  "test",
					},
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple jwt policies in the same context is not valid. JWT policy default/jwt-policy2 will be ignored`,
				},
			},
			msg: "multi jwt reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "basic-auth-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/basic-auth-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Realm:  "test",
							Secret: "htpasswd-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/htpasswd-secret", secrets.RoleHtpasswd): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Basic Auth policy default/basic-auth-policy references an invalid secret default/htpasswd-secret: secret is invalid`,
				},
			},
			msg: "basic auth reference missing secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "basic-auth-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/basic-auth-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Realm:  "test",
							Secret: "htpasswd-secret-2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					// Earlier invalid same-type policy stopped reference collection; htpasswd-secret-2 has no map entry
					secrets.RefKey("default/htpasswd-secret-1", secrets.RoleHtpasswd): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Basic Auth policy default/basic-auth-policy-2 references a secret default/htpasswd-secret-2 that could not be resolved`,
				},
			},
			msg: "basic auth earlier invalid policy stops reference collection and later policy has no map entry",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "basic-auth-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/basic-auth-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Realm:  "test",
							Secret: "htpasswd-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/htpasswd-secret", secrets.RoleHtpasswd): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-htpasswd-secret",
					},
				},
			},
			expected: policiesCfg{
				BasicAuth: &version2.BasicAuth{
					Secret: "/etc/nginx/secrets/default-htpasswd-secret",
					Realm:  "test",
				},
			},
			expectedWarnings: Warnings{},
			msg:              "basic auth secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "basic-auth-policy",
					Namespace: "default",
				},
				{
					Name:      "basic-auth-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/basic-auth-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Realm:  "test",
							Secret: "htpasswd-secret",
						},
					},
				},
				"default/basic-auth-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Realm:  "test",
							Secret: "htpasswd-secret2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/htpasswd-secret", secrets.RoleHtpasswd): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-htpasswd-secret",
					},
					secrets.RefKey("default/htpasswd-secret2", secrets.RoleHtpasswd): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-htpasswd-secret2",
					},
				},
			},
			expected: policiesCfg{
				Context: ctx,
				BasicAuth: &version2.BasicAuth{
					Secret: "/etc/nginx/secrets/default-htpasswd-secret",
					Realm:  "test",
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple basic auth policies in the same context is not valid. Basic auth policy default/basic-auth-policy2 will be ignored`,
				},
			},
			msg: "multi basic auth reference",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: true,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
						Error: errors.New("secret is invalid"),
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`IngressMTLS policy default/ingress-mtls-policy references an invalid secret default/ingress-mtls-secret: secret is invalid`,
				},
			},
			msg: "ingress mtls reference an invalid secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: true,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{},
						Path:   ingressMTLSCertPath,
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   ingressMTLSCertPath,
					VerifyClient: "on",
					VerifyDepth:  1,
				},
			},
			expectedWarnings: Warnings{},
			msg:              "ingress mtls secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
				{
					Name:      "ingress-mtls-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
				"default/ingress-mtls-policy2": {
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: true,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{},
						Path:   ingressMTLSCertPath,
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				Context: ctx,
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   ingressMTLSCertPath,
					VerifyClient: "on",
					VerifyDepth:  1,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple ingressMTLS policies are not allowed. IngressMTLS policy default/ingress-mtls-policy2 will be ignored`,
				},
			},
			msg: "multi ingress mtls",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: true,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{},
						Path:   ingressMTLSCertPath,
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`IngressMTLS policy default/ingress-mtls-policy is not allowed in the route context`,
				},
			},
			msg: "ingress mtls in the wrong context",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: false,
			},
			context: "minion",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`IngressMTLS policy default/ingress-mtls-policy is not allowed in the minion context`,
				},
			},
			msg: "ingress mtls on minion ingress",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: false,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{},
						Path:   ingressMTLSCertPath,
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`TLS must be enabled for IngressMTLS policy default/ingress-mtls-policy`,
				},
			},
			msg: "ingress mtls missing TLS config",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
							CrlFileName:      "default-ingress-mtls-secret-ca.crl",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls: true,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{
								"ca.crl": []byte("base64crl"),
							},
						},
						Path:    ingressMTLSCertPath,
						CRLPath: ingressMTLSCrlPath,
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				Context: ctx,
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   ingressMTLSCertPath,
					ClientCrl:    ingressMTLSCrlPath,
					VerifyClient: "on",
					VerifyDepth:  1,
				},
				ErrorReturn: nil,
			},
			expectedWarnings: Warnings{
				nil: {
					`Both ca.crl in the Secret and ingressMTLS.crlFileName fields cannot be used. ca.crl in default/ingress-mtls-secret will be ignored and default/ingress-mtls-policy will be applied`,
				},
			},
			msg: "ingress mtls ca.crl and ingressMTLS.Crl set",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "ingress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/ingress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "ingress-mtls-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				tls:        true,
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			},
			context: "spec",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`IngressMTLS policy default/ingress-mtls-policy references a secret default/ingress-mtls-secret that could not be resolved`,
				},
			},
			msg: "ingress mtls absent secret ref",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
				{
					Name:      "egress-mtls-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "egress-mtls-secret",
						},
					},
				},
				"default/egress-mtls-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "egress-mtls-secret2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/egress-mtls-secret", secrets.RoleTLS): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-egress-mtls-secret",
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				Context: ctx,
				EgressMTLS: &version2.EgressMTLS{
					Certificate:    "/etc/nginx/secrets/default-egress-mtls-secret",
					CertificateKey: "/etc/nginx/secrets/default-egress-mtls-secret",
					VerifyServer:   false,
					VerifyDepth:    1,
					Ciphers:        "DEFAULT",
					Protocols:      "TLSv1 TLSv1.1 TLSv1.2",
					SessionReuse:   true,
					SSLName:        "$proxy_host",
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple egressMTLS policies in the same context is not valid. EgressMTLS policy default/egress-mtls-policy2 will be ignored`,
				},
			},
			msg: "multi egress mtls",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TrustedCertSecret: "egress-trusted-secret",
							SSLName:           "foo.com",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/egress-trusted-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`EgressMTLS policy default/egress-mtls-policy references an invalid secret default/egress-trusted-secret: secret is invalid`,
				},
			},
			msg: "egress mtls referencing an invalid CA secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "egress-mtls-secret",
							SSLName:   "foo.com",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/egress-mtls-secret", secrets.RoleTLS): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-egress-mtls-secret",
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				EgressMTLS: &version2.EgressMTLS{
					Certificate:    "/etc/nginx/secrets/default-egress-mtls-secret",
					CertificateKey: "/etc/nginx/secrets/default-egress-mtls-secret",
					Ciphers:        "DEFAULT",
					Protocols:      "TLSv1 TLSv1.1 TLSv1.2",
					VerifyDepth:    1,
					SessionReuse:   true,
					SSLName:        "foo.com",
				},
			},
			expectedWarnings: Warnings{},
			msg:              "egress mtls tls secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TrustedCertSecret: "egress-trusted-secret",
							SSLName:           "foo.com",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/egress-trusted-secret", secrets.RoleCA): {
						Secret: &api_v1.Secret{},
						Path:   "/etc/nginx/secrets/default-egress-trusted-secret",
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				EgressMTLS: &version2.EgressMTLS{
					Ciphers:      "DEFAULT",
					Protocols:    "TLSv1 TLSv1.1 TLSv1.2",
					VerifyDepth:  1,
					SessionReuse: true,
					TrustedCert:  "/etc/nginx/secrets/default-egress-trusted-secret",
					SSLName:      "foo.com",
				},
			},
			expectedWarnings: Warnings{},
			msg:              "egress mtls trusted cert secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "egress-mtls-secret",
							SSLName:   "foo.com",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/egress-mtls-secret", secrets.RoleTLS): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`EgressMTLS policy default/egress-mtls-policy references an invalid secret default/egress-mtls-secret: secret is invalid`,
				},
			},
			msg: "egress mtls referencing missing tls secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "egress-mtls-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/egress-mtls-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "egress-mtls-secret",
							SSLName:   "foo.com",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`EgressMTLS policy default/egress-mtls-policy references a secret default/egress-mtls-secret that could not be resolved`,
				},
			},
			msg: "egress mtls referencing absent tls secret ref",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret: "oidc-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`OIDC policy default/oidc-policy references an invalid secret default/oidc-secret: secret is invalid`,
				},
			},
			msg: "oidc referencing missing oidc secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret:          "oidc-secret",
							AuthEndpoint:          "http://foo.com/bar",
							TokenEndpoint:         "http://foo.com/bar",
							JWKSURI:               "http://foo.com/bar",
							EndSessionEndpoint:    "http://foo.com/bar",
							PostLogoutRedirectURI: "/_logout",
							AccessTokenEnable:     true,
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{
							Type: api_v1.SecretTypeTLS,
							Data: map[string][]byte{
								"client-secret": []byte("super_secret_123"),
							},
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				OIDC: &version2.OIDC{
					AuthEndpoint:          "http://foo.com/bar",
					TokenEndpoint:         "http://foo.com/bar",
					JwksURI:               "http://foo.com/bar",
					EndSessionEndpoint:    "http://foo.com/bar",
					ClientSecret:          "super_secret_123",
					Scope:                 "openid",
					RedirectURI:           "/_codexch",
					PostLogoutRedirectURI: "/_logout",
					ZoneSyncLeeway:        200,
					AccessTokenEnable:     true,
					VerifyDepth:           1,
					PolicyName:            "default/oidc-policy",
				},
			},
			expectedWarnings: Warnings{},
			msg:              "oidc secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy-1": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy-1",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientID:              "foo",
							ClientSecret:          "oidc-secret",
							AuthEndpoint:          "https://foo.com/auth",
							TokenEndpoint:         "https://foo.com/token",
							JWKSURI:               "https://foo.com/certs",
							EndSessionEndpoint:    "https://foo.com/logout",
							PostLogoutRedirectURI: "/_logout",
							AccessTokenEnable:     true,
						},
					},
				},
				"default/oidc-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientID:              "foo",
							ClientSecret:          "oidc-secret",
							AuthEndpoint:          "https://bar.com/auth",
							TokenEndpoint:         "https://bar.com/token",
							JWKSURI:               "https://bar.com/certs",
							EndSessionEndpoint:    "https://bar.com/logout",
							PostLogoutRedirectURI: "/_logout",
							AccessTokenEnable:     true,
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{
								"client-secret": []byte("super_secret_123"),
							},
						},
					},
				},
				oidcPolicyName: "default/oidc-policy-1",
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Only one oidc policy is allowed in a VirtualServer and its VirtualServerRoutes. Can't use default/oidc-policy-2. Use default/oidc-policy-1`,
				},
			},
			msg: "multiple oidc policies",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy",
					Namespace: "default",
				},
				{
					Name:      "oidc-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret:          "oidc-secret",
							AuthEndpoint:          "https://foo.com/auth",
							TokenEndpoint:         "https://foo.com/token",
							JWKSURI:               "https://foo.com/certs",
							EndSessionEndpoint:    "https://foo.com/logout",
							PostLogoutRedirectURI: "/_logout",
							ClientID:              "foo",
							AccessTokenEnable:     true,
							SSLVerifyDepth:        new(0),
						},
					},
				},
				"default/oidc-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret:          "oidc-secret",
							AuthEndpoint:          "https://bar.com/auth",
							TokenEndpoint:         "https://bar.com/token",
							JWKSURI:               "https://bar.com/certs",
							EndSessionEndpoint:    "https://bar.com/logout",
							PostLogoutRedirectURI: "/_logout",
							ClientID:              "bar",
							AccessTokenEnable:     true,
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{
								"client-secret": []byte("super_secret_123"),
							},
						},
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				Context: ctx,
				OIDC: &version2.OIDC{
					AuthEndpoint:          "https://foo.com/auth",
					TokenEndpoint:         "https://foo.com/token",
					JwksURI:               "https://foo.com/certs",
					ClientID:              "foo",
					ClientSecret:          "super_secret_123",
					RedirectURI:           "/_codexch",
					Scope:                 "openid",
					EndSessionEndpoint:    "https://foo.com/logout",
					PostLogoutRedirectURI: "/_logout",
					AccessTokenEnable:     true,
					ZoneSyncLeeway:        200,
					PolicyName:            "default/oidc-policy",
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple oidc policies in the same context is not valid. OIDC policy default/oidc-policy2 will be ignored`,
				},
			},
			msg: "multi oidc",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "hsts-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/hsts-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "hsts-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						HSTS: &conf_v1.HSTS{
							MaxAge:            nil,
							IncludeSubDomains: true,
							BehindProxy:       true,
							Preload:           false,
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`HSTS policy default/hsts-policy is missing required field maxAge`,
				},
			},
			msg: "hsts policy missing max age",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "hsts-policy",
					Namespace: "default",
				},
				{
					Name:      "hsts-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/hsts-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "hsts-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						HSTS: &conf_v1.HSTS{
							MaxAge:            new(1234567),
							IncludeSubDomains: true,
							BehindProxy:       true,
						},
					},
				},
				"default/hsts-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "hsts-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						HSTS: &conf_v1.HSTS{
							MaxAge:            new(7654321),
							IncludeSubDomains: false,
							BehindProxy:       false,
						},
					},
				},
			},
			policyOpts: policyOptions{tls: true},
			context:    "spec",
			expected: policiesCfg{
				Context: ctx,
				HSTS: &version2.HSTS{
					MaxAge:            1234567,
					IncludeSubDomains: true,
					BehindProxy:       true,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple HSTS policies in the same context are not valid. HSTS policy default/hsts-policy-2 will be ignored`,
				},
			},
			msg: "multiple hsts policies",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "hsts-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/hsts-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "hsts-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						HSTS: &conf_v1.HSTS{
							MaxAge:            new(1234567),
							IncludeSubDomains: true,
							BehindProxy:       true,
						},
					},
				},
			},
			policyOpts: policyOptions{tls: true},
			context:    "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`HSTS policy default/hsts-policy is not allowed in the route context`,
				},
			},
			msg: "hsts policy in route context",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "api-key-policy",
					Namespace: "default",
				},
				{
					Name:      "api-key-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/api-key-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
								Query:  []string{"api-key"},
							},
							ClientSecret: "api-key-secret",
						},
					},
				},
				"default/api-key-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
								Query:  []string{"api-key"},
							},
							ClientSecret: "api-key-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/api-key-secret", secrets.RoleAPIKey): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{
								"client1": []byte("password"),
							},
						},
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple API Key policies in the same context is not valid. API Key policy default/api-key-policy-2 will be ignored`,
				},
			},
			msg: "api key multi api key policies",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "api-key-policy",
					Namespace: "default",
				},
				{
					Name:      "api-key-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/api-key-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
								Query:  []string{"api-key"},
							},
							ClientSecret: "api-key-secret",
						},
					},
				},
				"default/api-key-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
								Query:  []string{"api-key"},
							},
							ClientSecret: "api-key-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/api-key-secret", secrets.RoleAPIKey): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{
								"client1": []byte("password"),
								"client2": []byte("password"),
							},
						},
						Error: errors.New("secret cannot be used for API key authentication: " +
							"every data key (ca.crt, namespace, token) is reserved by another " +
							"NGINX Ingress Controller feature"),
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`API Key default/api-key-policy references an invalid secret default/api-key-secret: secret cannot be used for API key authentication: every data key (ca.crt, namespace, token) is reserved by another NGINX Ingress Controller feature`,
				},
			},
			msg: "api key secret whose keys are all reserved",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "api-key-policy-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/api-key-policy-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							SuppliedIn: &conf_v1.SuppliedIn{
								Header: []string{"X-API-Key"},
							},
							ClientSecret: "api-key-secret-2",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					// Earlier invalid same-type policy stopped reference collection; api-key-secret-2 has no map entry
					secrets.RefKey("default/api-key-secret-1", secrets.RoleAPIKey): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`API Key default/api-key-policy-2 references a secret default/api-key-secret-2 that could not be resolved`,
				},
			},
			msg: "api key earlier invalid policy stops reference collection and later policy has no map entry",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "waf-policy",
					Namespace: "default",
				},
				{
					Name:      "waf-policy2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/waf-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "waf-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						WAF: &conf_v1.WAF{
							Enable:   true,
							ApPolicy: "default/dataguard-alarm",
						},
					},
				},
				"default/waf-policy2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "waf-policy2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						WAF: &conf_v1.WAF{
							Enable:   true,
							ApPolicy: "default/dataguard-alarm",
						},
					},
				},
			},
			policyOpts: policyOptions{
				apResources: &appProtectPolicyResources{
					Policies: map[string]string{
						"default/dataguard-alarm": "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
					},
					LogConfs: map[string]string{
						"default/logconf": "/etc/nginx/waf/nac-logconfs/default-logconf",
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				Context: ctx,
				WAF: &version2.WAF{
					Enable:   "on",
					ApPolicy: "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple WAF policies in the same context is not valid. WAF policy default/waf-policy2 will be ignored`,
				},
			},
			msg: "multi waf",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret:          "oidc-secret",
							AuthEndpoint:          "https://foo.com/auth",
							TokenEndpoint:         "https://foo.com/token",
							JWKSURI:               "https://foo.com/certs",
							EndSessionEndpoint:    "https://foo.com/logout",
							PostLogoutRedirectURI: "/_logout",
							ClientID:              "foo",
							AccessTokenEnable:     true,
							PKCEEnable:            true,
						},
					},
				},
			},
			policyOpts: policyOptions{
				replicas:       1,
				oidcPolicyName: "",
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{
								"client-secret": []byte("super_secret_123"),
							},
						},
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`OIDC policy default/oidc-policy has a secret and PKCE enabled. Secrets can't be used with PKCE`,
				},
			},
			msg: "oidc pkce yes secret yes",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							AuthEndpoint:          "https://foo.com/auth",
							TokenEndpoint:         "https://foo.com/token",
							JWKSURI:               "https://foo.com/certs",
							EndSessionEndpoint:    "https://foo.com/logout",
							PostLogoutRedirectURI: "/_logout",
							ClientID:              "foo",
							AccessTokenEnable:     true,
							PKCEEnable:            false,
						},
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Client secret is required for OIDC policy default/oidc-policy when not using PKCE`,
				},
			},
			msg: "oidc pkce no secret no",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:       "https://accounts.google.com",
							ClientID:     "my-client",
							ClientSecret: "oidc-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{},
						Error:  errors.New("secret is invalid"),
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`OIDCNative policy default/oidc-native-policy references an invalid secret default/oidc-secret: secret is invalid`,
				},
			},
			msg: "oidcNative referencing invalid secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:       "https://accounts.google.com",
							ClientID:     "my-client",
							ClientSecret: "oidc-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{
							Type: api_v1.SecretTypeTLS,
							Data: map[string][]byte{
								"client-secret": []byte("super_secret_123"),
							},
						},
					},
				},
			},
			context: "spec",
			expected: policiesCfg{
				OIDCProvider: &version2.OIDCProvider{
					Name:            "oidc_default_oidc_native_policy_default_test_vs",
					PolicyKey:       "default/oidc-native-policy",
					Issuer:          "https://accounts.google.com",
					ClientID:        "my-client",
					ClientSecret:    "super_secret_123",
					RedirectURI:     "/oidc_callback_oidc_default_oidc_native_policy_default_test_vs",
					CookieName:      "NGX_OIDC_oidc_default_oidc_native_policy_default_test_vs",
					SessionStore:    "oidc_sessions_oidc_default_oidc_native_policy_default_test_vs",
					SSLVerify:       true,
					SSLVerifyDepth:  1,
					ProxyLocation:   "/_oidc_idp_oidc_default_oidc_native_policy_default_test_vs",
					ProxyBufferSize: "32k",
				},
			},
			expectedWarnings: Warnings{},
			msg:              "oidcNative secret with an unrecognized type is accepted",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:       "https://accounts.google.com",
							ClientID:     "my-client",
							ClientSecret: "missing-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`OIDCNative policy default/oidc-native-policy references a secret default/missing-secret that could not be resolved`,
				},
			},
			msg: "oidcNative missing secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:       "https://accounts.google.com",
							ClientID:     "my-client",
							ClientSecret: "oidc-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: &api_v1.Secret{
							Data: map[string][]byte{},
						},
						Error: errors.New(`secret is missing required key "client-secret"`),
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`OIDCNative policy default/oidc-native-policy references an invalid secret default/oidc-secret: secret is missing required key "client-secret"`,
				},
			},
			msg: "oidcNative secret missing client-secret key",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-policy",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:       "https://accounts.google.com",
							ClientID:     "my-client",
							ClientSecret: "oidc-secret",
						},
					},
				},
			},
			policyOpts: policyOptions{
				secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
					secrets.RefKey("default/oidc-secret", secrets.RoleOIDC): {
						Secret: nil,
					},
				},
			},
			context: "route",
			expected: policiesCfg{
				ErrorReturn: &version2.Return{
					Code: 500,
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`OIDCNative policy default/oidc-native-policy references an invalid secret default/oidc-secret: secret doesn't exist`,
				},
			},
			msg: "oidcNative secret reference with nil Secret",
		},
		{
			policyRefs: []conf_v1.PolicyReference{
				{
					Name:      "oidc-native-1",
					Namespace: "default",
				},
				{
					Name:      "oidc-native-2",
					Namespace: "default",
				},
			},
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-1": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-1",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:   "https://accounts.google.com",
							ClientID: "client-1",
						},
					},
				},
				"default/oidc-native-2": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-native-2",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDCNative: &conf_v1.OIDCNative{
							Issuer:   "https://other.example.com",
							ClientID: "client-2",
						},
					},
				},
			},
			policyOpts: policyOptions{},
			context:    "route",
			expected: policiesCfg{
				Context: ctx,
				OIDCProvider: &version2.OIDCProvider{
					Name:            "oidc_default_oidc_native_1_default_test_vs",
					PolicyKey:       "default/oidc-native-1",
					Issuer:          "https://accounts.google.com",
					ClientID:        "client-1",
					RedirectURI:     "/oidc_callback_oidc_default_oidc_native_1_default_test_vs",
					CookieName:      "NGX_OIDC_oidc_default_oidc_native_1_default_test_vs",
					SessionStore:    "oidc_sessions_oidc_default_oidc_native_1_default_test_vs",
					SSLVerify:       true,
					SSLName:         "",
					SSLVerifyDepth:  1,
					ProxyLocation:   "/_oidc_idp_oidc_default_oidc_native_1_default_test_vs",
					ProxyBufferSize: "32k",
				},
			},
			expectedWarnings: Warnings{
				nil: {
					`Multiple oidcNative policies in the same context is not valid. OIDCNative policy default/oidc-native-2 will be ignored`,
				},
			},
			msg: "oidcNative duplicate in same context",
		},
	}

	for _, test := range tests {
		t.Run(test.msg, func(t *testing.T) {
			result, warnings := generatePolicies(ctx, ownerDetails, test.policyRefs, test.policies, test.context, test.path, test.policyOpts, &fakeBV, nil)
			result.BundleValidator = nil

			if diff := cmp.Diff(test.expected, result, cmpopts.IgnoreFields(policiesCfg{}, "Context")); diff != "" {
				t.Errorf("generatePolicies() '%v' mismatch (-want +got):\n%s", test.msg, diff)
			}
			if diff := cmp.Diff(test.expectedWarnings, warnings); diff != "" {
				t.Errorf(
					"generatePolicies() warnings mismatch (-want +got) for the case of %s:\n%s",
					test.msg,
					diff,
				)
			}
		})
	}
}

func TestIsPolicySupportedOnIngress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		policy   *conf_v1.Policy
		expected bool
	}{
		{
			name:     "AccessControl is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{AccessControl: &conf_v1.AccessControl{Allow: []string{"127.0.0.1"}}}},
			expected: true,
		},
		{
			name:     "CORS is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{CORS: &conf_v1.CORS{}}},
			expected: true,
		},
		{
			name:     "ConnectionLimit is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{ConnectionLimit: &conf_v1.ConnectionLimit{Connections: 10}}},
			expected: true,
		},
		{
			name:     "IngressMTLS is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{IngressMTLS: &conf_v1.IngressMTLS{ClientCertSecret: "ca"}}},
			expected: true,
		},
		{
			name:     "EgressMTLS is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{EgressMTLS: &conf_v1.EgressMTLS{}}},
			expected: true,
		},
		{
			name:     "RateLimit is not supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{RateLimit: &conf_v1.RateLimit{}}},
			expected: false,
		},
		{
			name:     "JWTAuth is not supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{JWTAuth: &conf_v1.JWTAuth{}}},
			expected: false,
		},
		{
			name:     "BasicAuth is not supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{BasicAuth: &conf_v1.BasicAuth{}}},
			expected: false,
		},
		{
			name:     "OIDC is not supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{OIDC: &conf_v1.OIDC{}}},
			expected: false,
		},
		{
			name:     "OIDCNative is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{OIDCNative: &conf_v1.OIDCNative{}}},
			expected: true,
		},
		{
			name:     "APIKey is not supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{APIKey: &conf_v1.APIKey{}}},
			expected: false,
		},
		{
			name:     "WAF is supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{}}},
			expected: true,
		},
		{
			name:     "Cache is not supported",
			policy:   &conf_v1.Policy{Spec: conf_v1.PolicySpec{Cache: &conf_v1.Cache{}}},
			expected: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsPolicySupportedOnIngress(tc.policy); got != tc.expected {
				t.Errorf("IsPolicySupportedOnIngress() = %v, want %v", got, tc.expected)
			}
		})
	}
}

func TestGeneratePolicies_UnsupportedOnIngress(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ingOwnerDetails := policyOwnerDetails{
		owner:           nil,
		ownerName:       "cafe-ingress",
		ownerNamespace:  "default",
		parentNamespace: "default",
		parentName:      "cafe-ingress",
		parentType:      "ing",
	}
	policyRef := []conf_v1.PolicyReference{{Name: "test-policy", Namespace: "default"}}

	unsupportedPolicies := map[string]*conf_v1.Policy{
		"RateLimit": {ObjectMeta: meta_v1.ObjectMeta{Name: "test-policy", Namespace: "default"}, Spec: conf_v1.PolicySpec{RateLimit: &conf_v1.RateLimit{}}},
		"JWTAuth":   {ObjectMeta: meta_v1.ObjectMeta{Name: "test-policy", Namespace: "default"}, Spec: conf_v1.PolicySpec{JWTAuth: &conf_v1.JWTAuth{}}},
		"BasicAuth": {ObjectMeta: meta_v1.ObjectMeta{Name: "test-policy", Namespace: "default"}, Spec: conf_v1.PolicySpec{BasicAuth: &conf_v1.BasicAuth{}}},
		"OIDC":      {ObjectMeta: meta_v1.ObjectMeta{Name: "test-policy", Namespace: "default"}, Spec: conf_v1.PolicySpec{OIDC: &conf_v1.OIDC{}}},
		"APIKey":    {ObjectMeta: meta_v1.ObjectMeta{Name: "test-policy", Namespace: "default"}, Spec: conf_v1.PolicySpec{APIKey: &conf_v1.APIKey{}}},
		"Cache":     {ObjectMeta: meta_v1.ObjectMeta{Name: "test-policy", Namespace: "default"}, Spec: conf_v1.PolicySpec{Cache: &conf_v1.Cache{}}},
	}

	for policyType, pol := range unsupportedPolicies {
		t.Run(policyType, func(t *testing.T) {
			t.Parallel()
			policies := map[string]*conf_v1.Policy{"default/test-policy": pol}
			result, warnings := generatePolicies(ctx, ingOwnerDetails, policyRef, policies, "spec", "", policyOptions{}, nil, nil)

			if result.ErrorReturn == nil || result.ErrorReturn.Code != 500 {
				t.Errorf("generatePolicies() expected ErrorReturn{500} for unsupported policy type %s on Ingress, got %v", policyType, result.ErrorReturn)
			}
			if len(warnings[nil]) == 0 {
				t.Errorf("generatePolicies() expected a warning for unsupported policy type %s on Ingress", policyType)
			}
		})
	}
}

func TestGenerateLRZPolicyGroupMap(t *testing.T) {
	t.Parallel()
	tests := []struct {
		lrz      version2.LimitReqZone
		expected *version2.Map
	}{
		{
			lrz: version2.LimitReqZone{
				ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
				Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
				PolicyValue:   "rl_vsnamespace_vsname_match_gold",
				GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
				PolicyResult:  "$jwt_claim_sub",
			},
			expected: &version2.Map{
				Source:   "$rl_vsnamespace_vsname_group_sub_spec",
				Variable: "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
				Parameters: []version2.Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "rl_vsnamespace_vsname_match_gold",
						Result: "Val$jwt_claim_sub",
					},
				},
			},
		},
	}

	for _, test := range tests {
		result := generateLRZPolicyGroupMap(test.lrz)
		if diff := cmp.Diff(test.expected, result); diff != "" {
			t.Errorf("generateLRZPolicyGroupMap() mismatch (-want +got):\n%s", diff)
		}
	}
}

func TestGenerateLRZGroupMaps(t *testing.T) {
	t.Parallel()
	tests := []struct {
		lrzs     []version2.LimitReqZone
		expected map[string]*version2.Map
	}{
		{
			lrzs: []version2.LimitReqZone{
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Gold",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
					PolicyValue:   "rl_vsnamespace_vsname_match_gold",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Silver",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
					PolicyValue:   "rl_vsnamespace_vsname_match_silver",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Bronze",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
					PolicyValue:   "rl_vsnamespace_vsname_match_bronze",
					PolicyResult:  "$jwt_claim_sub",
					GroupDefault:  true,
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
			},
			expected: map[string]*version2.Map{
				"$rl_vsnamespace_vsname_group_sub_spec": {
					Source:   "$jwt_vsnamespace_vsname_sub",
					Variable: "$rl_vsnamespace_vsname_group_sub_spec",
					Parameters: []version2.Parameter{
						{
							Value:  "default",
							Result: "rl_vsnamespace_vsname_match_bronze",
						},
						{
							Value:  "Gold",
							Result: "rl_vsnamespace_vsname_match_gold",
						},
						{
							Value:  "Silver",
							Result: "rl_vsnamespace_vsname_match_silver",
						},
						{
							Value:  "Bronze",
							Result: "rl_vsnamespace_vsname_match_bronze",
						},
					},
				},
			},
		},
		{
			lrzs: []version2.LimitReqZone{
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Gold",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
					PolicyValue:   "rl_vsnamespace_vsname_match_gold",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Silver",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
					PolicyValue:   "rl_vsnamespace_vsname_match_silver",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Bronze",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_spec",
					PolicyValue:   "rl_vsnamespace_vsname_match_bronze",
					PolicyResult:  "$jwt_claim_sub",
					GroupDefault:  true,
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Gold",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_subroute",
					PolicyValue:   "rl_vsnamespace_vsname_match_gold",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Silver",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_subroute",
					PolicyValue:   "rl_vsnamespace_vsname_match_silver",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Bronze",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_subroute",
					PolicyValue:   "rl_vsnamespace_vsname_match_bronze",
					PolicyResult:  "$jwt_claim_sub",
					GroupDefault:  true,
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
			},
			expected: map[string]*version2.Map{
				"$rl_vsnamespace_vsname_group_sub_spec": {
					Source:   "$jwt_vsnamespace_vsname_sub",
					Variable: "$rl_vsnamespace_vsname_group_sub_spec",
					Parameters: []version2.Parameter{
						{
							Value:  "default",
							Result: "rl_vsnamespace_vsname_match_bronze",
						},
						{
							Value:  "Gold",
							Result: "rl_vsnamespace_vsname_match_gold",
						},
						{
							Value:  "Silver",
							Result: "rl_vsnamespace_vsname_match_silver",
						},
						{
							Value:  "Bronze",
							Result: "rl_vsnamespace_vsname_match_bronze",
						},
					},
				},
				"$rl_vsnamespace_vsname_group_sub_subroute": {
					Source:   "$jwt_vsnamespace_vsname_sub",
					Variable: "$rl_vsnamespace_vsname_group_sub_subroute",
					Parameters: []version2.Parameter{
						{
							Value:  "default",
							Result: "rl_vsnamespace_vsname_match_bronze",
						},
						{
							Value:  "Gold",
							Result: "rl_vsnamespace_vsname_match_gold",
						},
						{
							Value:  "Silver",
							Result: "rl_vsnamespace_vsname_match_silver",
						},
						{
							Value:  "Bronze",
							Result: "rl_vsnamespace_vsname_match_bronze",
						},
					},
				},
			},
		},
		{
			lrzs: []version2.LimitReqZone{
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Premium",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_route",
					PolicyValue:   "rl_vsnamespace_vsname_match_premium",
					PolicyResult:  "$jwt_claim_sub",
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
				{
					ZoneName:      "pol_rl_polnamespace_my-zone_vsnamespace_vsname",
					Key:           "$pol_rl_polnamespace_my_zone_vsnamespace_vsname",
					GroupValue:    "Basic",
					GroupVariable: "$rl_vsnamespace_vsname_group_sub_route",
					PolicyValue:   "rl_vsnamespace_vsname_match_basic",
					PolicyResult:  "$jwt_claim_sub",
					GroupDefault:  true,
					GroupSource:   "$jwt_vsnamespace_vsname_sub",
				},
			},
			expected: map[string]*version2.Map{
				"$rl_vsnamespace_vsname_group_sub_route": {
					Source:   "$jwt_vsnamespace_vsname_sub",
					Variable: "$rl_vsnamespace_vsname_group_sub_route",
					Parameters: []version2.Parameter{
						{
							Value:  "default",
							Result: "rl_vsnamespace_vsname_match_basic",
						},
						{
							Value:  "Premium",
							Result: "rl_vsnamespace_vsname_match_premium",
						},
						{
							Value:  "Basic",
							Result: "rl_vsnamespace_vsname_match_basic",
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		result := generateLRZGroupMaps(test.lrzs)
		for k, v := range test.expected {
			sort.Slice(v.Parameters, func(i, j int) bool { return v.Parameters[i].Value < v.Parameters[j].Value })
			sort.Slice(result[k].Parameters, func(i, j int) bool { return result[k].Parameters[i].Value < result[k].Parameters[j].Value })
			if diff := cmp.Diff(v, result[k]); diff != "" {
				t.Errorf("generateLRZGroupMaps() mismatch (-want +got):\n%s", diff)
			}
		}
	}
}

func TestRFC1123ToSnake(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "valid",
			input:    "api-policy-1",
			expected: "api_policy_1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !cmp.Equal(rfc1123ToSnake(tt.input), tt.expected) {
				t.Error(cmp.Diff(rfc1123ToSnake(tt.input), tt.expected))
			}
		})
	}
}

func TestVariableSafeName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input    string
		expected string
	}{
		{input: "cafe", expected: "cafe"},
		{input: "cafe-v1", expected: "cafe_v1"},
		{input: "cafe.v1", expected: "cafe_v1_6e69b3bb_"},
		{input: "default/cafe-v1", expected: "default_cafe_v1"},
		{input: "default/cafe.v1", expected: "default_cafe_v1_89983ead_"},
		{input: "default/cafe-v1-89983ead", expected: "default_cafe_v1_89983ead"},
	}
	for _, tt := range tests {
		if got := variableSafeName(tt.input); got != tt.expected {
			t.Errorf("variableSafeName(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestVariableNamesForDottedResourceNames(t *testing.T) {
	t.Parallel()
	validVariable := regexp.MustCompile(`^\$?[A-Za-z0-9_]+$`)

	vsOwner := func(name string) policyOwnerDetails {
		return policyOwnerDetails{ownerNamespace: "default", ownerName: name, parentNamespace: "default", parentName: name, parentType: "vs"}
	}
	vsrOwner := func(name string) policyOwnerDetails {
		return policyOwnerDetails{ownerNamespace: "default", ownerName: name, parentNamespace: "default", parentName: "cafe", parentType: "vs"}
	}
	rateLimit := func(polName, parentName string) version2.LimitReqZone {
		pol := &conf_v1.Policy{
			ObjectMeta: meta_v1.ObjectMeta{Name: polName, Namespace: "default"},
			Spec: conf_v1.PolicySpec{RateLimit: &conf_v1.RateLimit{
				Key:       "$jwt_claim_sub",
				Condition: &conf_v1.RateLimitCondition{JWT: &conf_v1.JWTCondition{Claim: "sub", Match: "gold"}},
			}},
		}
		zoneName := rfc1123ToSnake(fmt.Sprintf("pol_rl_default_%s_default_%s_vs", polName, parentName))
		lrz, _ := generateGroupedLimitReqZone(zoneName, pol, 1, vsOwner(parentName), false, "spec", "/")
		if m := generateLRZPolicyGroupMap(lrz); m.Variable != lrz.Key {
			t.Errorf("policy group map variable %q differs from zone key %q", m.Variable, lrz.Key)
		}
		return lrz
	}
	apiKeyMapName := func(polName, parentName string) string {
		p := newPoliciesConfig(nil)
		apiKey := &conf_v1.APIKey{SuppliedIn: &conf_v1.SuppliedIn{Header: []string{"X-API-Key"}}, ClientSecret: "api-key-secret"}
		secretRefs := map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/api-key-secret", secrets.RoleAPIKey): {Secret: &api_v1.Secret{}},
		}
		if res := p.addAPIKeyConfig(apiKey, "default/"+polName, "default", vsOwner(parentName), secretRefs); res.isError {
			t.Fatalf("addAPIKeyConfig() failed: %v", res.warnings)
		}
		return p.APIKey.Key.MapName
	}

	builders := []struct {
		msg   string
		build func(name string) string
	}{
		{"CORS of a VirtualServer", func(n string) string { return generateCORSVariableName("default/cors", vsOwner(n)) }},
		{"CORS of a VirtualServerRoute", func(n string) string { return generateCORSVariableName("default/cors", vsrOwner(n)) }},
		{"CORS of a Policy", func(n string) string { return generateCORSVariableName("default/"+n, vsOwner("cafe")) }},
		{"API key of a VirtualServer", func(n string) string { return apiKeyMapName("api-key", n) }},
		{"API key of a Policy", func(n string) string { return apiKeyMapName(n, "cafe") }},
		{"rate limit group of a VirtualServer", func(n string) string { return rateLimit("rl", n).GroupVariable }},
		{"rate limit key of a VirtualServer", func(n string) string { return rateLimit("rl", n).Key }},
		{"rate limit key of a Policy", func(n string) string { return rateLimit(n, "cafe").Key }},
		{"VirtualServer matches", func(n string) string {
			vs := &conf_v1.VirtualServer{ObjectMeta: meta_v1.ObjectMeta{Name: n, Namespace: "default"}}
			return NewVSVariableNamer(vs).GetNameForVariableForMatchesRouteMainMap(0)
		}},
		{"JWT claim set", func(n string) string { return generateAuthJwtClaimSetVariable("sub", vsOwner(n)) }},
		{"JWT authorization of a VirtualServer", func(n string) string { return generateJWTAuthzVariable(vsOwner(n), "default", "jwt") }},
		{"JWT authorization of a Policy", func(n string) string { return generateJWTAuthzVariable(vsOwner("cafe"), "default", n) }},
		{"JWT authorization reset", func(n string) string { return generateJWTAuthzNoneVariable("default", n) }},
	}

	// "cafe-v1-89983ead" ends in the hash that "default/cafe.v1" gets.
	names := []string{"cafe.v1", "cafe-v1", "cafe-v1-89983ead"}
	for _, b := range builders {
		seen := make(map[string]string)
		for _, name := range names {
			v := b.build(name)
			if !validVariable.MatchString(v) {
				t.Errorf("%s: %q gives invalid variable %q", b.msg, name, v)
			}
			if other, ok := seen[v]; ok {
				t.Errorf("%s: %q and %q share variable %q", b.msg, other, name, v)
			}
			seen[v] = name
		}
	}
}

func TestAddWafConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		wafInput     *conf_v1.WAF
		polKey       string
		polNamespace string
		apResources  *appProtectPolicyResources
		wafConfig    *version2.WAF
		expected     *validationResults
		msg          string
	}{
		{
			wafInput: &conf_v1.WAF{
				Enable: true,
			},
			polKey:       "default/waf-policy",
			polNamespace: "default",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{},
				LogConfs: map[string]string{},
			},
			wafConfig: &version2.WAF{
				Enable: "on",
			},
			expected: &validationResults{isError: false},
			msg:      "valid waf config, default App Protect config",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   true,
				ApPolicy: "dataguard-alarm",
				SecurityLog: &conf_v1.SecurityLog{
					Enable:    true,
					ApLogConf: "logconf",
					LogDest:   "syslog:server=127.0.0.1:514",
				},
			},
			polKey:       "default/waf-policy",
			polNamespace: "default",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{
					"default/dataguard-alarm": "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				},
				LogConfs: map[string]string{
					"default/logconf": "/etc/nginx/waf/nac-logconfs/default-logconf",
				},
			},
			wafConfig: &version2.WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			expected: &validationResults{isError: false},
			msg:      "valid waf config",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   true,
				ApPolicy: "dataguard-alarm",
				SecurityLogs: []*conf_v1.SecurityLog{
					{
						Enable:    true,
						ApLogConf: "logconf",
						LogDest:   "syslog:server=127.0.0.1:514",
					},
				},
			},
			polKey:       "default/waf-policy",
			polNamespace: "default",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{
					"default/dataguard-alarm": "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				},
				LogConfs: map[string]string{
					"default/logconf": "/etc/nginx/waf/nac-logconfs/default-logconf",
				},
			},
			wafConfig: &version2.WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			expected: &validationResults{isError: false},
			msg:      "valid waf config",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   true,
				ApPolicy: "default/dataguard-alarm",
				SecurityLog: &conf_v1.SecurityLog{
					Enable:    true,
					ApLogConf: "default/logconf",
					LogDest:   "syslog:server=127.0.0.1:514",
				},
			},
			polKey:       "default/waf-policy",
			polNamespace: "",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{
					"default/dataguard-alarm": "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				},
				LogConfs: map[string]string{},
			},
			wafConfig: &version2.WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			expected: &validationResults{
				isError: true,
				warnings: []string{
					`WAF policy default/waf-policy references an invalid or non-existing log config default/logconf`,
				},
			},
			msg: "invalid waf config, apLogConf references non-existing log conf",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   true,
				ApPolicy: "default/dataguard-alarm",
				SecurityLog: &conf_v1.SecurityLog{
					Enable:  true,
					LogDest: "syslog:server=127.0.0.1:514",
				},
			},
			polKey:       "default/waf-policy",
			polNamespace: "",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{},
				LogConfs: map[string]string{
					"default/logconf": "/etc/nginx/waf/nac-logconfs/default-logconf",
				},
			},
			wafConfig: &version2.WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			expected: &validationResults{
				isError: true,
				warnings: []string{
					`WAF policy default/waf-policy references an invalid or non-existing App Protect policy default/dataguard-alarm`,
				},
			},
			msg: "invalid waf config, apLogConf references non-existing ap conf",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   true,
				ApPolicy: "ns1/dataguard-alarm",
				SecurityLog: &conf_v1.SecurityLog{
					Enable:    true,
					ApLogConf: "ns2/logconf",
					LogDest:   "syslog:server=127.0.0.1:514",
				},
			},
			polKey:       "default/waf-policy",
			polNamespace: "",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{
					"ns1/dataguard-alarm": "/etc/nginx/waf/nac-policies/ns1-dataguard-alarm",
				},
				LogConfs: map[string]string{
					"ns2/logconf": "/etc/nginx/waf/nac-logconfs/ns2-logconf",
				},
			},
			wafConfig: &version2.WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/ns1-dataguard-alarm",
				ApSecurityLogEnable: true,
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/ns2-logconf"},
			},
			expected: &validationResults{},
			msg:      "valid waf config, cross ns reference",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   false,
				ApPolicy: "dataguard-alarm",
			},
			polKey:       "default/waf-policy",
			polNamespace: "default",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{
					"default/dataguard-alarm": "/etc/nginx/waf/nac-policies/ns1-dataguard-alarm",
				},
				LogConfs: map[string]string{
					"default/logconf": "/etc/nginx/waf/nac-logconfs/ns2-logconf",
				},
			},
			wafConfig: &version2.WAF{
				Enable:   "off",
				ApPolicy: "/etc/nginx/waf/nac-policies/ns1-dataguard-alarm",
			},
			expected: &validationResults{},
			msg:      "valid waf config, disable waf",
		},
		{
			wafInput: &conf_v1.WAF{
				Enable:   true,
				ApBundle: "NginxDefaultPolicy.tgz",
				SecurityLog: &conf_v1.SecurityLog{
					Enable:      true,
					ApLogBundle: "secops_dashboard.tgz",
					LogDest:     "syslog:server=127.0.0.1:1514",
				},
			},
			polKey:       "default/waf-policy",
			polNamespace: "",
			apResources: &appProtectPolicyResources{
				Policies: map[string]string{
					"ns1/dataguard-alarm": "/etc/nginx/waf/nac-policies/ns1-dataguard-alarm",
				},
				LogConfs: map[string]string{
					"ns2/logconf": "/etc/nginx/waf/nac-logconfs/ns2-logconf",
				},
			},
			wafConfig: &version2.WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/ns1-dataguard-alarm",
				ApSecurityLogEnable: true,
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/ns2-logconf"},
			},
			expected: &validationResults{},
			msg:      "valid waf config using bundle",
		},
	}

	for _, test := range tests {
		polCfg := newPoliciesConfig(&fakeBV)
		result := polCfg.addWAFConfig(context.Background(), test.wafInput, test.polKey, test.polNamespace, test.apResources, false)
		if diff := cmp.Diff(test.expected.warnings, result.warnings); diff != "" {
			t.Errorf("policiesCfg.addWAFConfig() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

// Under PLM an apPolicy/apLogConf resolves to the fetched bundle path instead of an
// in-pod compiled AP resource. apResources is intentionally empty to prove resolution
// does not depend on the in-pod compilation lookup.
func TestAddWafConfigPLMResolvesAPRefs(t *testing.T) {
	t.Parallel()

	waf := &conf_v1.WAF{
		Enable:   true,
		ApPolicy: "default/dataguard-alarm",
		SecurityLogs: []*conf_v1.SecurityLog{
			{ApLogConf: "default/logconf", LogDest: "syslog:server=syslog-svc:514"},
		},
	}
	apResources := &appProtectPolicyResources{
		Policies: map[string]string{},
		LogConfs: map[string]string{},
	}

	polCfg := newPoliciesConfig(&fakeBV)
	result := polCfg.addWAFConfig(context.Background(), waf, "default/waf-policy", "default", apResources, true)

	if result.isError {
		t.Errorf("addWAFConfig() isError = true, want false; warnings: %v", result.warnings)
	}
	if len(result.warnings) != 0 {
		t.Errorf("addWAFConfig() unexpected warnings: %v", result.warnings)
	}
	if polCfg.WAF.ApPolicy != "" {
		t.Errorf("ApPolicy = %q, want empty under PLM", polCfg.WAF.ApPolicy)
	}
	if want := "/fake/bundle/path/fetched_default_waf-policy_policy.tgz"; polCfg.WAF.ApBundle != want {
		t.Errorf("ApBundle = %q, want %q", polCfg.WAF.ApBundle, want)
	}
	wantLog := []string{"/fake/bundle/path/fetched_default_waf-policy_log_0.tgz syslog:server=syslog-svc:514"}
	if diff := cmp.Diff(wantLog, polCfg.WAF.ApLogConf); diff != "" {
		t.Errorf("ApLogConf mismatch (-want +got):\n%s", diff)
	}
}

func TestOIDCNativeDefaultCAAndLocations(t *testing.T) {
	t.Parallel()
	ownerDetails := policyOwnerDetails{
		parentNamespace: "default",
		parentName:      "test",
		parentType:      "vs",
	}
	policyOpts := policyOptions{
		defaultCABundle:     "/etc/ssl/certs/ca-certificates.crt",
		oidcNativeLocations: make(map[string]oidcNativeLocationOwner),
	}
	policy := &conf_v1.OIDCNative{
		Issuer:   "https://accounts.google.com",
		ClientID: "client",
	}

	config := newPoliciesConfig(nil)
	result := config.addOIDCNativeConfig(policy, "default/first", "default", ownerDetails, policyOpts)
	if result.isError {
		t.Fatalf("unexpected OIDCNative error: %v", result.warnings)
	}
	if config.OIDCProvider.SSLTrustedCert != policyOpts.defaultCABundle || config.OIDCProvider.ProxyTrustedCertPath != policyOpts.defaultCABundle {
		t.Fatalf("expected default CA bundle to be used, got provider=%q proxy=%q", config.OIDCProvider.SSLTrustedCert, config.OIDCProvider.ProxyTrustedCertPath)
	}

	second := newPoliciesConfig(nil)
	result = second.addOIDCNativeConfig(&conf_v1.OIDCNative{
		Issuer:      "https://login.example.com",
		ClientID:    "second-client",
		RedirectURI: config.OIDCProvider.RedirectURI,
	}, "default/second", "default", ownerDetails, policyOpts)
	if !result.isError {
		t.Fatal("expected duplicate OIDCNative callback location to be rejected")
	}

	postLogoutOpts := policyOpts
	postLogoutOpts.oidcNativeLocations = make(map[string]oidcNativeLocationOwner)
	firstPostLogout := newPoliciesConfig(nil)
	result = firstPostLogout.addOIDCNativeConfig(&conf_v1.OIDCNative{
		Issuer:                "https://accounts.google.com",
		ClientID:              "post-logout-client",
		PostLogoutRedirectURI: "/logout",
	}, "default/post-logout", "default", ownerDetails, postLogoutOpts)
	if result.isError {
		t.Fatalf("unexpected OIDCNative post-logout error: %v", result.warnings)
	}
	if firstPostLogout.OIDCProvider.PostLogoutLocation == nil {
		t.Fatal("expected the first provider to keep its post-logout location")
	}

	// Two different providers sharing the same postLogoutRedirectURI is not
	// ambiguous (the generated location is a static, provider-agnostic
	// return); it must be deduplicated rather than rejected.
	secondPostLogout := newPoliciesConfig(nil)
	result = secondPostLogout.addOIDCNativeConfig(&conf_v1.OIDCNative{
		Issuer:                "https://login.example.com",
		ClientID:              "second-post-logout-client",
		PostLogoutRedirectURI: "/logout",
	}, "default/second-post-logout", "default", ownerDetails, postLogoutOpts)
	if result.isError {
		t.Fatalf("expected sharing a postLogoutRedirectURI across providers to be valid: %v", result.warnings)
	}
	if secondPostLogout.OIDCProvider.PostLogoutLocation != nil {
		t.Fatal("expected the second provider's duplicate post-logout location to be dropped")
	}

	callbackCollision := newPoliciesConfig(nil)
	result = callbackCollision.addOIDCNativeConfig(&conf_v1.OIDCNative{
		Issuer:      "https://login.example.com",
		ClientID:    "callback-client",
		RedirectURI: "/logout",
	}, "default/callback", "default", ownerDetails, postLogoutOpts)
	if !result.isError {
		t.Fatal("expected callback and post-logout location collision to be rejected")
	}

	reused := newPoliciesConfig(nil)
	result = reused.addOIDCNativeConfig(policy, "default/first", "default", ownerDetails, policyOpts)
	if result.isError {
		t.Fatalf("expected reusing the same OIDCNative provider to be valid: %v", result.warnings)
	}
}

// TestOIDCAndOIDCNativeSharedLocationRegistry covers NJS OIDC and OIDCNative
// used on different routes of the same VS (e.g. NJS at the spec level, native
// overriding one route) -- a combination the design explicitly supports.
// addOIDCConfig and addOIDCNativeConfig are called against a single shared
// policyOptions, mirroring how GenerateVirtualServerConfig reuses one
// policyOptions across every route in a VS. Real Keycloak-based repro: an
// OIDCNative policy with postLogoutRedirectURI: /_logout (as shown in
// examples/custom-resources/oidc-native/oidc-native-policy.yaml) alongside
// any NJS OIDC policy produced a duplicate `location "/_logout"` and an
// nginx -t failure, because oidc.tmpl always renders /_logout as a static
// fallback page regardless of any policy field.
func TestOIDCAndOIDCNativeSharedLocationRegistry(t *testing.T) {
	t.Parallel()
	ownerDetails := policyOwnerDetails{
		parentNamespace: "default",
		parentName:      "test",
		parentType:      "vs",
	}

	t.Run("native postLogoutRedirectURI collides with NJS's fixed /_logout", func(t *testing.T) {
		t.Parallel()
		sharedOpts := policyOptions{oidcNativeLocations: make(map[string]oidcNativeLocationOwner)}

		njs := newPoliciesConfig(nil)
		njsResult := njs.addOIDCConfig(&conf_v1.OIDC{
			ClientID:      "njs-client",
			PKCEEnable:    true,
			AuthEndpoint:  "https://login.example.com/auth",
			TokenEndpoint: "https://login.example.com/token",
			JWKSURI:       "https://login.example.com/jwks",
		}, "default/njs-policy", "default", sharedOpts)
		if njsResult.isError {
			t.Fatalf("unexpected OIDC error: %v", njsResult.warnings)
		}

		native := newPoliciesConfig(nil)
		nativeResult := native.addOIDCNativeConfig(&conf_v1.OIDCNative{
			Issuer:                "https://login.example.com",
			ClientID:              "native-client",
			PostLogoutRedirectURI: "/_logout",
		}, "default/native-policy", "default", ownerDetails, sharedOpts)
		if !nativeResult.isError {
			t.Fatal("expected OIDCNative postLogoutRedirectURI=/_logout to be rejected when NJS OIDC is also on the VS")
		}
	})

	t.Run("native postLogoutRedirectURI does not collide with a distinct path", func(t *testing.T) {
		t.Parallel()
		sharedOpts := policyOptions{oidcNativeLocations: make(map[string]oidcNativeLocationOwner)}

		njs := newPoliciesConfig(nil)
		njsResult := njs.addOIDCConfig(&conf_v1.OIDC{
			ClientID:      "njs-client",
			PKCEEnable:    true,
			AuthEndpoint:  "https://login.example.com/auth",
			TokenEndpoint: "https://login.example.com/token",
			JWKSURI:       "https://login.example.com/jwks",
		}, "default/njs-policy", "default", sharedOpts)
		if njsResult.isError {
			t.Fatalf("unexpected OIDC error: %v", njsResult.warnings)
		}

		native := newPoliciesConfig(nil)
		nativeResult := native.addOIDCNativeConfig(&conf_v1.OIDCNative{
			Issuer:                "https://login.example.com",
			ClientID:              "native-client",
			PostLogoutRedirectURI: "/_native_logout",
		}, "default/native-policy", "default", ownerDetails, sharedOpts)
		if nativeResult.isError {
			t.Fatalf("expected NJS OIDC and OIDCNative to coexist when their generated locations don't collide: %v", nativeResult.warnings)
		}
	})

	t.Run("NJS callback collides with a native provider claiming the same custom redirectURI", func(t *testing.T) {
		t.Parallel()
		sharedOpts := policyOptions{oidcNativeLocations: make(map[string]oidcNativeLocationOwner)}

		native := newPoliciesConfig(nil)
		nativeResult := native.addOIDCNativeConfig(&conf_v1.OIDCNative{
			Issuer:      "https://login.example.com",
			ClientID:    "native-client",
			RedirectURI: "/_codexch",
		}, "default/native-policy", "default", ownerDetails, sharedOpts)
		if nativeResult.isError {
			t.Fatalf("unexpected OIDCNative error: %v", nativeResult.warnings)
		}

		njs := newPoliciesConfig(nil)
		njsResult := njs.addOIDCConfig(&conf_v1.OIDC{
			ClientID:      "njs-client",
			PKCEEnable:    true,
			AuthEndpoint:  "https://login.example.com/auth",
			TokenEndpoint: "https://login.example.com/token",
			JWKSURI:       "https://login.example.com/jwks",
			// NJS defaults RedirectURI to /_codexch, matching the native
			// policy's explicit override above.
		}, "default/njs-policy", "default", sharedOpts)
		if !njsResult.isError {
			t.Fatal("expected NJS OIDC's default callback /_codexch to be rejected when a native provider already claims it")
		}
	})
}
