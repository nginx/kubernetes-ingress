package configs

import (
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	api_v1 "k8s.io/api/core/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Scenario IDs refer to docs/developer/jwt-claim-routing-high-level-design.md.

const jwtRoutingEntryReset = "$jwt_authz_none_default_cafe"

// jwtRoutingVS matches /coffee on conditions; /tea has no matches.
func jwtRoutingVS(specPolicies, coffeePolicies []string, conditions []conf_v1.Condition, policies ...*conf_v1.Policy) VirtualServerEx {
	vsEx := jwtVS(specPolicies, map[string][]string{"/coffee": coffeePolicies}, policies...)
	vsEx.VirtualServer.Spec.Upstreams = append(vsEx.VirtualServer.Spec.Upstreams, conf_v1.Upstream{Name: "premium", Service: "premium-svc", Port: 80})
	vsEx.Endpoints["default/premium-svc:80"] = []string{"10.0.0.3:80"}
	for i := range vsEx.VirtualServer.Spec.Routes {
		if vsEx.VirtualServer.Spec.Routes[i].Path == "/coffee" {
			vsEx.VirtualServer.Spec.Routes[i].Matches = []conf_v1.Match{{
				Conditions: conditions,
				Action:     &conf_v1.Action{Pass: "premium"},
			}}
		}
	}
	return vsEx
}

func premiumClaim() []conf_v1.Condition {
	return []conf_v1.Condition{{JWTClaimPath: "user_details.level", Value: "~^Premium$"}}
}

func entryLocation(t *testing.T, cfg version2.VirtualServerConfig, path string) version2.InternalRedirectLocation {
	t.Helper()
	for _, l := range cfg.Server.InternalRedirectLocations {
		if l.Path == path {
			return l
		}
	}
	t.Fatalf("no internal redirect location %q", path)
	return version2.InternalRedirectLocation{}
}

func mapByVariable(t *testing.T, cfg version2.VirtualServerConfig, variable string) version2.Map {
	t.Helper()
	for _, m := range cfg.Maps {
		if m.Variable == variable {
			return m
		}
	}
	t.Fatalf("no map for %s", variable)
	return version2.Map{}
}

func basicAuthPolicy(name string) *conf_v1.Policy {
	return &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       conf_v1.PolicySpec{BasicAuth: &conf_v1.BasicAuth{Realm: name, Secret: name + "-htpasswd"}},
	}
}

func withHtpasswdSecrets(vsEx VirtualServerEx, names ...string) VirtualServerEx {
	if vsEx.SecretRefs == nil {
		vsEx.SecretRefs = map[secrets.SecretRefKey]*secrets.SecretReference{}
	}
	for _, n := range names {
		vsEx.SecretRefs[secrets.RefKey("default/"+n+"-htpasswd", secrets.RoleHtpasswd)] = &secrets.SecretReference{
			Secret: &api_v1.Secret{},
			Path:   "/etc/nginx/secrets/default-" + n + "-htpasswd",
		}
	}
	return vsEx
}

func rateLimitPolicy(name, rate string) *conf_v1.Policy {
	return &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       conf_v1.PolicySpec{RateLimit: &conf_v1.RateLimit{Rate: rate, ZoneSize: "10M", Key: "${binary_remote_addr}"}},
	}
}

func corsPolicy(name string) *conf_v1.Policy {
	return &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       conf_v1.PolicySpec{CORS: &conf_v1.CORS{AllowOrigin: []string{"https://example.com"}}},
	}
}

// S1, S2, R9.
func TestJWTRouting_ClaimConditionMap(t *testing.T) {
	t.Parallel()

	cfg, warnings := generateJWTTestConfig(t, jwtRoutingVS(nil, []string{"jwt"}, premiumClaim(), jwtPolicy("jwt", nil)))
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	wantClaimSets := []version2.AuthJWTClaimSet{{Variable: "$jwt_default_cafe_vs_user_details_level", Claim: "user_details level"}}
	if diff := cmp.Diff(wantClaimSets, cfg.AuthJWTClaimSets); diff != "" {
		t.Errorf("AuthJWTClaimSets mismatch (-want +got):\n%s", diff)
	}

	m := mapByVariable(t, cfg, "$vs_default_cafe_matches_0_match_0_cond_0")
	want := version2.Map{
		Source:   "$jwt_default_cafe_vs_user_details_level",
		Variable: "$vs_default_cafe_matches_0_match_0_cond_0",
		Parameters: []version2.Parameter{
			{Value: `""`, Result: "0"},
			{Value: `"~^Premium$"`, Result: "1"},
			{Value: "default", Result: "0"},
		},
	}
	if diff := cmp.Diff(want, m); diff != "" {
		t.Errorf("condition map mismatch (-want +got):\n%s", diff)
	}
}

// S4 (R9): a missing claim never matches a value, a negated value or a regex; only "" matches it.
func TestJWTRouting_MissingClaimKeys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		value string
		want  []version2.Parameter
	}{
		{"Premium", []version2.Parameter{{Value: `""`, Result: "0"}, {Value: `"Premium"`, Result: "1"}, {Value: "default", Result: "0"}}},
		{"!guest", []version2.Parameter{{Value: `""`, Result: "0"}, {Value: `"guest"`, Result: "0"}, {Value: "default", Result: "1"}}},
		{"!", []version2.Parameter{{Value: `""`, Result: "0"}, {Value: "default", Result: "1"}}},
		{"", []version2.Parameter{{Value: `""`, Result: "1"}, {Value: "default", Result: "0"}}},
	}
	for _, tc := range tests {
		got := generateParametersForJWTMatchesRouteMap(tc.value, "1")
		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("value %q mismatch (-want +got):\n%s", tc.value, diff)
		}
	}
}

// S5: jwtHeader and the $jwt_claim_/$jwt_header_ variables are used directly as map sources.
func TestJWTRouting_HeaderAndVariableSources(t *testing.T) {
	t.Parallel()

	tests := []struct {
		condition conf_v1.Condition
		want      string
	}{
		{conf_v1.Condition{JWTHeader: "kid"}, "$jwt_header_kid"},
		{conf_v1.Condition{Variable: "$jwt_claim_sub"}, "$jwt_claim_sub"},
		{conf_v1.Condition{Variable: "$jwt_header_alg"}, "$jwt_header_alg"},
	}
	for _, tc := range tests {
		if got := getNameForSourceForMatchesRouteMapFromCondition(tc.condition); got != tc.want {
			t.Errorf("source for %+v = %q, want %q", tc.condition, got, tc.want)
		}
		if !isJWTCondition(tc.condition) {
			t.Errorf("isJWTCondition(%+v) = false", tc.condition)
		}
	}
	for _, c := range []conf_v1.Condition{{Header: "x-jwt"}, {Variable: "$request_method"}, {Cookie: "jwt"}} {
		if isJWTCondition(c) {
			t.Errorf("isJWTCondition(%+v) = true", c)
		}
	}
}

// S1, S8, S12 (R1, R2): the entry location of a JWT route validates the token, then routes after ACCESS.
func TestJWTRouting_EntryValidatesBeforeRouting(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		spec, coffee   []string
		wantEntryAuth  bool
		wantTargetAuth bool
	}{
		{name: "route-level policy", coffee: []string{"jwt"}, wantEntryAuth: true, wantTargetAuth: true},
		{name: "spec-level policy is inherited from server", spec: []string{"jwt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, warnings := generateJWTTestConfig(t, jwtRoutingVS(tc.spec, tc.coffee, premiumClaim(), jwtPolicy("jwt", nil)))
			if len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", warnings)
			}
			entry := entryLocation(t, cfg, "/coffee")
			if !entry.ValidateBeforeRouting {
				t.Error("ValidateBeforeRouting = false")
			}
			if entry.Destination != "$vs_default_cafe_matches_0" {
				t.Errorf("Destination = %q", entry.Destination)
			}
			if (entry.JWTAuth != nil) != tc.wantEntryAuth {
				t.Errorf("entry JWTAuth = %+v, want set: %v", entry.JWTAuth, tc.wantEntryAuth)
			}
			if entry.PoliciesErrorReturn != nil {
				t.Errorf("entry PoliciesErrorReturn = %+v", entry.PoliciesErrorReturn)
			}
			// R5: targets keep their policies.
			target := locationByPath(t, cfg, "/internal_location_matches_0_match_0")
			if (target.JWTAuth != nil) != tc.wantTargetAuth {
				t.Errorf("target JWTAuth = %+v, want set: %v", target.JWTAuth, tc.wantTargetAuth)
			}
		})
	}
}

// S12: a VSR subroute's own policy and a policy inherited from the VS route are both validated in the entry.
func TestJWTRouting_VSRSubroute(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		vsRoutePolicy  []conf_v1.PolicyReference
		subroutePolicy []conf_v1.PolicyReference
	}{
		{name: "subroute policy", subroutePolicy: []conf_v1.PolicyReference{{Name: "jwt", Namespace: "default"}}},
		{name: "policy inherited from the VS route", vsRoutePolicy: []conf_v1.PolicyReference{{Name: "jwt", Namespace: "default"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vsEx := jwtVS(nil, nil, jwtPolicy("jwt", nil))
			vsEx.VirtualServer.Spec.Routes = []conf_v1.Route{{Path: "/tea", Route: "default/tea", Policies: tc.vsRoutePolicy}}
			vsEx.VirtualServerRoutes = []*conf_v1.VirtualServerRoute{{
				ObjectMeta: meta_v1.ObjectMeta{Name: "tea", Namespace: "default"},
				Spec: conf_v1.VirtualServerRouteSpec{
					Host:      "cafe.example.com",
					Upstreams: []conf_v1.Upstream{{Name: "tea", Service: "tea-svc", Port: 80}},
					Subroutes: []conf_v1.Route{{
						Path:     "/tea",
						Policies: tc.subroutePolicy,
						Matches: []conf_v1.Match{{
							Conditions: []conf_v1.Condition{{JWTHeader: "kid", Value: "0001"}},
							Action:     &conf_v1.Action{Pass: "tea"},
						}},
						Action: &conf_v1.Action{Pass: "tea"},
					}},
				},
			}}

			cfg, warnings := generateJWTTestConfig(t, vsEx)
			if len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", warnings)
			}
			entry := entryLocation(t, cfg, "/tea")
			if !entry.ValidateBeforeRouting || entry.JWTAuth == nil {
				t.Errorf("entry = %+v, want validate-before-routing with the subroute's JWT policy", entry)
			}
		})
	}
}

// S13 (R2): the entry location applies the route's BasicAuth, not the spec's.
func TestJWTRouting_EntryUsesRoutePolicies(t *testing.T) {
	t.Parallel()

	vsEx := withHtpasswdSecrets(jwtRoutingVS([]string{"spec-basic"}, []string{"jwt", "route-basic"}, premiumClaim(),
		jwtPolicy("jwt", nil), basicAuthPolicy("spec-basic"), basicAuthPolicy("route-basic")), "spec-basic", "route-basic")

	cfg, warnings := generateJWTTestConfig(t, vsEx)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	entry := entryLocation(t, cfg, "/coffee")
	if entry.BasicAuth == nil || entry.BasicAuth.Realm != "route-basic" {
		t.Errorf("entry BasicAuth = %+v, want the route's", entry.BasicAuth)
	}
}

// S14 (R2): the entry answers CORS preflights and adds CORS headers to its own errors.
func TestJWTRouting_EntryCORS(t *testing.T) {
	t.Parallel()

	cfg, warnings := generateJWTTestConfig(t, jwtRoutingVS(nil, []string{"jwt", "cors"}, premiumClaim(), jwtPolicy("jwt", nil), corsPolicy("cors")))
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	entry := entryLocation(t, cfg, "/coffee")
	if !entry.CORSEnabled || len(entry.AddHeaders) == 0 {
		t.Errorf("entry CORSEnabled = %v, AddHeaders = %v", entry.CORSEnabled, entry.AddHeaders)
	}
}

// S15 (R4): the entry renders the route's error pages, and the gRPC mapping when every target is gRPC.
func TestJWTRouting_EntryErrorPages(t *testing.T) {
	t.Parallel()

	vsEx := jwtRoutingVS(nil, []string{"jwt"}, premiumClaim(), jwtPolicy("jwt", nil))
	for i := range vsEx.VirtualServer.Spec.Routes {
		if vsEx.VirtualServer.Spec.Routes[i].Path == "/coffee" {
			vsEx.VirtualServer.Spec.Routes[i].ErrorPages = []conf_v1.ErrorPage{{
				Codes:  []int{401, 403},
				Return: &conf_v1.ErrorPageReturn{ActionReturn: conf_v1.ActionReturn{Code: 200, Body: "denied"}},
			}}
		}
	}
	cfg, _ := generateJWTTestConfig(t, vsEx)
	entry := entryLocation(t, cfg, "/coffee")
	if len(entry.ErrorPages) != 1 || entry.ErrorPages[0].Codes != "401 403" {
		t.Errorf("entry ErrorPages = %+v", entry.ErrorPages)
	}
	if entry.GRPCErrorPages {
		t.Error("GRPCErrorPages must only be set when every target is gRPC")
	}

	grpc := jwtRoutingVS(nil, []string{"jwt"}, premiumClaim(), jwtPolicy("jwt", nil))
	for i := range grpc.VirtualServer.Spec.Upstreams {
		grpc.VirtualServer.Spec.Upstreams[i].Type = "grpc"
	}
	cfg, _ = generateJWTTestConfig(t, grpc)
	if !entryLocation(t, cfg, "/coffee").GRPCErrorPages {
		t.Error("GRPCErrorPages = false for a route whose targets are all gRPC")
	}
}

// S16 (R3): JWT conditions without a JWT policy fail closed.
func TestJWTRouting_NoJWTPolicyFailsClosed(t *testing.T) {
	t.Parallel()

	cfg, warnings := generateJWTTestConfig(t, jwtRoutingVS(nil, nil, premiumClaim()))
	assertJWTRouteFailsClosed(t, cfg, warnings, "no JWT policy")
}

// S17 (R3): JWT conditions on an OIDC route fail closed, including spec-level JWT with route-level OIDC.
func TestJWTRouting_OIDCFailsClosed(t *testing.T) {
	t.Parallel()

	vsEx := withOIDCSecret(jwtRoutingVS([]string{"jwt"}, []string{"oidc"}, premiumClaim(), jwtPolicy("jwt", nil), oidcTestPolicy()))
	cfg, warnings := generateJWTTestConfig(t, vsEx)
	assertJWTRouteFailsClosed(t, cfg, warnings, "OIDC")
}

func assertJWTRouteFailsClosed(t *testing.T, cfg version2.VirtualServerConfig, warnings Warnings, reason string) {
	t.Helper()
	entry := entryLocation(t, cfg, "/coffee")
	if entry.PoliciesErrorReturn == nil || entry.PoliciesErrorReturn.Code != 500 {
		t.Errorf("entry PoliciesErrorReturn = %+v, want 500", entry.PoliciesErrorReturn)
	}
	for _, path := range []string{"/internal_location_matches_0_match_0", "/internal_location_matches_0_default"} {
		if r := locationByPath(t, cfg, path).PoliciesErrorReturn; r == nil || r.Code != 500 {
			t.Errorf("%s PoliciesErrorReturn = %+v, want 500", path, r)
		}
	}
	if tea := locationByPath(t, cfg, "/tea"); tea.PoliciesErrorReturn != nil {
		t.Errorf("/tea must keep serving, got %+v", tea.PoliciesErrorReturn)
	}
	if !strings.Contains(warningsText(warnings), "/coffee") || !strings.Contains(warningsText(warnings), reason) {
		t.Errorf("want a warning naming /coffee and %q, got %q", reason, warningsText(warnings))
	}
}

// S18 (R10): only the routing route fails, in either route order.
func TestJWTRouting_ClaimCollisions(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		claim   string
		policy  *conf_v1.Policy
		wantVar string
	}{
		{"authorization a_b vs routing a.b", "a.b", jwtPolicy("other", authzForClaims(claimEq("a_b", "x"))), "a_b"},
		{"authorization role vs routing Role", "Role", jwtPolicy("other", authzForClaims(claimEq("role", "x"))), "role"},
		{"rate limit a-b vs routing a.b", "a.b", rateLimitJWTPolicy("other", "a-b"), "a-b"},
	} {
		for _, routingFirst := range []bool{true, false} {
			name := tc.name + map[bool]string{true: " (routing route first)", false: " (policy route first)"}[routingFirst]
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				vsEx := jwtRoutingVS(nil, []string{"jwt"}, []conf_v1.Condition{{JWTClaimPath: tc.claim, Value: "x"}},
					jwtPolicy("jwt", nil), tc.policy)
				routes := vsEx.VirtualServer.Spec.Routes
				for i := range routes {
					if routes[i].Path == "/tea" {
						routes[i].Policies = []conf_v1.PolicyReference{{Name: "other", Namespace: "default"}}
					}
				}
				if routingFirst {
					routes[0], routes[1] = routes[1], routes[0]
				}

				cfg, warnings := generateJWTTestConfig(t, vsEx)
				if entry := entryLocation(t, cfg, "/coffee"); entry.PoliciesErrorReturn == nil || entry.PoliciesErrorReturn.Code != 500 {
					t.Errorf("routing route PoliciesErrorReturn = %+v, want 500", entry.PoliciesErrorReturn)
				}
				if tea := locationByPath(t, cfg, "/tea"); tea.PoliciesErrorReturn != nil {
					t.Errorf("the policy route must not be rejected by a routing claim, got %+v", tea.PoliciesErrorReturn)
				}
				for _, cs := range cfg.AuthJWTClaimSets {
					if strings.EqualFold(cs.Variable, "$jwt_default_cafe_vs_a_b") || strings.EqualFold(cs.Variable, "$jwt_default_cafe_vs_role") {
						if cs.Claim != generateAuthJwtClaimSetClaim(tc.wantVar) {
							t.Errorf("claim set %v reads %q, want the policy's %q", cs.Variable, cs.Claim, tc.wantVar)
						}
					}
				}
				if !strings.Contains(warningsText(warnings), "/coffee") {
					t.Errorf("want a warning naming /coffee, got %q", warningsText(warnings))
				}
			})
		}
	}
}

// S18: two routing conditions on different routes colliding: the second route fails closed.
func TestJWTRouting_RoutingClaimCollision(t *testing.T) {
	t.Parallel()

	vsEx := jwtRoutingVS(nil, []string{"jwt"}, []conf_v1.Condition{{JWTClaimPath: "a.b", Value: "x"}}, jwtPolicy("jwt", nil))
	for i := range vsEx.VirtualServer.Spec.Routes {
		if vsEx.VirtualServer.Spec.Routes[i].Path == "/tea" {
			vsEx.VirtualServer.Spec.Routes[i].Policies = []conf_v1.PolicyReference{{Name: "jwt", Namespace: "default"}}
			vsEx.VirtualServer.Spec.Routes[i].Matches = []conf_v1.Match{{
				Conditions: []conf_v1.Condition{{JWTClaimPath: "a_b", Value: "x"}},
				Action:     &conf_v1.Action{Pass: "tea"},
			}}
		}
	}
	cfg, _ := generateJWTTestConfig(t, vsEx)
	if entry := entryLocation(t, cfg, "/tea"); entry.PoliciesErrorReturn != nil {
		t.Errorf("first routing route must be accepted, got %+v", entry.PoliciesErrorReturn)
	}
	if entry := entryLocation(t, cfg, "/coffee"); entry.PoliciesErrorReturn == nil {
		t.Error("second routing route with a colliding claim must fail closed")
	}
}

// S20, S21 (R8): route rate limits render in the entry only when spec-level limits also exist.
func TestJWTRouting_RateLimitsInEntry(t *testing.T) {
	t.Parallel()

	cfg, _ := generateJWTTestConfig(t, jwtRoutingVS(nil, []string{"jwt", "route-rl"}, premiumClaim(),
		jwtPolicy("jwt", nil), rateLimitPolicy("route-rl", "1r/s")))
	if entry := entryLocation(t, cfg, "/coffee"); len(entry.LimitReqs) != 0 {
		t.Errorf("S20: entry LimitReqs = %v, want none without spec-level limits", entry.LimitReqs)
	}

	cfg, _ = generateJWTTestConfig(t, jwtRoutingVS([]string{"spec-rl"}, []string{"jwt", "route-rl"}, premiumClaim(),
		jwtPolicy("jwt", nil), rateLimitPolicy("spec-rl", "10r/s"), rateLimitPolicy("route-rl", "1r/s")))
	entry := entryLocation(t, cfg, "/coffee")
	if len(entry.LimitReqs) != 1 || !strings.Contains(entry.LimitReqs[0].ZoneName, "route_rl") {
		t.Errorf("S21: entry LimitReqs = %v, want the route's", entry.LimitReqs)
	}
	if entry.LimitReqOptions.RejectCode == 0 {
		t.Error("S21: entry LimitReqOptions must come with the route's limits")
	}
}

// S30 (R8): the same rule applies to ConnectionLimit, independently of rate limits.
func TestJWTRouting_ConnectionLimitsInEntry(t *testing.T) {
	t.Parallel()

	cfg, _ := generateJWTTestConfig(t, jwtRoutingVS(nil, []string{"jwt", "route-cl"}, premiumClaim(),
		jwtPolicy("jwt", nil), connectionLimitPolicy("route-cl", conf_v1.ConnectionLimit{Connections: 5})))
	if entry := entryLocation(t, cfg, "/coffee"); len(entry.LimitConns) != 0 {
		t.Errorf("entry LimitConns = %v, want none without spec-level limits", entry.LimitConns)
	}

	cfg, _ = generateJWTTestConfig(t, jwtRoutingVS([]string{"spec-rl", "spec-cl"}, []string{"jwt", "route-cl"}, premiumClaim(),
		jwtPolicy("jwt", nil), rateLimitPolicy("spec-rl", "10r/s"), connectionLimitPolicy("spec-cl", conf_v1.ConnectionLimit{Connections: 50}), connectionLimitPolicy("route-cl", conf_v1.ConnectionLimit{Connections: 5})))
	entry := entryLocation(t, cfg, "/coffee")
	if len(entry.LimitConns) != 1 || entry.LimitConns[0].Connections != 5 {
		t.Errorf("entry LimitConns = %v, want the route's", entry.LimitConns)
	}
	if len(entry.LimitReqs) != 0 {
		t.Errorf("entry LimitReqs = %v: the route has no rate limit of its own", entry.LimitReqs)
	}
}

// S27 (R5): a jwksURI policy without keyCache on a JWT route produces a warning.
func TestJWTRouting_JWKSWithoutKeyCacheWarns(t *testing.T) {
	t.Parallel()

	p := jwtPolicy("jwt", nil)
	p.Spec.JWTAuth.KeyCache = ""
	_, warnings := generateJWTTestConfig(t, jwtRoutingVS(nil, []string{"jwt"}, premiumClaim(), p))
	if !strings.Contains(warningsText(warnings), "keyCache") {
		t.Errorf("want a keyCache warning, got %q", warningsText(warnings))
	}
}

// S29: a spec-level claim requirement is reset in the entry of a route whose own JWT policy sets none.
func TestJWTRouting_EntryResetsServerRequirement(t *testing.T) {
	t.Parallel()

	cfg, warnings := generateJWTTestConfig(t, jwtRoutingVS([]string{"spec-jwt"}, []string{"route-jwt"}, premiumClaim(),
		jwtPolicy("spec-jwt", authzForClaims(claimEq("iss", "a"))), jwtPolicy("route-jwt", nil)))
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if entry := entryLocation(t, cfg, "/coffee"); entry.JWTRequireReset != jwtRoutingEntryReset {
		t.Errorf("entry JWTRequireReset = %q, want %q", entry.JWTRequireReset, jwtRoutingEntryReset)
	}
	if !mapVariables(cfg)[jwtRoutingEntryReset] {
		t.Error("the reset map must be emitted when an entry location uses it")
	}
}

// S9: the route's authorization requirement is enforced in the entry location.
func TestJWTRouting_EntryEnforcesAuthorization(t *testing.T) {
	t.Parallel()

	cfg, _ := generateJWTTestConfig(t, jwtRoutingVS(nil, []string{"jwt"}, premiumClaim(),
		jwtPolicy("jwt", authzForClaims(conf_v1.JWTClaim{Name: "aud", Values: []string{"cafe-api"}}))))
	entry := entryLocation(t, cfg, "/coffee")
	if entry.JWTAuth == nil || entry.JWTAuth.RequireVariable == "" {
		t.Errorf("entry JWTAuth = %+v, want the route's authorization requirement", entry.JWTAuth)
	}
}

// S25: routes without JWT conditions, and splits routes, keep a plain rewrite entry.
func TestJWTRouting_NonJWTRoutesUnchanged(t *testing.T) {
	t.Parallel()

	vsEx := jwtRoutingVS(nil, []string{"jwt"}, []conf_v1.Condition{{Header: "x-version", Value: "v2"}}, jwtPolicy("jwt", nil))
	cfg, _ := generateJWTTestConfig(t, vsEx)
	entry := entryLocation(t, cfg, "/coffee")
	if diff := cmp.Diff(version2.InternalRedirectLocation{Path: "/coffee", Destination: "$vs_default_cafe_matches_0"}, entry); diff != "" {
		t.Errorf("non-JWT entry changed (-want +got):\n%s", diff)
	}
	if len(cfg.AuthJWTClaimSets) != 0 {
		t.Errorf("AuthJWTClaimSets = %v", cfg.AuthJWTClaimSets)
	}
}

// S1, S5, S26: generated config rendered through the NGINX Plus template.
func TestJWTRouting_RendersThroughTemplate(t *testing.T) {
	t.Parallel()

	executor, err := version2.NewTemplateExecutor("version2/nginx-plus.virtualserver.tmpl", "version2/nginx-plus.transportserver.tmpl", "version2/oidc.tmpl")
	if err != nil {
		t.Fatal(err)
	}

	vsEx := jwtRoutingVS(nil, []string{"jwt"}, []conf_v1.Condition{
		{JWTClaimPath: "user_details.level", Value: "~^Premium$"},
		{JWTHeader: "kid", Value: "0001"},
	}, jwtPolicy("jwt", nil))
	vsEx.VirtualServer.Name = "cafe.v1"

	cfg, warnings := generateJWTTestConfig(t, vsEx)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	data, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(data)

	for _, want := range []string{
		"auth_jwt_claim_set $jwt_default_cafe_v1_vs_user_details_level user_details level;",
		"map $jwt_default_cafe_v1_vs_user_details_level $vs_default_cafe_v1_matches_0_match_0_cond_0 {",
		"map $jwt_header_kid $vs_default_cafe_v1_matches_0_match_0_cond_1 {",
		"internal_redirect $vs_default_cafe_v1_matches_0$is_args$args;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	// Upstream names may contain '.', variable names may not.
	if v := regexp.MustCompile(`\$[A-Za-z0-9_]*cafe\.v1`).FindString(conf); v != "" {
		t.Errorf("a '.' would end the NGINX variable name %q", v)
	}
}
