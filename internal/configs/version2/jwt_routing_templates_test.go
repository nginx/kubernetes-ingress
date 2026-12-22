package version2

import (
	"strings"
	"testing"

	"github.com/gkampitakis/go-snaps/snaps"
)

// Scenario IDs refer to docs/developer/jwt-claim-routing-high-level-design.md.

const jwtRoutingMatchVar = "$vs_default_cafe_matches_0"

// jwtRoutingCfg is a /coffee route matching a nested JWT claim.
func jwtRoutingCfg(entry InternalRedirectLocation) VirtualServerConfig {
	premium := jwtAuthzLocation("/internal_location_matches_0_match_0")
	premium.Internal = true
	regular := jwtAuthzLocation("/internal_location_matches_0_default")
	regular.Internal = true
	premium.JWTAuth = entry.JWTAuth
	regular.JWTAuth = entry.JWTAuth

	cfg := jwtAuthzCfg(nil, premium, regular)
	cfg.AuthJWTClaimSets = []AuthJWTClaimSet{{Variable: "$jwt_default_cafe_vs_user_details_level", Claim: "user_details level"}}
	cfg.Maps = []Map{
		{
			Source:   "$jwt_default_cafe_vs_user_details_level",
			Variable: "$vs_default_cafe_matches_0_match_0_cond_0",
			Parameters: []Parameter{
				{Value: `""`, Result: "0"},
				{Value: `"~^Premium$"`, Result: "1"},
				{Value: "default", Result: "0"},
			},
		},
		{
			Source:   "$vs_default_cafe_matches_0_match_0_cond_0",
			Variable: jwtRoutingMatchVar,
			Parameters: []Parameter{
				{Value: "~^1", Result: "/internal_location_matches_0_match_0"},
				{Value: "default", Result: "/internal_location_matches_0_default"},
			},
		},
	}
	cfg.Server.InternalRedirectLocations = []InternalRedirectLocation{entry}
	return cfg
}

func jwtRoutingEntry() InternalRedirectLocation {
	return InternalRedirectLocation{
		Path:                  "/coffee",
		Destination:           jwtRoutingMatchVar,
		ValidateBeforeRouting: true,
		JWTAuth:               jwtAuthzSecretAuth("cafe", "/etc/nginx/secrets/default-jwk", jwtAuthzRouteVar, 403),
	}
}

// S1, S8, S9 (R1, R7).
func TestVirtualServerForNginxPlusJWTRoutingEntry(t *testing.T) {
	t.Parallel()

	conf := executeJWTAuthzTemplate(t, jwtRoutingCfg(jwtRoutingEntry()))
	entry := locationBlock(t, conf, `"/coffee"`)

	assertCount(t, entry, `auth_jwt "cafe";`, 1)
	assertCount(t, entry, "auth_jwt_key_file /etc/nginx/secrets/default-jwk;", 1)
	assertCount(t, entry, "auth_jwt_require "+jwtAuthzRouteVar+" error=403;", 1)
	assertCount(t, entry, "internal_redirect "+jwtRoutingMatchVar+"$is_args$args;", 1)
	assertCount(t, entry, "rewrite", 0)
	assertCount(t, entry, "try_files", 0)
	assertCount(t, entry, "client_max_body_size 0;", 1)

	if strings.Index(entry, "auth_jwt ") > strings.Index(entry, "internal_redirect") {
		t.Error("internal_redirect must come after the policies")
	}

	assertCount(t, conf, "auth_jwt_claim_set $jwt_default_cafe_vs_user_details_level user_details level;", 1)
	snaps.MatchSnapshot(t, conf)
}

// S2-S15 (R2, R4, R8): every route policy section that the entry carries is rendered there.
func TestVirtualServerForNginxPlusJWTRoutingEntryPolicies(t *testing.T) {
	t.Parallel()

	e := jwtRoutingEntry()
	e.AddHeaderInherit = "merge"
	e.Allow = []string{"10.0.0.0/8"}
	e.LimitReqs = []LimitReq{{ZoneName: "pol_rl_default_route_rl_default_cafe_vs", Burst: 5}}
	e.LimitReqOptions = LimitReqOptions{LogLevel: "error", RejectCode: 429}
	e.LimitConns = []LimitConn{{ZoneName: "pol_cl_default_route_cl", Connections: 5}}
	e.LimitConnOptions = LimitConnOptions{LogLevel: "error", RejectCode: 503}
	e.BasicAuth = &BasicAuth{Realm: "route", Secret: "/etc/nginx/secrets/default-route-htpasswd"}
	e.ExternalAuth = &ExternalAuth{URI: &AuthURI{InternalPath: "/_external_auth_route"}}
	e.ErrorPages = []ErrorPage{{Name: "@error_page_0_0", Codes: "401 403", ResponseCode: 200}}
	e.GRPCErrorPages = true
	e.AddHeaders = []AddHeader{{Header: Header{Name: "Access-Control-Allow-Origin", Value: "https://example.com"}, Always: true}}
	e.CORSEnabled = true
	e.HSTS = &HSTS{MaxAge: 2592000}
	e.Dos = &Dos{Enable: "on", Name: "route-dos"}
	e.WAF = &WAF{Enable: "on", ApPolicy: "/etc/nginx/waf/nac-policies/default-route"}

	conf := executeJWTAuthzTemplate(t, jwtRoutingCfg(e))
	entry := locationBlock(t, conf, `"/coffee"`)

	for _, want := range []string{
		"add_header_inherit merge;",
		"allow 10.0.0.0/8;",
		"deny all;",
		"limit_req_status 429;",
		"limit_req zone=pol_rl_default_route_rl_default_cafe_vs burst=5;",
		"limit_conn pol_cl_default_route_cl 5;",
		`auth_basic "route";`,
		`auth_request "/_external_auth_route";`,
		"error_page 401 = @external_auth_unauthorized;",
		`error_page 401 403 =200 "@error_page_0_0";`,
		"error_page 403 = @grpc_permission_denied;",
		`add_header Access-Control-Allow-Origin "https://example.com" always;`,
		"if ($request_method = 'OPTIONS') {",
		"return 204;",
		`add_header Strict-Transport-Security "$hsts_header_val" always;`,
		"app_protect_dos_enable on;",
		"app_protect_enable on;",
	} {
		assertCount(t, entry, want, 1)
	}
	snaps.MatchSnapshot(t, conf)
}

// R3, R10: a failed route returns 500 before anything else, and still renders no rewrite.
func TestVirtualServerForNginxPlusJWTRoutingEntryFailsClosed(t *testing.T) {
	t.Parallel()

	e := jwtRoutingEntry()
	e.JWTAuth = nil
	e.PoliciesErrorReturn = &Return{Code: 500}
	entry := locationBlock(t, executeJWTAuthzTemplate(t, jwtRoutingCfg(e)), `"/coffee"`)

	assertCount(t, entry, "return 500;", 1)
	assertCount(t, entry, "rewrite", 0)
	if strings.Index(entry, "return 500;") > strings.Index(entry, "internal_redirect") {
		t.Error("return 500 must come before routing")
	}
}

// S29: the entry resets a server-level claim requirement when its own policy sets none.
func TestVirtualServerForNginxPlusJWTRoutingEntryResetsServerRequirement(t *testing.T) {
	t.Parallel()

	e := jwtRoutingEntry()
	e.JWTAuth = jwtAuthzSecretAuth("route", "/etc/nginx/secrets/default-route-jwk", "", 0)
	e.JWTRequireReset = jwtAuthzNoneVar
	cfg := jwtRoutingCfg(e)
	cfg.Server.JWTAuth = jwtAuthzSecretAuth("api", "/etc/nginx/secrets/default-jwk", jwtAuthzServerVar, 403)

	entry := locationBlock(t, executeJWTAuthzTemplate(t, cfg), `"/coffee"`)
	assertCount(t, entry, "auth_jwt_require "+jwtAuthzNoneVar+";", 1)
	assertCount(t, entry, "error=", 0)
}

// The API key server fallback is rendered in the entry as in every location without its own API key.
func TestVirtualServerForNginxPlusJWTRoutingEntryAPIKey(t *testing.T) {
	t.Parallel()

	own := jwtRoutingEntry()
	own.APIKey = &APIKey{Header: []string{"X-API-Key"}, MapName: "apikey_auth_client_name_default_cafe_vs_route_key"}
	entry := locationBlock(t, executeJWTAuthzTemplate(t, jwtRoutingCfg(own)), `"/coffee"`)
	assertCount(t, entry, "auth_request /_validate_apikey_njs;", 1)

	inherits := jwtRoutingCfg(jwtRoutingEntry())
	inherits.Server.APIKey = &APIKey{Header: []string{"X-API-Key"}, MapName: "apikey_auth_client_name_default_cafe_vs_spec_key"}
	inherits.Server.APIKeyEnabled = true
	entry = locationBlock(t, executeJWTAuthzTemplate(t, inherits), `"/coffee"`)
	assertCount(t, entry, "set $header_query_value", 1)
	assertCount(t, entry, "auth_request", 0)
}

// S25: an entry without ValidateBeforeRouting keeps the rewrite and renders no policies, even if fields are set.
func TestVirtualServerForNginxPlusJWTRoutingPlainEntryUnchanged(t *testing.T) {
	t.Parallel()

	e := jwtRoutingEntry()
	e.ValidateBeforeRouting = false
	entry := locationBlock(t, executeJWTAuthzTemplate(t, jwtRoutingCfg(e)), `"/coffee"`)

	want := "location \"/coffee\" {\n        client_max_body_size 0;\n        rewrite ^ " + jwtRoutingMatchVar + " last;\n    }"
	if entry != want {
		t.Errorf("plain entry changed:\n%s\nwant:\n%s", entry, want)
	}
}

// The OSS template never renders JWT routing: JWT conditions are rejected on NGINX OSS.
func TestVirtualServerForNginxJWTRoutingNotRendered(t *testing.T) {
	t.Parallel()

	cfg := jwtRoutingCfg(jwtRoutingEntry())
	cfg.Server.InternalRedirectLocations[0].JWTAuth = nil
	data, err := newTmplExecutorNGINX(t).ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertCount(t, string(data), "internal_redirect", 0)
}
