package version2

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gkampitakis/go-snaps/snaps"
)

func TestMain(m *testing.M) {
	v := m.Run()

	// After all tests have run `go-snaps` will sort snapshots
	_, err := snaps.Clean(m, snaps.CleanOpts{Sort: true})
	if err != nil {
		// Log but don't fail - this is cleanup
		_, _ = fmt.Fprintf(os.Stderr, "Warning: failed to clean snapshots: %v\n", err)
	}

	os.Exit(v)
}

func newTmplExecutorNGINXPlus(t *testing.T) *TemplateExecutor {
	t.Helper()
	executor, err := NewTemplateExecutor("nginx-plus.virtualserver.tmpl", "nginx-plus.transportserver.tmpl", "oidc.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	return executor
}

func newTmplExecutorNGINX(t *testing.T) *TemplateExecutor {
	t.Helper()
	executor, err := NewTemplateExecutor("nginx.virtualserver.tmpl", "nginx.transportserver.tmpl", "")
	if err != nil {
		t.Fatal(err)
	}
	return executor
}

func TestVirtualServerForNginxPlus(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	data, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgPlus)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestVirtualServerForNginxPlusWithServiceBeforeRedirect(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	setServiceString := "set $service \"-\";"
	returnRegex := `return \d{3} .+;`

	buf, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgPlus)
	if err != nil {
		t.Fatal(err)
	}

	bufString := string(buf)

	if !strings.Contains(bufString, setServiceString) {
		t.Errorf("want %q in generated config", setServiceString)
	}

	// Find position of setServiceString
	setServicePos := strings.Index(bufString, setServiceString)
	if setServicePos == -1 {
		t.Fatalf("setServiceString not found in generated config")
	}

	// Find position of return statement using regex
	re := regexp.MustCompile(returnRegex)
	returnMatch := re.FindStringIndex(bufString)
	if returnMatch == nil {
		t.Fatalf("return statement matching %q not found in generated config", returnRegex)
	}
	returnPos := returnMatch[0]

	// Verify setServiceString comes before return statement
	if setServicePos >= returnPos {
		t.Errorf("setServiceString at position %d should come before return statement at position %d", setServicePos, returnPos)
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestVirtualServerForNginxWithServiceBeforeRedirect(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	setServiceString := "set $service \"-\";"
	returnRegex := `return \d{3} .+;`

	buf, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfg)
	if err != nil {
		t.Fatal(err)
	}

	bufString := string(buf)

	if !strings.Contains(bufString, setServiceString) {
		t.Errorf("want %q in generated config", setServiceString)
	}

	// Find position of setServiceString
	setServicePos := strings.Index(bufString, setServiceString)
	if setServicePos == -1 {
		t.Fatalf("setServiceString not found in generated config")
	}

	// Find position of return statement using regex
	re := regexp.MustCompile(returnRegex)
	returnMatch := re.FindStringIndex(bufString)
	if returnMatch == nil {
		t.Fatalf("return statement matching %q not found in generated config", returnRegex)
	}
	returnPos := returnMatch[0]

	// Verify setServiceString comes before return statement
	if setServicePos >= returnPos {
		t.Errorf("setServiceString at position %d should come before return statement at position %d", setServicePos, returnPos)
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithServerGunzipOn(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithGunzipOn)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("gunzip on;")) {
		t.Error("want `gunzip on` directive, got no directive")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithServerGunzipOff(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithGunzipOff)
	if err != nil {
		t.Error(err)
	}
	if bytes.Contains(got, []byte("gunzip on;")) {
		t.Error("want no directive, got `gunzip on`")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithServerGunzipNotSet(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithGunzipNotSet)
	if err != nil {
		t.Error(err)
	}
	if bytes.Contains(got, []byte("gunzip on;")) {
		t.Error("want no directive, got `gunzip on` directive")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithRateLimitJWTClaim(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithRateLimitJWTClaim)
	if err != nil {
		t.Error(err)
	}
	wantedStrings := []string{
		"auth_jwt_claim_set",
		"$rate_limit_default_webapp_group_consumer_group_type",
		"$jwt_default_webapp_group_consumer_group_type",
		"Group1",
		"Group2",
		"Group3",
		"$http_bronze",
		"$http_silver",
		"$http_gold",
	}
	for _, value := range wantedStrings {
		if !bytes.Contains(got, []byte(value)) {
			t.Errorf("didn't get `%s`", value)
		}
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithRateLimitJWTClaimForDottedName(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithRateLimitJWTClaimDottedName)
	if err != nil {
		t.Fatal(err)
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersPlusTemplateWithJWTAuthorizationMaps(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)

	// Mirrors the output of generateJWTAuthorization for one rule with an Exact claim (with a
	// proxySetHeader) and a nested Contains claim. Map keys are already NGINX-escaped.
	const (
		issVar   = "$jwt_default_cafe_vs_iss"
		rolesVar = "$jwt_default_cafe_vs_realm_access_roles"
		policy   = "$jwt_authz_default_cafe_vs_default_jwt_authz"
	)
	cfg := VirtualServerConfig{
		Server: Server{ServerName: "cafe.example.com", VSName: "default/cafe"},
		AuthJWTClaimSets: []AuthJWTClaimSet{
			{Variable: issVar, Claim: "iss"},
			{Variable: rolesVar, Claim: "realm_access roles"},
		},
		Maps: []Map{
			{
				Source:   issVar,
				Variable: policy + "_r0_c0",
				Parameters: []Parameter{
					{Value: `""`, Result: "0"},
					{Value: `"~^(https://idp\\.example\\.com)\\z"`, Result: "1"},
					{Value: "default", Result: "0"},
				},
			},
			{
				Source:   issVar,
				Variable: policy + "_r0_c0_hdr",
				Parameters: []Parameter{
					{Value: `"~[\r\n]"`, Result: `""`},
					{Value: "default", Result: issVar},
				},
			},
			{
				Source:   rolesVar,
				Variable: policy + "_r0_c1",
				Parameters: []Parameter{
					{Value: `""`, Result: "0"},
					{Value: `"~(^|[ ,])(admin|a\"b)([ ,]|\\z)"`, Result: "1"},
					{Value: "default", Result: "0"},
				},
			},
			{
				Source:   policy + "_r0_c0" + policy + "_r0_c1",
				Variable: policy + "_r0",
				Parameters: []Parameter{
					{Value: `"~1"`, Result: "1"},
					{Value: "default", Result: "0"},
				},
			},
			{
				Source:   policy + "_r0",
				Variable: policy,
				Parameters: []Parameter{
					{Value: `"~^1+$"`, Result: "1"},
					{Value: "default", Result: "0"},
				},
			},
		},
	}

	got, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatal(err)
	}

	config := string(got)
	for _, want := range []string{
		"auth_jwt_claim_set $jwt_default_cafe_vs_realm_access_roles realm_access roles;",
		`"~^(https://idp\\.example\\.com)\\z" 1;`,
		`"~(^|[ ,])(admin|a\"b)([ ,]|\\z)" 1;`,
		`"~[\r\n]" "";`,
		`map $jwt_authz_default_cafe_vs_default_jwt_authz_r0_c0$jwt_authz_default_cafe_vs_default_jwt_authz_r0_c1 $jwt_authz_default_cafe_vs_default_jwt_authz_r0 {`,
	} {
		if !strings.Contains(config, want) {
			t.Errorf("want %q in:\n%s", want, config)
		}
	}

	snaps.MatchSnapshot(t, config)
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithRateLimitVariableAPIKey(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithRateLimitVariableAPIKey)
	if err != nil {
		t.Error(err)
	}
	wantedStrings := []string{
		"limit_req_zone $pol_rl_default_basic_rate_limit_policy_default_cafe",
		"limit_req_zone $pol_rl_default_premium_rate_limit_policy_default_cafe",
		"$pol_rl_default_basic_rate_limit_policy_default_cafe {",
		"$pol_rl_default_premium_rate_limit_policy_default_cafe {",
		"$rl_default_cafe_variable_apikey_client_name",
		"default rl_default_cafe_match_basic_rate_limit_policy",
		"\"basic\" rl_default_cafe_match_basic_rate_limit_policy",
		"\"premium\" rl_default_cafe_match_premium_rate_limit_policy",
		"rl_default_cafe_match_basic_rate_limit_policy Val$apikey_client_name",
		"rl_default_cafe_match_premium_rate_limit_policy Val$apikey_client_name",
		"map $apikey_auth_token",
		"map $apikey_client_name",
	}
	for _, value := range wantedStrings {
		if !bytes.Contains(got, []byte(value)) {
			t.Errorf("didn't get `%s`", value)
		}
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithSessionCookieSameSite(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithSessionCookieSameSite)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("samesite=strict")) {
		t.Error("want `samesite=strict` in generated template")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListener(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithCustomListener)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 8082",
		"listen [::]:8082",
		"listen 8443 ssl",
		"listen [::]:8443 ssl",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerIP(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithCustomListenerIP)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 127.0.0.1:8082",
		"listen [::1]:8082",
		"listen 127.0.0.2:8443 ssl",
		"listen [::2]:8443 ssl",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerHTTPIPV4Only(t *testing.T) {
	t.Parallel()
	vsCfg := virtualServerCfgWithCustomListenerIP

	vsCfg.Server.HTTPIPv6 = ""
	vsCfg.Server.HTTPSIPv6 = ""
	vsCfg.Server.HTTPSIPv4 = ""
	vsCfg.Server.HTTPSPort = 0

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&vsCfg)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 127.0.0.1:8082",
		"listen [::]:8082",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerHTTPIPV6Only(t *testing.T) {
	t.Parallel()
	vsCfg := virtualServerCfgWithCustomListenerIP

	vsCfg.Server.HTTPIPv4 = ""
	vsCfg.Server.HTTPSIPv6 = ""
	vsCfg.Server.HTTPSIPv4 = ""
	vsCfg.Server.HTTPSPort = 0

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&vsCfg)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 8082",
		"listen [::1]:8082",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerHTTPSIPV4Only(t *testing.T) {
	t.Parallel()
	vsCfg := virtualServerCfgWithCustomListenerIP

	vsCfg.Server.HTTPIPv6 = ""
	vsCfg.Server.HTTPSIPv6 = ""
	vsCfg.Server.HTTPIPv4 = ""
	vsCfg.Server.HTTPPort = 0

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&vsCfg)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 127.0.0.2:8443 ssl",
		"listen [::]:8443 ssl",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerHTTPSIPV6Only(t *testing.T) {
	t.Parallel()
	vsCfg := virtualServerCfgWithCustomListenerIP

	vsCfg.Server.HTTPIPv6 = ""
	vsCfg.Server.HTTPIPv4 = ""
	vsCfg.Server.HTTPSIPv4 = ""
	vsCfg.Server.HTTPPort = 0

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&vsCfg)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 8443 ssl",
		"listen [::2]:8443 ssl",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerHTTPOnly(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithCustomListenerHTTPOnly)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 8082",
		"listen [::]:8082",
	}
	unwantStrings := []string{
		"listen 8443 ssl",
		"listen [::]:8443 ssl",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	for _, want := range unwantStrings {
		if bytes.Contains(got, []byte(want)) {
			t.Errorf("unwant  `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithCustomListenerHTTPSOnly(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithCustomListenerHTTPSOnly)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 8443 ssl",
		"listen [::]:8443 ssl",
	}
	unwantStrings := []string{
		"listen 8082",
		"listen [::]:8082",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	for _, want := range unwantStrings {
		if bytes.Contains(got, []byte(want)) {
			t.Errorf("want no `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersPlusTemplateWithHTTP2On(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHTTP2On)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 443 ssl proxy_protocol;",
		"listen [::]:443 ssl proxy_protocol;",
		"http2 on;",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}

	unwantStrings := []string{
		"listen 443 ssl http2 proxy_protocol;",
		"listen [::]:443 ssl http2 proxy_protocol;",
	}

	for _, want := range unwantStrings {
		if bytes.Contains(got, []byte(want)) {
			t.Errorf("unwant  `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))

	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersHTTP2OnWithoutTLS(t *testing.T) {
	t.Parallel()
	for name, executor := range map[string]*TemplateExecutor{"OSS": newTmplExecutorNGINX(t), "Plus": newTmplExecutorNGINXPlus(t)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHTTP2OnNoTLS)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(got, []byte("http2 on;")) {
				t.Error("want `http2 on;` in generated template")
			}
			if bytes.Contains(got, []byte("ssl")) {
				t.Error("unwant `ssl` in generated template for a server without TLS")
			}
			snaps.MatchSnapshot(t, string(got))
		})
	}
}

// http2 off; is only rendered when the http2 ConfigMap key turns HTTP/2 on in the http context.
func TestExecuteVirtualServerTemplate_RendersHTTP2OffOverridingConfigMap(t *testing.T) {
	t.Parallel()
	cfg := virtualServerCfgWithHTTP2OnNoTLS
	cfg.HTTP2 = true
	cfg.Server.HTTP2 = false
	for name, executor := range map[string]*TemplateExecutor{"OSS": newTmplExecutorNGINX(t), "Plus": newTmplExecutorNGINXPlus(t)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := executor.ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(got, []byte("http2 off;")) {
				t.Error("want `http2 off;` in generated template")
			}
			snaps.MatchSnapshot(t, string(got))
		})
	}
}

func TestExecuteVirtualServerTemplate_RendersPlusTemplateWithHTTP2Off(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHTTP2Off)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 443 ssl proxy_protocol;",
		"listen [::]:443 ssl proxy_protocol;",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}

	unwantStrings := []string{
		"http2 on;",
	}

	for _, want := range unwantStrings {
		if bytes.Contains(got, []byte(want)) {
			t.Errorf("unwant  `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))

	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithClientBodyBufferSize(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)

	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithClientBodyBufferSize)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("client_body_buffer_size 16k;")) {
		t.Error("want `client_body_buffer_size 16k;` directive in generated template")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithDisableForwardedHeadersTrue(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)

	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithDisableForwardedHeadersTrue)
	if err != nil {
		t.Error(err)
	}
	if bytes.Contains(got, []byte("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for")) {
		t.Error("don't want `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for` directive in generated template")
	}
	if bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Host $host")) {
		t.Error("don't want `proxy_set_header X-Forwarded-Host $host` directive in generated template")
	}
	if bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Port $server_port")) {
		t.Error("don't want `proxy_set_header X-Forwarded-Port $server_port` directive in generated template")
	}
	if bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Proto $scheme")) {
		t.Error("don't want `proxy_set_header X-Forwarded-Proto $scheme` directive in generated template")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithUseForwardedHeadersTrue(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)

	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithUseForwardedHeadersTrue)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte(`proxy_set_header Host "$forwarded_host";`)) {
		t.Error("want `proxy_set_header Host \"$forwarded_host\";` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Host $forwarded_host;")) {
		t.Error("want `proxy_set_header X-Forwarded-Host $forwarded_host;` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Port $forwarded_port;")) {
		t.Error("want `proxy_set_header X-Forwarded-Port $forwarded_port;` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Proto $forwarded_proto;")) {
		t.Error("want `proxy_set_header X-Forwarded-Proto $forwarded_proto;` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")) {
		t.Error("want `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` directive in generated template")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersOSSTemplateWithUseForwardedHeadersTrue(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)

	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithUseForwardedHeadersTrue)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte(`proxy_set_header Host "$forwarded_host";`)) {
		t.Error("want `proxy_set_header Host \"$forwarded_host\";` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Host $forwarded_host;")) {
		t.Error("want `proxy_set_header X-Forwarded-Host $forwarded_host;` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Port $forwarded_port;")) {
		t.Error("want `proxy_set_header X-Forwarded-Port $forwarded_port;` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-Proto $forwarded_proto;")) {
		t.Error("want `proxy_set_header X-Forwarded-Proto $forwarded_proto;` directive in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")) {
		t.Error("want `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` directive in generated template")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithUseForwardedHeadersAndCustomHeaders(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)

	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithUseForwardedHeadersAndCustomHeaders)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte(`proxy_set_header Host "custom.example.com";`)) {
		t.Error("want `proxy_set_header Host \"custom.example.com\";` in generated template")
	}
	if !bytes.Contains(got, []byte(`proxy_set_header X-Forwarded-Host "custom-forwarded.example.com";`)) {
		t.Error("want `proxy_set_header X-Forwarded-Host \"custom-forwarded.example.com\";` in generated template")
	}
	if !bytes.Contains(got, []byte(`proxy_set_header X-Forwarded-Port "8443";`)) {
		t.Error("want `proxy_set_header X-Forwarded-Port \"8443\";` in generated template")
	}
	if !bytes.Contains(got, []byte(`proxy_set_header X-Forwarded-Proto "https";`)) {
		t.Error("want `proxy_set_header X-Forwarded-Proto \"https\";` in generated template")
	}
	if bytes.Contains(got, []byte("$forwarded_host")) {
		t.Error("don't want `$forwarded_host` directive when custom headers are set")
	}
	if bytes.Contains(got, []byte("$forwarded_port")) {
		t.Error("don't want `$forwarded_port` directive when custom headers are set")
	}
	if bytes.Contains(got, []byte("$forwarded_proto")) {
		t.Error("don't want `$forwarded_proto` directive when custom headers are set")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithUseForwardedHeadersTrueGRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			executor := test.newTmpl(t)
			got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithUseForwardedHeadersTrueGRPC)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(got, []byte(`grpc_set_header Host "$forwarded_host";`)) {
				t.Error("want `grpc_set_header Host \"$forwarded_host\";` directive in generated template")
			}
			if !bytes.Contains(got, []byte("grpc_set_header X-Forwarded-Host $forwarded_host;")) {
				t.Error("want `grpc_set_header X-Forwarded-Host $forwarded_host;` directive in generated template")
			}
			if !bytes.Contains(got, []byte("grpc_set_header X-Forwarded-Port $forwarded_port;")) {
				t.Error("want `grpc_set_header X-Forwarded-Port $forwarded_port;` directive in generated template")
			}
			if !bytes.Contains(got, []byte("grpc_set_header X-Forwarded-Proto $forwarded_proto;")) {
				t.Error("want `grpc_set_header X-Forwarded-Proto $forwarded_proto;` directive in generated template")
			}
			if !bytes.Contains(got, []byte("grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")) {
				t.Error("want `grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` directive in generated template")
			}
			if !bytes.Contains(got, []byte("grpc_pass grpc://test-upstream;")) {
				t.Error("want `grpc_pass grpc://test-upstream;` directive in generated template")
			}
			if bytes.Contains(got, []byte("grpc_set_header X-Forwarded-Host $host;")) {
				t.Error("don't want default `$host` directive in generated template")
			}
			if bytes.Contains(got, []byte("grpc_set_header X-Forwarded-Port $server_port;")) {
				t.Error("don't want default `$server_port` directive in generated template")
			}
			if bytes.Contains(got, []byte("grpc_set_header X-Forwarded-Proto $scheme;")) {
				t.Error("don't want default `$scheme` directive in generated template")
			}
			snaps.MatchSnapshot(t, string(got))
			t.Log(string(got))
		})
	}
}

func TestExecuteVirtualServerTemplate_RendersTemplateWithUseForwardedHeadersAndCustomHeadersGRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			executor := test.newTmpl(t)
			got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithUseForwardedHeadersAndCustomHeadersGRPC)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(got, []byte(`grpc_set_header Host "custom.example.com";`)) {
				t.Error("want `grpc_set_header Host \"custom.example.com\";` in generated template")
			}
			if !bytes.Contains(got, []byte(`grpc_set_header X-Forwarded-Host "custom-forwarded.example.com";`)) {
				t.Error("want `grpc_set_header X-Forwarded-Host \"custom-forwarded.example.com\";` in generated template")
			}
			if !bytes.Contains(got, []byte(`grpc_set_header X-Forwarded-Port "8443";`)) {
				t.Error("want `grpc_set_header X-Forwarded-Port \"8443\";` in generated template")
			}
			if !bytes.Contains(got, []byte(`grpc_set_header X-Forwarded-Proto "https";`)) {
				t.Error("want `grpc_set_header X-Forwarded-Proto \"https\";` in generated template")
			}
			if !bytes.Contains(got, []byte("grpc_pass grpc://test-upstream;")) {
				t.Error("want `grpc_pass grpc://test-upstream;` directive in generated template")
			}
			if bytes.Contains(got, []byte("$forwarded_host")) {
				t.Error("don't want `$forwarded_host` directive when custom headers are set")
			}
			if bytes.Contains(got, []byte("$forwarded_port")) {
				t.Error("don't want `$forwarded_port` directive when custom headers are set")
			}
			if bytes.Contains(got, []byte("$forwarded_proto")) {
				t.Error("don't want `$forwarded_proto` directive when custom headers are set")
			}
			snaps.MatchSnapshot(t, string(got))
			t.Log(string(got))
		})
	}
}

func TestExecuteVirtualServerTemplate_RendersOSSTemplateWithHTTP2On(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHTTP2On)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 443 ssl proxy_protocol;",
		"listen [::]:443 ssl proxy_protocol;",
		"http2 on;",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}

	unwantStrings := []string{
		"listen 443 ssl http2 proxy_protocol;",
		"listen [::]:443 ssl http2 proxy_protocol;",
	}

	for _, want := range unwantStrings {
		if bytes.Contains(got, []byte(want)) {
			t.Errorf("unwant  `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))

	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersOSSTemplateWithHTTP2Off(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHTTP2Off)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 443 ssl proxy_protocol;",
		"listen [::]:443 ssl proxy_protocol;",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}

	unwantStrings := []string{
		"http2 on;",
	}

	for _, want := range unwantStrings {
		if bytes.Contains(got, []byte(want)) {
			t.Errorf("unwant  `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))

	t.Log(string(got))
}

func TestVirtualServerForNginxPlusWithWAFApBundle(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithWAFApBundle)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(got))

	t.Log(string(got))
}

func TestVirtualServerForNginx(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	data, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfg)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestTransportServerForNginxPlus(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	data, err := executor.ExecuteTransportServerTemplate(&transportServerCfg)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	t.Log(string(data))
}

func TestExecuteTemplateForTransportServerWithResolver(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteTransportServerTemplate(&transportServerCfgWithResolver)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteTemplateForNGINXOSSTransportServerWithSNI(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteTransportServerTemplate(&transportServerCfgWithSNI)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteTemplateForNGINXPlusTransportServerWithSNI(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteTransportServerTemplate(&transportServerCfgWithSNI)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestTransportServerForNginx(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	data, err := executor.ExecuteTransportServerTemplate(&transportServerCfg)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestExecuteTemplateForTransportServerWithTCPIPListener(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	customIPListenerTransportServerCfg := transportServerCfgWithSSL
	customIPListenerTransportServerCfg.Server.IPv4 = "127.0.0.1"
	customIPListenerTransportServerCfg.Server.IPv6 = "::1"

	got, err := executor.ExecuteTransportServerTemplate(&customIPListenerTransportServerCfg)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 127.0.0.1:1234 ssl udp;",
		"listen [::1]:1234 ssl udp;",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteTemplateForTransportServerWithUDPIPListener(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	customIPListenerTransportServerCfg := transportServerCfgWithSSL
	customIPListenerTransportServerCfg.Server.IPv4 = "127.0.0.1"
	customIPListenerTransportServerCfg.Server.IPv6 = "::1"
	customIPListenerTransportServerCfg.Server.UDP = false

	got, err := executor.ExecuteTransportServerTemplate(&customIPListenerTransportServerCfg)
	if err != nil {
		t.Error(err)
	}
	wantStrings := []string{
		"listen 127.0.0.1:1234 ssl;",
		"listen [::1]:1234 ssl;",
	}
	for _, want := range wantStrings {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("want `%s` in generated template", want)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func tsConfig() TransportServerConfig {
	return TransportServerConfig{
		Upstreams: []StreamUpstream{
			{
				Name: "udp-upstream",
				Servers: []StreamUpstreamServer{
					{
						Address: "10.0.0.20:5001",
					},
				},
			},
		},
		Match: &Match{
			Name:                "match_udp-upstream",
			Send:                `GET / HTTP/1.0\r\nHost: localhost\r\n\r\n`,
			ExpectRegexModifier: "~*",
			Expect:              "200 OK",
		},
		Server: StreamServer{
			Port:                     1234,
			UDP:                      true,
			StatusZone:               "udp-app",
			ProxyRequests:            new(1),
			ProxyResponses:           new(2),
			ProxyPass:                "udp-upstream",
			ProxyTimeout:             "10s",
			ProxyConnectTimeout:      "10s",
			ProxyNextUpstream:        true,
			ProxyNextUpstreamTimeout: "10s",
			ProxyNextUpstreamTries:   5,
			HealthCheck: &StreamHealthCheck{
				Enabled:  false,
				Timeout:  "5s",
				Jitter:   "0",
				Port:     8080,
				Interval: "5s",
				Passes:   1,
				Fails:    1,
				Match:    "match_udp-upstream",
			},
		},
	}
}

func TestExecuteTemplateForTransportServerWithBackupServerForNGINXPlus(t *testing.T) {
	t.Parallel()

	tsCfg := tsConfig()
	tsCfg.Upstreams[0].BackupServers = []StreamUpstreamBackupServer{
		{
			Address: "clustertwo.corp.local:8080",
		},
	}
	e := newTmplExecutorNGINXPlus(t)
	got, err := e.ExecuteTransportServerTemplate(&tsCfg)
	if err != nil {
		t.Error(err)
	}

	want := fmt.Sprintf("server %s resolve backup;", tsCfg.Upstreams[0].BackupServers[0].Address)
	if !bytes.Contains(got, []byte(want)) {
		t.Errorf("want backup %q in the transport server config", want)
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestTransportServerWithSSL(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	data, err := executor.ExecuteTransportServerTemplate(&transportServerCfgWithSSL)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestTLSPassthroughHosts(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)

	unixSocketsCfg := TLSPassthroughHostsConfig{
		"app.example.com": "unix:/var/lib/nginx/passthrough-default_secure-app.sock",
	}

	data, err := executor.ExecuteTLSPassthroughHostsTemplate(&unixSocketsCfg)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestExecuteVirtualServerTemplateWithJWKSWithToken(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithJWTPolicyJWKSWithToken)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("token=$http_token")) {
		t.Error("want `token=$http_token` in generated template")
	}

	if !bytes.Contains(got, []byte("proxy_ssl_server_name on;")) {
		t.Error("want `proxy_ssl_server_name on;` in generated template")
	}

	if !bytes.Contains(got, []byte(`proxy_ssl_name "sni.idp.spec.example.com";`)) {
		t.Error(`want proxy_ssl_name "sni.idp.spec.example.com"; in generated template`)
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithJWKSWithoutToken(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithJWTPolicyJWKSWithoutToken)
	if err != nil {
		t.Error(err)
	}
	if bytes.Contains(got, []byte("token=$http_token")) {
		t.Error("want no `token=$http_token` string in generated template")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithJWKSRefreshOnMiss(t *testing.T) {
	t.Parallel()
	cfg := virtualServerCfgWithJWTPolicyJWKSWithoutToken
	cfg.Server.JWTAuth = &JWTAuth{
		Key:           "default/jwt-policy",
		Realm:         "Spec Realm API",
		KeyCache:      "1h",
		RefreshOnMiss: true,
		JwksURI: JwksURI{
			JwksScheme: "https",
			JwksHost:   "idp.spec.example.com",
			JwksPort:   "443",
			JwksPath:   "/spec-keys",
		},
	}
	cfg.Server.Locations = []Location{
		{
			Path:        "/tea",
			ProxyPass:   "http://vs_default_cafe_tea",
			ServiceName: "tea-svc",
			JWTAuth: &JWTAuth{
				Key:           "default/jwt-policy-route",
				Realm:         "Route Realm API",
				KeyCache:      "30m",
				RefreshOnMiss: true,
				JwksURI: JwksURI{
					JwksScheme: "http",
					JwksHost:   "idp.route.example.com",
					JwksPort:   "80",
					JwksPath:   "/route-keys",
				},
			},
		},
		{
			Path:        "/coffee",
			ProxyPass:   "http://vs_default_cafe_coffee",
			ServiceName: "coffee-svc",
			JWTAuth: &JWTAuth{
				Key:           "default/jwt-policy-route",
				Realm:         "Route Realm API",
				KeyCache:      "1h",
				RefreshOnMiss: false,
				JwksURI: JwksURI{
					JwksScheme: "http",
					JwksHost:   "idp.route.example.com",
					JwksPort:   "80",
					JwksPath:   "/route-keys",
				},
			},
		},
	}

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("auth_jwt_key_cache 1h refresh_on_miss;")) {
		t.Error("want `auth_jwt_key_cache 1h refresh_on_miss;` in generated template")
	}
	if !bytes.Contains(got, []byte("auth_jwt_key_cache 30m refresh_on_miss;")) {
		t.Error("want `auth_jwt_key_cache 30m refresh_on_miss;` in generated template")
	}
	if !bytes.Contains(got, []byte("auth_jwt_key_cache 1h;")) {
		t.Error("want `auth_jwt_key_cache 1h;` without refresh_on_miss for /coffee location")
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithBackupServerNGINXPlus(t *testing.T) {
	t.Parallel()

	externalName := "clustertwo.corp.local:8080"
	vscfg := vsConfig()
	vscfg.Upstreams[0].BackupServers = []UpstreamServer{
		{
			Address: externalName,
		},
	}

	e := newTmplExecutorNGINXPlus(t)
	got, err := e.ExecuteVirtualServerTemplate(&vscfg)
	if err != nil {
		t.Error(err)
	}

	want := fmt.Sprintf("server %s backup resolve;", externalName)
	if !bytes.Contains(got, []byte(want)) {
		t.Errorf("want %q in generated template", want)
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithAPIKeyPolicyNGINXPlus(t *testing.T) {
	t.Parallel()

	vscfg := vsConfig()
	vscfg.Server.APIKeyEnabled = true
	vscfg.Server.APIKey = &APIKey{
		Header:  []string{"X-header-name", "other-header"},
		Query:   []string{"myQuery", "myOtherQuery"},
		MapName: "vs_default_cafe_apikey_policy",
	}

	e := newTmplExecutorNGINXPlus(t)
	got, err := e.ExecuteVirtualServerTemplate(&vscfg)
	if err != nil {
		t.Error(err)
	}

	want := "js_var $header_query_value \"${http_x_header_name}${http_other_header}${arg_myQuery}${arg_myOtherQuery}\";"

	if !bytes.Contains(got, []byte(want)) {
		t.Errorf("want %q in generated template", want)
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithAPIKeyPolicyNGINX(t *testing.T) {
	t.Parallel()

	vscfg := vsConfig()
	vscfg.Server.APIKeyEnabled = true
	vscfg.Server.APIKey = &APIKey{
		Header:  []string{"X-header-name", "other-header"},
		Query:   []string{"myQuery", "myOtherQuery"},
		MapName: "vs_default_cafe_apikey_policy",
	}

	e := newTmplExecutorNGINX(t)
	got, err := e.ExecuteVirtualServerTemplate(&vscfg)
	if err != nil {
		t.Error(err)
	}

	want := "js_var $header_query_value \"${http_x_header_name}${http_other_header}${arg_myQuery}${arg_myOtherQuery}\";"

	if !bytes.Contains(got, []byte(want)) {
		t.Errorf("want %q in generated template", want)
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_WithCustomOIDCRedirectLocation(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteOIDCTemplate(virtualServerCfgWithOIDCAndCustomRedirectURI.Server.OIDC)
	if err != nil {
		t.Error(err)
	}

	expectedCustomLocation := `location = "/custom-location" {`
	if !bytes.Contains(got, []byte(expectedCustomLocation)) {
		t.Errorf("Custom redirectURI should generate location block: %s", expectedCustomLocation)
	}

	expectedDirectives := []string{
		"status_zone \"OIDC code exchange\";",
		"js_content oidc.codeExchange;",
		"error_page 500 502 504 @oidc_error;",
	}

	for _, directive := range expectedDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Custom location should contain directive: %s", directive)
		}
	}

	expectedRedirVar := `set $redir_location "/custom-location";`
	if !bytes.Contains(got, []byte(expectedRedirVar)) {
		t.Errorf("Should set $redir_location to custom value: %s", expectedRedirVar)
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_WithOIDCTLSVerify(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteOIDCTemplate(virtualServerCfgWithOIDCAndTLSVerify.Server.OIDC)
	if err != nil {
		t.Error(err)
	}

	expectedDirectives := []string{
		"proxy_ssl_verify on;",
		"proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificate.crt;",
		"proxy_ssl_verify_depth 1;",
	}

	for _, directive := range expectedDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Should contain directive: %s", directive)
		}
	}
	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_OIDCClientSecretPreservesEscapes(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	cfg := virtualServerCfgWithOIDCAndPKCETurnedOn
	oidc := *cfg.Server.OIDC
	cfg.Server.OIDC = &oidc
	cfg.Server.OIDC.ClientSecret = `pa\"ss`

	got, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(got, []byte(`set $oidc_client_secret "pa\"ss";`)) {
		t.Errorf("generated config changed the validated client-secret escape: %s", got)
	}
}

func TestExecuteVirtualServerTemplateWithOIDCAndPKCEPolicyNGINXPlus(t *testing.T) {
	t.Parallel()

	e := newTmplExecutorNGINXPlus(t)
	got, err := e.ExecuteVirtualServerTemplate(&virtualServerCfgWithOIDCAndPKCETurnedOn)
	if err != nil {
		t.Error(err)
	}

	want := "keyval $pkce_id $pkce_code_verifier zone=oidc_pkce;"
	want2 := fmt.Sprintf("include oidc-conf.d/oidc_%s_%s.conf;", virtualServerCfgWithOIDCAndPKCETurnedOn.Server.VSNamespace, virtualServerCfgWithOIDCAndPKCETurnedOn.Server.VSName)

	if !bytes.Contains(got, []byte(want)) {
		t.Errorf("want %q in generated template", want)
	}

	if !bytes.Contains(got, []byte(want2)) {
		t.Errorf("want %q in generated template", want2)
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_RendersHSTSAtServerLevel(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTS)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("Strict-Transport-Security")) {
		t.Error("want Strict-Transport-Security directive, got none")
	}
	if !bytes.Contains(got, []byte("max-age=2592000")) {
		t.Error("want max-age=2592000 in header value")
	}
	if !bytes.Contains(got, []byte("includeSubDomains")) {
		t.Error("want includeSubDomains in header value")
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersHSTSBehindProxy(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTSBehindProxy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("http_x_forwarded_proto")) {
		t.Error("want X-Forwarded-Proto condition, got none")
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersHSTSPreload(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTSPreload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("preload")) {
		t.Error("want preload in header value, got none")
	}
	if !bytes.Contains(got, []byte("max-age=31536000")) {
		t.Error("want max-age=31536000 in header value")
	}
	if !bytes.Contains(got, []byte("includeSubDomains")) {
		t.Error("want includeSubDomains in header value")
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersHSTSAtLocationLevel(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTSAtLocationLevel)
	if err != nil {
		t.Fatal(err)
	}

	content := string(got)
	locationIdx := strings.Index(content, `location "/"`)
	if locationIdx == -1 {
		t.Fatal("want quoted root location, got none")
	}
	hstsIdx := strings.Index(content[locationIdx:], "Strict-Transport-Security")
	if hstsIdx == -1 {
		t.Error("want Strict-Transport-Security inside location block, got none")
	}
	snaps.MatchSnapshot(t, content)
}

func TestExecuteVirtualServerTemplate_RendersPlusHSTSAtServerLevel(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTS)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("Strict-Transport-Security")) {
		t.Error("want Strict-Transport-Security directive, got none")
	}
	if !bytes.Contains(got, []byte("max-age=2592000")) {
		t.Error("want max-age=2592000 in header value")
	}
	if !bytes.Contains(got, []byte("includeSubDomains")) {
		t.Error("want includeSubDomains in header value")
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersPlusHSTSBehindProxy(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTSBehindProxy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("http_x_forwarded_proto")) {
		t.Error("want X-Forwarded-Proto condition, got none")
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersPlusHSTSPreload(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTSPreload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("preload")) {
		t.Error("want preload in header value, got none")
	}
	if !bytes.Contains(got, []byte("max-age=31536000")) {
		t.Error("want max-age=31536000 in header value")
	}
	if !bytes.Contains(got, []byte("includeSubDomains")) {
		t.Error("want includeSubDomains in header value")
	}
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersPlusHSTSAtLocationLevel(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithHSTSAtLocationLevel)
	if err != nil {
		t.Fatal(err)
	}

	content := string(got)
	locationIdx := strings.Index(content, `location "/"`)
	if locationIdx == -1 {
		t.Fatal("want quoted root location, got none")
	}
	hstsIdx := strings.Index(content[locationIdx:], "Strict-Transport-Security")
	if hstsIdx == -1 {
		t.Error("want Strict-Transport-Security inside location block, got none")
	}
	snaps.MatchSnapshot(t, content)
}

func TestExecuteVirtualServerTemplateWithNGINXDebugLevelDebug(t *testing.T) {
	t.Parallel()

	e := newTmplExecutorNGINXPlus(t)
	got, err := e.ExecuteVirtualServerTemplate(&virtualServerCfgWithOIDCAndDebugTurnedOn)
	if err != nil {
		t.Error(err)
	}

	want := "set $oidc_debug true;"

	if !bytes.Contains(got, []byte(want)) {
		t.Errorf("want %q in generated template", want)
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithNGINXDebugLevelNotDebug(t *testing.T) {
	t.Parallel()

	e := newTmplExecutorNGINXPlus(t)
	got, err := e.ExecuteVirtualServerTemplate(&virtualServerCfgWithOIDCAndDebugTurnedOff)
	if err != nil {
		t.Error(err)
	}

	doNotWant := "set $oidc_debug true;"

	if bytes.Contains(got, []byte(doNotWant)) {
		t.Errorf("did not want %q in generated template", doNotWant)
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithCachePolicyNGINXPlus(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithCachePolicyNGINXPlus)
	if err != nil {
		t.Error(err)
	}

	// Check cache zone declaration
	expectedCacheZone := "proxy_cache_path /var/cache/nginx/test_cache_full_advanced levels=2:2 keys_zone=test_cache_full_advanced:50m use_temp_path=off;"
	if !bytes.Contains(got, []byte(expectedCacheZone)) {
		t.Errorf("Expected cache zone declaration: %s", expectedCacheZone)
	}

	// Check cache purge configuration for NGINX Plus
	expectedPurgeGeo := "geo $purge_allowed_test_cache_full_advanced {"
	if !bytes.Contains(got, []byte(expectedPurgeGeo)) {
		t.Errorf("Expected purge geo block: %s", expectedPurgeGeo)
	}

	expectedPurgeMap := "map $request_method $cache_purge_test_cache_full_advanced {"
	if !bytes.Contains(got, []byte(expectedPurgeMap)) {
		t.Errorf("Expected purge map block: %s", expectedPurgeMap)
	}

	// Check server-level cache configuration
	expectedServerCacheDirectives := []string{
		"proxy_cache test_cache_full_advanced;",
		"proxy_cache_key $scheme$proxy_host$request_uri;",
		"proxy_ignore_headers Cache-Control Expires Set-Cookie Vary X-Accel-Expires;",
		"proxy_cache_valid 200 2h;",
		"proxy_cache_valid 404 2h;",
		"proxy_cache_valid 301 2h;",
		"proxy_cache_methods GET HEAD POST;",
		"proxy_cache_purge $cache_purge_test_cache_full_advanced;",
	}

	for _, directive := range expectedServerCacheDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Expected server cache directive: %s", directive)
		}
	}

	// Check location-level cache configuration
	expectedLocationCacheDirectives := []string{
		"proxy_cache test_cache_location_location_cache;",
		"proxy_cache_valid any 1h;",
		"proxy_cache_methods GET HEAD;",
	}

	for _, directive := range expectedLocationCacheDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Expected location cache directive: %s", directive)
		}
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithExtendedCachePolicy(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithExtendedCachePolicy)
	if err != nil {
		t.Error(err)
	}

	// Check extended cache zone declaration with new fields
	expectedCacheZone := "proxy_cache_path /var/cache/nginx/extended_cache_zone levels=2:2 keys_zone=extended_cache_zone:100m inactive=7d max_size=2g manager_files=500 manager_sleep=200ms manager_threshold=1s use_temp_path=off;"
	if !bytes.Contains(got, []byte(expectedCacheZone)) {
		t.Errorf("Expected extended cache zone declaration: %s", expectedCacheZone)
	}

	// Check cache lock configuration
	expectedCacheLock := "proxy_cache_lock on;"
	if !bytes.Contains(got, []byte(expectedCacheLock)) {
		t.Errorf("Expected cache lock directive: %s", expectedCacheLock)
	}

	expectedCacheLockTimeout := "proxy_cache_lock_timeout 60s;"
	if !bytes.Contains(got, []byte(expectedCacheLockTimeout)) {
		t.Errorf("Expected cache lock timeout directive: %s", expectedCacheLockTimeout)
	}

	// Check cache conditions
	expectedNoCache := "proxy_no_cache $cookie_admin;"
	if !bytes.Contains(got, []byte(expectedNoCache)) {
		t.Errorf("Expected no-cache condition directive: %s", expectedNoCache)
	}

	expectedCacheBypass := "proxy_cache_bypass $http_cache_control;"
	if !bytes.Contains(got, []byte(expectedCacheBypass)) {
		t.Errorf("Expected cache bypass condition directive: %s", expectedCacheBypass)
	}

	// Check extended cache directives
	expectedCacheDirectives := []string{
		"proxy_cache extended_cache_zone;",
		"proxy_cache_key $scheme$host$request_uri$args;",
		"proxy_cache_min_uses 3;",
		"proxy_cache_valid 200 1h;",
		"proxy_cache_valid 404 10m;",
		"proxy_cache_valid any 5m;",
		"proxy_cache_background_update on;",
		"proxy_cache_use_stale error timeout updating;",
		"proxy_cache_revalidate on;",
	}

	for _, directive := range expectedCacheDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Expected cache directive: %s", directive)
		}
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplateWithCachePolicyOSS(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithCachePolicyOSS)
	if err != nil {
		t.Error(err)
	}

	// Check cache zone declaration
	expectedCacheZone := "proxy_cache_path /var/cache/nginx/test_cache_basic_cache levels=1:2 keys_zone=test_cache_basic_cache:10m use_temp_path=off;"
	if !bytes.Contains(got, []byte(expectedCacheZone)) {
		t.Errorf("Expected cache zone declaration: %s", expectedCacheZone)
	}

	// Ensure no purge configuration for OSS (cachePurgeAllow should be ignored)
	if bytes.Contains(got, []byte("geo $purge_allowed")) {
		t.Error("OSS template should not contain cache purge geo blocks")
	}

	if bytes.Contains(got, []byte("map $request_method $cache_purge")) {
		t.Error("OSS template should not contain cache purge map blocks")
	}

	if bytes.Contains(got, []byte("proxy_cache_purge")) {
		t.Error("OSS template should not contain proxy_cache_purge directive")
	}

	// Check server-level cache configuration
	expectedServerCacheDirectives := []string{
		"proxy_cache test_cache_basic_cache;",
		"proxy_cache_key $scheme$proxy_host$request_uri;",
		"proxy_ignore_headers Cache-Control Expires Set-Cookie Vary X-Accel-Expires;",
		"proxy_cache_valid any 1h;",
		"proxy_cache_methods GET HEAD;",
	}

	for _, directive := range expectedServerCacheDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Expected server cache directive: %s", directive)
		}
	}

	// Check location-level cache configuration
	expectedLocationCacheDirectives := []string{
		"proxy_cache test_cache_location_simple_cache;",
		"proxy_cache_valid 200 30m;",
		"proxy_cache_valid 404 30m;",
	}

	for _, directive := range expectedLocationCacheDirectives {
		if !bytes.Contains(got, []byte(directive)) {
			t.Errorf("Expected location cache directive: %s", directive)
		}
	}

	snaps.MatchSnapshot(t, string(got))
	t.Log(string(got))
}

func TestExecuteVirtualServerTemplate_DisablesWAFOnInternalLocationsWhenAppProtectLoaded(t *testing.T) {
	t.Parallel()

	baseCfg := VirtualServerConfig{
		Upstreams: []Upstream{
			{Name: "upstream1", Servers: []UpstreamServer{{Address: "10.0.0.20:8001"}}},
		},
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{Path: "/", ProxyPass: "http://upstream1", ServiceName: "svc"},
				{
					Path:        "/_external_auth/authsvc",
					Internal:    true,
					DisableWAF:  true,
					ProxyPass:   "http://vs_default_ext_auth_authsvc/verify",
					ServiceName: "authsvc",
				},
			},
			JWTAuthList: map[string]*JWTAuth{
				"tenant1": {Key: "tenant1", JwksURI: JwksURI{JwksHost: "idp.example.com", JwksPath: "/keys"}},
			},
			APIKeyEnabled: true,
			APIKey:        &APIKey{MapName: "apikey_map", Header: []string{"X-API-Key"}},
		},
	}

	t.Run("module not loaded emits no override", func(t *testing.T) {
		t.Parallel()
		cfg := baseCfg
		executor := newTmplExecutorNGINXPlus(t)
		got, err := executor.ExecuteVirtualServerTemplate(&cfg)
		if err != nil {
			t.Fatalf("Failed to execute template: %v", err)
		}
		if bytes.Contains(got, []byte("app_protect_enable off;")) {
			t.Errorf("expected no app_protect_enable off; when AppProtectLoadModule is false, got:\n%s", got)
		}
	})

	t.Run("module loaded disables WAF on every internal location", func(t *testing.T) {
		t.Parallel()
		cfg := baseCfg
		cfg.AppProtectLoadModule = true
		executor := newTmplExecutorNGINXPlus(t)
		got, err := executor.ExecuteVirtualServerTemplate(&cfg)
		if err != nil {
			t.Fatalf("Failed to execute template: %v", err)
		}

		wantContext := []string{
			`location "/_external_auth/authsvc"`,
			"location = /_jwks_uri_server_tenant1",
			"location = /_validate_apikey_njs",
		}
		for _, marker := range wantContext {
			idx := bytes.Index(got, []byte(marker))
			if idx < 0 {
				t.Fatalf("marker %q missing from rendered template", marker)
			}
			// Look for app_protect_enable off; within the next 400 bytes (single location body).
			end := idx + 400
			if end > len(got) {
				end = len(got)
			}
			if !bytes.Contains(got[idx:end], []byte("app_protect_enable off;")) {
				t.Errorf("missing app_protect_enable off; inside %q\nrendered slice:\n%s", marker, got[idx:end])
			}
		}
		snaps.MatchSnapshot(t, string(got))
	})
}

// locationBody returns the rendered text from marker up to the next location block.
func locationBody(t *testing.T, out []byte, marker string) []byte {
	t.Helper()
	idx := bytes.Index(out, []byte(marker))
	if idx < 0 {
		t.Fatalf("marker %q missing from rendered template:\n%s", marker, out)
	}
	rest := out[idx+len(marker):]
	if next := bytes.Index(rest, []byte("location ")); next >= 0 {
		rest = rest[:next]
	}
	return append([]byte(marker), rest...)
}

func TestExecuteVirtualServerTemplate_KeepsWAFOnSplitsAndMatchesLocations(t *testing.T) {
	t.Parallel()

	waf := &WAF{Enable: "on", ApBundle: "/fake/bundle/path/NginxDefaultPolicy.tgz"}
	routingLocations := func(locWAF *WAF) []Location {
		return []Location{
			{Path: "/internal_location_splits_0_split_0", Internal: true, ProxyPass: "http://upstream1$request_uri", ServiceName: "svc", WAF: locWAF},
			{Path: "/internal_location_matches_0_match_0", Internal: true, ProxyPass: "http://upstream1$request_uri", ServiceName: "svc", WAF: locWAF},
			{Path: "/internal_location_matches_0_default", Internal: true, ProxyPass: "http://upstream1$request_uri", ServiceName: "svc", WAF: locWAF},
		}
	}
	markers := []string{
		`location "/internal_location_splits_0_split_0"`,
		`location "/internal_location_matches_0_match_0"`,
		`location "/internal_location_matches_0_default"`,
	}

	tests := []struct {
		name      string
		serverWAF *WAF
		locWAF    *WAF
		wantOn    int
	}{
		{name: "server-level WAF is inherited", serverWAF: waf, wantOn: 0},
		{name: "route-level WAF renders exactly one directive", locWAF: waf, wantOn: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := VirtualServerConfig{
				AppProtectLoadModule: true,
				Upstreams:            []Upstream{{Name: "upstream1", Servers: []UpstreamServer{{Address: "10.0.0.20:8001"}}}},
				Server: Server{
					ServerName: "example.com",
					StatusZone: "example.com",
					WAF:        tc.serverWAF,
					Locations:  routingLocations(tc.locWAF),
				},
			}
			got, err := newTmplExecutorNGINXPlus(t).ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}
			for _, m := range markers {
				body := locationBody(t, got, m)
				if bytes.Contains(body, []byte("app_protect_enable off;")) {
					t.Errorf("%s must not disable WAF:\n%s", m, body)
				}
				if n := bytes.Count(body, []byte("app_protect_enable ")); n != tc.wantOn {
					t.Errorf("%s: want %d app_protect_enable directives, got %d:\n%s", m, tc.wantOn, n, body)
				}
			}
		})
	}
}

func TestExecuteVirtualServerTemplate_DisablesWAFOnOIDCNativeProxyLocation(t *testing.T) {
	t.Parallel()

	for _, loaded := range []bool{false, true} {
		t.Run(fmt.Sprintf("module loaded %t", loaded), func(t *testing.T) {
			t.Parallel()
			cfg := VirtualServerConfig{
				AppProtectLoadModule: loaded,
				OIDCProviders: []OIDCProvider{{
					Name:            "default_oidc",
					Issuer:          "https://idp.example.com",
					ClientID:        "nic",
					ClientSecret:    "secret",
					ProxyLocation:   "/_oidc_idp_default_oidc",
					ProxyBufferSize: "32k",
				}},
				Server: Server{ServerName: "example.com", StatusZone: "example.com"},
			}
			got, err := newTmplExecutorNGINXPlus(t).ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}
			body := locationBody(t, got, "location = /_oidc_idp_default_oidc")
			if has := bytes.Contains(body, []byte("app_protect_enable off;")); has != loaded {
				t.Errorf("app_protect_enable off; present=%t, want %t:\n%s", has, loaded, body)
			}
		})
	}
}

func TestExecuteOIDCTemplate_DisablesWAFOnInternalLocationsWhenAppProtectLoaded(t *testing.T) {
	t.Parallel()

	base := OIDC{
		AuthEndpoint:       "https://idp.example.com/auth",
		TokenEndpoint:      "https://idp.example.com/token",
		JwksURI:            "https://idp.example.com/keys",
		EndSessionEndpoint: "https://idp.example.com/logout",
		ClientID:           "nic-oidc",
		ClientSecret:       "secret",
		Scope:              "openid",
		RedirectURI:        "/_codexch",
		ZoneSyncLeeway:     200,
		PolicyName:         "default/oidc-policy",
	}

	internalLocations := []string{
		"location = /_jwks_uri",
		"location = /_token",
		"location = /_refresh",
		"location = /_token_validation",
	}

	t.Run("module not loaded emits no override", func(t *testing.T) {
		t.Parallel()
		cfg := base
		executor := newTmplExecutorNGINXPlus(t)
		got, err := executor.ExecuteOIDCTemplate(&cfg)
		if err != nil {
			t.Fatalf("Failed to execute OIDC template: %v", err)
		}
		if bytes.Contains(got, []byte("app_protect_enable off;")) {
			t.Errorf("expected no app_protect_enable off; when AppProtectLoadModule is false, got:\n%s", got)
		}
	})

	t.Run("module loaded disables WAF on every internal OIDC location", func(t *testing.T) {
		t.Parallel()
		cfg := base
		cfg.AppProtectLoadModule = true
		executor := newTmplExecutorNGINXPlus(t)
		got, err := executor.ExecuteOIDCTemplate(&cfg)
		if err != nil {
			t.Fatalf("Failed to execute OIDC template: %v", err)
		}

		for _, marker := range internalLocations {
			idx := bytes.Index(got, []byte(marker))
			if idx < 0 {
				t.Fatalf("marker %q missing from rendered oidc template", marker)
			}
			end := idx + 400
			if end > len(got) {
				end = len(got)
			}
			if !bytes.Contains(got[idx:end], []byte("app_protect_enable off;")) {
				t.Errorf("missing app_protect_enable off; inside %q\nrendered slice:\n%s", marker, got[idx:end])
			}
		}
		snaps.MatchSnapshot(t, string(got))
	})
}

func vsConfig() VirtualServerConfig {
	return VirtualServerConfig{
		LimitReqZones: []LimitReqZone{
			{
				ZoneName: "pol_rl_test_test_test", Rate: "10r/s", ZoneSize: "10m", Key: "$url",
			},
		},
		Upstreams: []Upstream{
			{
				Name: "test-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:8001",
					},
				},
				LBMethod:         "random",
				Keepalive:        32,
				MaxFails:         4,
				FailTimeout:      "10s",
				MaxConns:         31,
				SlowStart:        "10s",
				UpstreamZoneSize: "256k",
				Queue:            &Queue{Size: 10, Timeout: "60s"},
				SessionCookie:    &SessionCookie{Enable: true, Name: "test", Path: "/tea", Expires: "25s"},
				NTLM:             true,
			},
			{
				Name: "coffee-v1",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.31:8001",
					},
				},
				MaxFails:         8,
				FailTimeout:      "15s",
				MaxConns:         2,
				UpstreamZoneSize: "256k",
			},
			{
				Name: "coffee-v2",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.32:8001",
					},
				},
				MaxFails:         12,
				FailTimeout:      "20s",
				MaxConns:         4,
				UpstreamZoneSize: "256k",
			},
		},
		SplitClients: []SplitClient{
			{
				Source:   "$request_id",
				Variable: "$split_0",
				Distributions: []Distribution{
					{
						Weight: "50%",
						Value:  "@loc0",
					},
					{
						Weight: "50%",
						Value:  "@loc1",
					},
				},
			},
		},
		Maps: []Map{
			{
				Source:   "$match_0_0",
				Variable: "$match",
				Parameters: []Parameter{
					{
						Value:  "~^1",
						Result: "@match_loc_0",
					},
					{
						Value:  "default",
						Result: "@match_loc_default",
					},
				},
			},
			{
				Source:   "$http_x_version",
				Variable: "$match_0_0",
				Parameters: []Parameter{
					{
						Value:  "v2",
						Result: "1",
					},
					{
						Value:  "default",
						Result: "0",
					},
				},
			},
		},
		HTTPSnippets: []string{"# HTTP snippet"},
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			HTTP2:         true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			TLSRedirect: &TLSRedirect{
				BasedOn: "$scheme",
				Code:    301,
			},
			ServerTokens:    "off",
			SetRealIPFrom:   []string{"0.0.0.0/0"},
			RealIPHeader:    "X-Real-IP",
			RealIPRecursive: true,
			Allow:           []string{"127.0.0.1"},
			Deny:            []string{"127.0.0.1"},
			LimitReqs: []LimitReq{
				{
					ZoneName: "pol_rl_test_test_test",
					Delay:    10,
					Burst:    5,
				},
			},
			LimitReqOptions: LimitReqOptions{
				LogLevel:   "error",
				RejectCode: 503,
			},
			JWTAuth: &JWTAuth{
				Realm:  "My Api",
				Secret: "jwk-secret",
			},
			IngressMTLS: &IngressMTLS{
				ClientCert:   "ingress-mtls-secret",
				VerifyClient: "on",
				VerifyDepth:  2,
			},
			WAF: &WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				Enable:              "on",
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			Dos: &Dos{
				Enable:                 "on",
				Name:                   "my-dos-coffee",
				ApDosMonitorURI:        "test.example.com",
				ApDosMonitorProtocol:   "http",
				ApDosAccessLogDest:     "svc.dns.com:123",
				ApDosPolicy:            "/test/policy.json",
				ApDosSecurityLogEnable: true,
				ApDosLogConf:           "/test/log.json",
				ApDosMonitorTimeout:    30,
				AllowListPath:          "/etc/nginx/dos/allowlist/default_test.example.com",
			},
			Snippets: []string{"# server snippet"},
			InternalRedirectLocations: []InternalRedirectLocation{
				{
					Path:        "/split",
					Destination: "@split_0",
				},
				{
					Path:        "/coffee",
					Destination: "@match",
				},
			},
			HealthChecks: []HealthCheck{
				{
					Name:          "coffee",
					URI:           "/",
					Interval:      "5s",
					Jitter:        "0s",
					Fails:         1,
					Passes:        1,
					Port:          50,
					ProxyPass:     "http://coffee-v2",
					Mandatory:     true,
					Persistent:    true,
					KeepaliveTime: "60s",
					IsGRPC:        false,
				},
				{
					Name:        "tea",
					Interval:    "5s",
					Jitter:      "0s",
					Fails:       1,
					Passes:      1,
					Port:        50,
					ProxyPass:   "http://tea-v2",
					GRPCPass:    "grpc://tea-v3",
					GRPCStatus:  new(12),
					GRPCService: "tea-servicev2",
					IsGRPC:      true,
				},
			},
			Locations: []Location{
				{
					Path:     "/",
					Snippets: []string{"# location snippet"},
					Allow:    []string{"127.0.0.1"},
					Deny:     []string{"127.0.0.1"},
					LimitReqs: []LimitReq{
						{
							ZoneName: "loc_pol_rl_test_test_test",
						},
					},
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyBuffering:           true,
					ProxyBuffers:             "8 4k",
					ProxyBufferSize:          "4k",
					ProxyBusyBuffersSize:     "8k",
					ProxyMaxTempFileSize:     "1024m",
					ProxyPass:                "http://test-upstream",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
					Internal:                 true,
					ProxyPassRequestHeaders:  false,
					ProxyPassHeaders:         []string{"Host"},
					ProxyPassRewrite:         "$request_uri",
					ProxyHideHeaders:         []string{"Header"},
					ProxyIgnoreHeaders:       "Cache",
					Rewrites:                 []string{"$request_uri $request_uri", "$request_uri $request_uri"},
					AddHeaders: []AddHeader{
						{
							Header: Header{
								Name:  "Header-Name",
								Value: "Header Value",
							},
							Always: true,
						},
					},
					EgressMTLS: &EgressMTLS{
						Certificate:    "egress-mtls-secret.pem",
						CertificateKey: "egress-mtls-secret.pem",
						VerifyServer:   true,
						VerifyDepth:    1,
						Ciphers:        "DEFAULT",
						Protocols:      "TLSv1.3",
						TrustedCert:    "trusted-cert.pem",
						SessionReuse:   true,
						ServerName:     true,
					},
				},
				{
					Path:                     "@loc0",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v1",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
					ProxyInterceptErrors:     true,
					ErrorPages: []ErrorPage{
						{
							Name:         "@error_page_1",
							Codes:        "400 500",
							ResponseCode: 200,
						},
						{
							Name:         "@error_page_2",
							Codes:        "500",
							ResponseCode: 0,
						},
					},
				},
				{
					Path:                     "@loc1",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v2",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                "@loc2",
					ProxyConnectTimeout: "30s",
					ProxyReadTimeout:    "31s",
					ProxySendTimeout:    "32s",
					ClientMaxBodySize:   "1m",
					ProxyPass:           "http://coffee-v2",
					GRPCPass:            "grpc://coffee-v3",
				},
				{
					Path:                     "@match_loc_0",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v2",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                     "@match_loc_default",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v1",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                 "/return",
					ProxyInterceptErrors: true,
					ErrorPages: []ErrorPage{
						{
							Name:         "@return_0",
							Codes:        "418",
							ResponseCode: 200,
						},
					},
					InternalProxyPass: "http://unix:/var/lib/nginx/nginx-418-server.sock",
				},
			},
			ErrorPageLocations: []ErrorPageLocation{
				{
					Name:        "@vs_cafe_cafe_vsr_tea_tea_tea__tea_error_page_0",
					DefaultType: "application/json",
					Return: &Return{
						Code: 200,
						Text: "Hello World",
					},
					Headers: nil,
				},
				{
					Name:        "@vs_cafe_cafe_vsr_tea_tea_tea__tea_error_page_1",
					DefaultType: "",
					Return: &Return{
						Code: 200,
						Text: "Hello World",
					},
					Headers: []Header{
						{
							Name:  "Set-Cookie",
							Value: "cookie1=test",
						},
						{
							Name:  "Set-Cookie",
							Value: "cookie2=test; Secure",
						},
					},
				},
			},
			ReturnLocations: []ReturnLocation{
				{
					Name:        "@return_0",
					DefaultType: "text/html",
					Return: Return{
						Code: 200,
						Text: "Hello!",
					},
				},
			},
		},
	}
}

var (
	virtualServerCfg = VirtualServerConfig{
		LimitReqZones: []LimitReqZone{
			{
				ZoneName: "pol_rl_test_test_test", Rate: "10r/s", ZoneSize: "10m", Key: "$url",
			},
		},
		Upstreams: []Upstream{
			{
				Name: "test-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:8001",
					},
				},
				LBMethod:         "random",
				Keepalive:        32,
				MaxFails:         4,
				FailTimeout:      "10s",
				MaxConns:         31,
				SlowStart:        "10s",
				UpstreamZoneSize: "256k",
				Queue:            &Queue{Size: 10, Timeout: "60s"},
				SessionCookie:    &SessionCookie{Enable: true, Name: "test", Path: "/tea", Expires: "25s"},
				NTLM:             true,
			},
			{
				Name: "coffee-v1",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.31:8001",
					},
				},
				MaxFails:         8,
				FailTimeout:      "15s",
				MaxConns:         2,
				UpstreamZoneSize: "256k",
			},
			{
				Name: "coffee-v2",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.32:8001",
					},
				},
				MaxFails:         12,
				FailTimeout:      "20s",
				MaxConns:         4,
				UpstreamZoneSize: "256k",
			},
		},
		SplitClients: []SplitClient{
			{
				Source:   "$request_id",
				Variable: "$split_0",
				Distributions: []Distribution{
					{
						Weight: "50%",
						Value:  "@loc0",
					},
					{
						Weight: "50%",
						Value:  "@loc1",
					},
				},
			},
		},
		Maps: []Map{
			{
				Source:   "$match_0_0",
				Variable: "$match",
				Parameters: []Parameter{
					{
						Value:  "~^1",
						Result: "@match_loc_0",
					},
					{
						Value:  "default",
						Result: "@match_loc_default",
					},
				},
			},
			{
				Source:   "$http_x_version",
				Variable: "$match_0_0",
				Parameters: []Parameter{
					{
						Value:  "v2",
						Result: "1",
					},
					{
						Value:  "default",
						Result: "0",
					},
				},
			},
		},
		HTTPSnippets: []string{"# HTTP snippet"},
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			HTTP2:         true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			TLSRedirect: &TLSRedirect{
				BasedOn: "$scheme",
				Code:    301,
			},
			ServerTokens:    "off",
			SetRealIPFrom:   []string{"0.0.0.0/0"},
			RealIPHeader:    "X-Real-IP",
			RealIPRecursive: true,
			Allow:           []string{"127.0.0.1"},
			Deny:            []string{"127.0.0.1"},
			LimitReqs: []LimitReq{
				{
					ZoneName: "pol_rl_test_test_test",
					Delay:    10,
					Burst:    5,
				},
			},
			LimitReqOptions: LimitReqOptions{
				LogLevel:   "error",
				RejectCode: 503,
			},
			JWTAuth: &JWTAuth{
				Realm:  "My Api",
				Secret: "jwk-secret",
			},
			OIDC: &OIDC{
				AuthEndpoint:          "https://idp.example.com/auth",
				ClientID:              "test-client",
				ClientSecret:          "test-secret",
				JwksURI:               "https://idp.example.com/jwks",
				TokenEndpoint:         "https://idp.example.com/token",
				EndSessionEndpoint:    "https://idp.example.com/logout",
				PostLogoutRedirectURI: "https://example.com/logout",
				ZoneSyncLeeway:        0,
				Scope:                 "openid+profile+email",
			},
			IngressMTLS: &IngressMTLS{
				ClientCert:   "ingress-mtls-secret",
				VerifyClient: "on",
				VerifyDepth:  2,
			},
			WAF: &WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				Enable:              "on",
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			Snippets: []string{"# server snippet"},
			InternalRedirectLocations: []InternalRedirectLocation{
				{
					Path:        "/split",
					Destination: "@split_0",
				},
				{
					Path:        "/coffee",
					Destination: "@match",
				},
			},
			HealthChecks: []HealthCheck{
				{
					Name:          "coffee",
					URI:           "/",
					Interval:      "5s",
					Jitter:        "0s",
					Fails:         1,
					Passes:        1,
					Port:          50,
					ProxyPass:     "http://coffee-v2",
					Mandatory:     true,
					Persistent:    true,
					KeepaliveTime: "60s",
					IsGRPC:        false,
				},
				{
					Name:        "tea",
					Interval:    "5s",
					Jitter:      "0s",
					Fails:       1,
					Passes:      1,
					Port:        50,
					ProxyPass:   "http://tea-v2",
					GRPCPass:    "grpc://tea-v3",
					GRPCStatus:  new(12),
					GRPCService: "tea-servicev2",
					IsGRPC:      true,
				},
			},
			Locations: []Location{
				{
					Path:     "/",
					Snippets: []string{"# location snippet"},
					Allow:    []string{"127.0.0.1"},
					Deny:     []string{"127.0.0.1"},
					LimitReqs: []LimitReq{
						{
							ZoneName: "loc_pol_rl_test_test_test",
						},
					},
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyBuffering:           true,
					ProxyBuffers:             "8 4k",
					ProxyBufferSize:          "4k",
					ProxyBusyBuffersSize:     "8k",
					ProxyMaxTempFileSize:     "1024m",
					ProxyPass:                "http://test-upstream",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
					Internal:                 true,
					ProxyPassRequestHeaders:  false,
					ProxyPassHeaders:         []string{"Host"},
					ProxyPassRewrite:         "$request_uri",
					ProxyHideHeaders:         []string{"Header"},
					ProxyIgnoreHeaders:       "Cache",
					Rewrites:                 []string{"$request_uri $request_uri", "$request_uri $request_uri"},
					AddHeaders: []AddHeader{
						{
							Header: Header{
								Name:  "Header-Name",
								Value: "Header Value",
							},
							Always: true,
						},
					},
					EgressMTLS: &EgressMTLS{
						Certificate:    "egress-mtls-secret.pem",
						CertificateKey: "egress-mtls-secret.pem",
						VerifyServer:   true,
						VerifyDepth:    1,
						Ciphers:        "DEFAULT",
						Protocols:      "TLSv1.3",
						TrustedCert:    "trusted-cert.pem",
						SessionReuse:   true,
						ServerName:     true,
					},
				},
				{
					Path:                     "@loc0",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v1",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
					ProxyInterceptErrors:     true,
					ErrorPages: []ErrorPage{
						{
							Name:         "@error_page_1",
							Codes:        "400 500",
							ResponseCode: 200,
						},
						{
							Name:         "@error_page_2",
							Codes:        "500",
							ResponseCode: 0,
						},
					},
				},
				{
					Path:                     "@loc1",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v2",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                "@loc2",
					ProxyConnectTimeout: "30s",
					ProxyReadTimeout:    "31s",
					ProxySendTimeout:    "32s",
					ClientMaxBodySize:   "1m",
					ProxyPass:           "http://coffee-v2",
					GRPCPass:            "grpc://coffee-v3",
				},
				{
					Path:                     "@match_loc_0",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v2",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                     "@match_loc_default",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v1",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                 "/return",
					ProxyInterceptErrors: true,
					ErrorPages: []ErrorPage{
						{
							Name:         "@return_0",
							Codes:        "418",
							ResponseCode: 200,
						},
					},
					InternalProxyPass: "http://unix:/var/lib/nginx/nginx-418-server.sock",
				},
			},
			ErrorPageLocations: []ErrorPageLocation{
				{
					Name:        "@vs_cafe_cafe_vsr_tea_tea_tea__tea_error_page_0",
					DefaultType: "application/json",
					Return: &Return{
						Code: 200,
						Text: "Hello World",
					},
					Headers: nil,
				},
				{
					Name:        "@vs_cafe_cafe_vsr_tea_tea_tea__tea_error_page_1",
					DefaultType: "",
					Return: &Return{
						Code: 200,
						Text: "Hello World",
					},
					Headers: []Header{
						{
							Name:  "Set-Cookie",
							Value: "cookie1=test",
						},
						{
							Name:  "Set-Cookie",
							Value: "cookie2=test; Secure",
						},
					},
				},
			},
			ReturnLocations: []ReturnLocation{
				{
					Name:        "@return_0",
					DefaultType: "text/html",
					Return: Return{
						Code: 200,
						Text: "Hello!",
					},
				},
			},
		},
	}

	virtualServerCfgPlus = VirtualServerConfig{
		LimitReqZones: []LimitReqZone{
			{
				ZoneName: "pol_rl_test_test_test_sync", Rate: "10r/s", ZoneSize: "10m", Key: "$url", Sync: true,
			},
		},
		Upstreams: []Upstream{
			{
				Name: "test-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:8001",
					},
				},
				LBMethod:         "random",
				Keepalive:        32,
				MaxFails:         4,
				FailTimeout:      "10s",
				MaxConns:         31,
				SlowStart:        "10s",
				UpstreamZoneSize: "256k",
				Queue:            &Queue{Size: 10, Timeout: "60s"},
				SessionCookie:    &SessionCookie{Enable: true, Name: "test", Path: "/tea", Expires: "25s"},
				NTLM:             true,
			},
			{
				Name: "coffee-v1",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.31:8001",
					},
				},
				MaxFails:         8,
				FailTimeout:      "15s",
				MaxConns:         2,
				UpstreamZoneSize: "256k",
			},
			{
				Name: "coffee-v2",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.32:8001",
					},
				},
				MaxFails:         12,
				FailTimeout:      "20s",
				MaxConns:         4,
				UpstreamZoneSize: "256k",
			},
		},
		SplitClients: []SplitClient{
			{
				Source:   "$request_id",
				Variable: "$split_0",
				Distributions: []Distribution{
					{
						Weight: "50%",
						Value:  "@loc0",
					},
					{
						Weight: "50%",
						Value:  "@loc1",
					},
				},
			},
		},
		Maps: []Map{
			{
				Source:   "$match_0_0",
				Variable: "$match",
				Parameters: []Parameter{
					{
						Value:  "~^1",
						Result: "@match_loc_0",
					},
					{
						Value:  "default",
						Result: "@match_loc_default",
					},
				},
			},
			{
				Source:   "$http_x_version",
				Variable: "$match_0_0",
				Parameters: []Parameter{
					{
						Value:  "v2",
						Result: "1",
					},
					{
						Value:  "default",
						Result: "0",
					},
				},
			},
		},
		HTTPSnippets: []string{"# HTTP snippet"},
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			HTTP2:         true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			TLSRedirect: &TLSRedirect{
				BasedOn: "$scheme",
				Code:    301,
			},
			ServerTokens:    "off",
			SetRealIPFrom:   []string{"0.0.0.0/0"},
			RealIPHeader:    "X-Real-IP",
			RealIPRecursive: true,
			Allow:           []string{"127.0.0.1"},
			Deny:            []string{"127.0.0.1"},
			LimitReqs: []LimitReq{
				{
					ZoneName: "pol_rl_test_test_test_sync",
					Delay:    10,
					Burst:    5,
				},
			},
			LimitReqOptions: LimitReqOptions{
				LogLevel:   "error",
				RejectCode: 503,
			},
			JWTAuth: &JWTAuth{
				Realm:  "My Api",
				Secret: "jwk-secret",
			},
			IngressMTLS: &IngressMTLS{
				ClientCert:   "ingress-mtls-secret",
				VerifyClient: "on",
				VerifyDepth:  2,
			},
			WAF: &WAF{
				ApPolicy:            "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				ApSecurityLogEnable: true,
				Enable:              "on",
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			Snippets: []string{"# server snippet"},
			InternalRedirectLocations: []InternalRedirectLocation{
				{
					Path:        "/split",
					Destination: "@split_0",
				},
				{
					Path:        "/coffee",
					Destination: "@match",
				},
			},
			HealthChecks: []HealthCheck{
				{
					Name:          "coffee",
					URI:           "/",
					Interval:      "5s",
					Jitter:        "0s",
					Fails:         1,
					Passes:        1,
					Port:          50,
					ProxyPass:     "http://coffee-v2",
					Mandatory:     true,
					Persistent:    true,
					KeepaliveTime: "60s",
					IsGRPC:        false,
				},
				{
					Name:        "tea",
					Interval:    "5s",
					Jitter:      "0s",
					Fails:       1,
					Passes:      1,
					Port:        50,
					ProxyPass:   "http://tea-v2",
					GRPCPass:    "grpc://tea-v3",
					GRPCStatus:  new(12),
					GRPCService: "tea-servicev2",
					IsGRPC:      true,
				},
			},
			Locations: []Location{
				{
					Path:     "/",
					Snippets: []string{"# location snippet"},
					Allow:    []string{"127.0.0.1"},
					Deny:     []string{"127.0.0.1"},
					LimitReqs: []LimitReq{
						{
							ZoneName: "loc_pol_rl_test_test_test_sync",
						},
					},
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyBuffering:           true,
					ProxyBuffers:             "8 4k",
					ProxyBufferSize:          "4k",
					ProxyBusyBuffersSize:     "8k",
					ProxyMaxTempFileSize:     "1024m",
					ProxyPass:                "http://test-upstream",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
					Internal:                 true,
					ProxyPassRequestHeaders:  false,
					ProxyPassHeaders:         []string{"Host"},
					ProxyPassRewrite:         "$request_uri",
					ProxyHideHeaders:         []string{"Header"},
					ProxyIgnoreHeaders:       "Cache",
					Rewrites:                 []string{"$request_uri $request_uri", "$request_uri $request_uri"},
					AddHeaders: []AddHeader{
						{
							Header: Header{
								Name:  "Header-Name",
								Value: "Header Value",
							},
							Always: true,
						},
					},
					EgressMTLS: &EgressMTLS{
						Certificate:    "egress-mtls-secret.pem",
						CertificateKey: "egress-mtls-secret.pem",
						VerifyServer:   true,
						VerifyDepth:    1,
						Ciphers:        "DEFAULT",
						Protocols:      "TLSv1.3",
						TrustedCert:    "trusted-cert.pem",
						SessionReuse:   true,
						ServerName:     true,
					},
				},
				{
					Path:                     "@loc0",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v1",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
					ProxyInterceptErrors:     true,
					ErrorPages: []ErrorPage{
						{
							Name:         "@error_page_1",
							Codes:        "400 500",
							ResponseCode: 200,
						},
						{
							Name:         "@error_page_2",
							Codes:        "500",
							ResponseCode: 0,
						},
					},
				},
				{
					Path:                     "@loc1",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v2",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                "@loc2",
					ProxyConnectTimeout: "30s",
					ProxyReadTimeout:    "31s",
					ProxySendTimeout:    "32s",
					ClientMaxBodySize:   "1m",
					ProxyPass:           "http://coffee-v2",
					GRPCPass:            "grpc://coffee-v3",
				},
				{
					Path:                     "@match_loc_0",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v2",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                     "@match_loc_default",
					ProxyConnectTimeout:      "30s",
					ProxyReadTimeout:         "31s",
					ProxySendTimeout:         "32s",
					ClientMaxBodySize:        "1m",
					ProxyPass:                "http://coffee-v1",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "5s",
				},
				{
					Path:                 "/return",
					ProxyInterceptErrors: true,
					ErrorPages: []ErrorPage{
						{
							Name:         "@return_0",
							Codes:        "418",
							ResponseCode: 200,
						},
					},
					InternalProxyPass: "http://unix:/var/lib/nginx/nginx-418-server.sock",
				},
			},
			ErrorPageLocations: []ErrorPageLocation{
				{
					Name:        "@vs_cafe_cafe_vsr_tea_tea_tea__tea_error_page_0",
					DefaultType: "application/json",
					Return: &Return{
						Code: 200,
						Text: "Hello World",
					},
					Headers: nil,
				},
				{
					Name:        "@vs_cafe_cafe_vsr_tea_tea_tea__tea_error_page_1",
					DefaultType: "",
					Return: &Return{
						Code: 200,
						Text: "Hello World",
					},
					Headers: []Header{
						{
							Name:  "Set-Cookie",
							Value: "cookie1=test",
						},
						{
							Name:  "Set-Cookie",
							Value: "cookie2=test; Secure",
						},
					},
				},
			},
			ReturnLocations: []ReturnLocation{
				{
					Name:        "@return_0",
					DefaultType: "text/html",
					Return: Return{
						Code: 200,
						Text: "Hello!",
					},
				},
			},
		},
	}

	virtualServerCfgWithHTTP2On = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			HTTP2:         true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithHTTP2Off = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			HTTP2:         false,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithHTTP2OnNoTLS = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			HTTP2:      true,
			Locations:  []Location{{Path: "/"}},
		},
	}

	virtualServerCfgWithGunzipOn = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path: "/",
				},
			},
			Gunzip: true,
		},
	}

	virtualServerCfgWithGunzipOff = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path: "/",
				},
			},
			Gunzip: false,
		},
	}

	virtualServerCfgWithGunzipNotSet = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithClientBodyBufferSize = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path:                 "/",
					ProxyPass:            "http://test-upstream",
					ClientBodyBufferSize: "16k",
				},
			},
		},
	}

	virtualServerCfgWithDisableForwardedHeadersTrue = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path:                    "/",
					ProxyPass:               "http://test-upstream",
					DisableForwardedHeaders: true,
				},
			},
		},
	}

	virtualServerCfgWithUseForwardedHeadersTrue = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path:                "/",
					ProxyPass:           "http://test-upstream",
					UseForwardedHeaders: true,
					ProxySetHeaders: []Header{
						{Name: "Host", Value: "$forwarded_host"},
					},
				},
			},
		},
	}

	virtualServerCfgWithUseForwardedHeadersAndCustomHeaders = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path:                "/",
					ProxyPass:           "http://test-upstream",
					UseForwardedHeaders: true,
					ProxySetHeaders: []Header{
						{Name: "Host", Value: "custom.example.com"},
						{Name: "X-Forwarded-Host", Value: "custom-forwarded.example.com"},
						{Name: "X-Forwarded-Port", Value: "8443"},
						{Name: "X-Forwarded-Proto", Value: "https"},
					},
				},
			},
		},
	}

	virtualServerCfgWithUseForwardedHeadersTrueGRPC = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path:                "/",
					GRPCPass:            "grpc://test-upstream",
					UseForwardedHeaders: true,
					ProxySetHeaders: []Header{
						{Name: "Host", Value: "$forwarded_host"},
					},
				},
			},
		},
	}

	virtualServerCfgWithUseForwardedHeadersAndCustomHeadersGRPC = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path:                "/",
					GRPCPass:            "grpc://test-upstream",
					UseForwardedHeaders: true,
					ProxySetHeaders: []Header{
						{Name: "Host", Value: "custom.example.com"},
						{Name: "X-Forwarded-Host", Value: "custom-forwarded.example.com"},
						{Name: "X-Forwarded-Port", Value: "8443"},
						{Name: "X-Forwarded-Proto", Value: "https"},
					},
				},
			},
		},
	}

	virtualServerCfgWithRateLimitJWTClaim = VirtualServerConfig{
		LimitReqZones: []LimitReqZone{
			{
				ZoneName: "pol_rl_test_test_test", Rate: "10r/s", ZoneSize: "10m", Key: "$url",
			},
		},
		Upstreams: []Upstream{},
		AuthJWTClaimSets: []AuthJWTClaimSet{
			{
				Variable: "$jwt_default_webapp_group_consumer_group_type",
				Claim:    "consumer_group type",
			},
		},
		Maps: []Map{
			{
				Source:   "$jwt_default_webapp_group_consumer_group_type",
				Variable: "$rate_limit_default_webapp_group_consumer_group_type",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "Group3",
					},
					{
						Value:  "Gold",
						Result: "Group1",
					},
					{
						Value:  "Silver",
						Result: "Group2",
					},
					{
						Value:  "Bronze",
						Result: "Group3",
					},
				},
			},
			{
				Source:   "$rate_limit_default_webapp_group_consumer_group_type",
				Variable: "$http_gold",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "Group1",
						Result: "$jwt_claim_sub",
					},
				},
			},
			{
				Source:   "$rate_limit_default_webapp_group_consumer_group_type",
				Variable: "$http_silver",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "Group2",
						Result: "$jwt_claim_sub",
					},
				},
			},
			{
				Source:   "$rate_limit_default_webapp_group_consumer_group_type",
				Variable: "$http_bronze",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "Group3",
						Result: "$jwt_claim_sub",
					},
				},
			},
		},
		HTTPSnippets: []string{"# HTTP snippet"},
		Server: Server{
			ServerName:   "example.com",
			StatusZone:   "example.com",
			ServerTokens: "off",
			LimitReqs: []LimitReq{
				{
					ZoneName: "pol_rl_test_test_test",
					Delay:    10,
					Burst:    5,
				},
			},
			LimitReqOptions: LimitReqOptions{
				LogLevel:   "error",
				RejectCode: 503,
			},
		},
	}

	// Names generated for VirtualServer "default/cafe.v1" and Policy "default/rate-limit.gold".
	virtualServerCfgWithRateLimitJWTClaimDottedName = VirtualServerConfig{
		LimitReqZones: []LimitReqZone{
			{
				ZoneName: "pol_rl_default_rate_limit.gold_default_cafe.v1_vs", Rate: "10r/s", ZoneSize: "10M",
				Key: "$pol_rl_default_rate_limit_gold_default_cafe_v1_vs_b5732733_",
			},
		},
		AuthJWTClaimSets: []AuthJWTClaimSet{
			{
				Variable: "$jwt_default_cafe_v1_89983ead__vs_user_details_level",
				Claim:    "user_details level",
			},
		},
		Maps: []Map{
			{
				Source:   "$jwt_default_cafe_v1_89983ead__vs_user_details_level",
				Variable: "$rl_default_cafe_v1_89983ead__vs_group_user_details_level_spec_Lw",
				Parameters: []Parameter{
					{
						Value:  "Gold",
						Result: "rl_default_cafe.v1_vs_match_gold",
					},
				},
			},
			{
				Source:   "$rl_default_cafe_v1_89983ead__vs_group_user_details_level_spec_Lw",
				Variable: "$pol_rl_default_rate_limit_gold_default_cafe_v1_vs_b5732733_",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "rl_default_cafe.v1_vs_match_gold",
						Result: "Val$jwt_claim_sub",
					},
				},
			},
		},
		Server: Server{
			ServerName:   "example.com",
			StatusZone:   "example.com",
			ServerTokens: "off",
			LimitReqs: []LimitReq{
				{
					ZoneName: "pol_rl_default_rate_limit.gold_default_cafe.v1_vs",
				},
			},
		},
	}

	virtualServerCfgWithRateLimitVariableAPIKey = VirtualServerConfig{
		LimitReqZones: []LimitReqZone{
			{
				Key:           "$pol_rl_default_premium_rate_limit_policy_default_cafe",
				ZoneName:      "pol_rl_default_premium_rate_limit_policy_default_cafe",
				ZoneSize:      "10M",
				Rate:          "10r/s",
				PolicyResult:  "$apikey_client_name",
				GroupVariable: "$rl_default_cafe_variable_apikey_client_name_route_L3RlYQ",
				PolicyValue:   "rl_default_cafe_match_premium_rate_limit_policy",
				GroupValue:    `"premium"`,
				GroupSource:   "$apikey_client_name",
			},
			{
				Key:           "$pol_rl_default_basic_rate_limit_policy_default_cafe",
				ZoneName:      "pol_rl_default_basic_rate_limit_policy_default_cafe",
				ZoneSize:      "20M",
				Rate:          "20r/s",
				PolicyResult:  "$apikey_client_name",
				GroupVariable: "$rl_default_cafe_variable_apikey_client_name_route_L3RlYQ",
				PolicyValue:   "rl_default_cafe_match_basic_rate_limit_policy",
				GroupValue:    `"basic"`,
				GroupSource:   "$apikey_client_name",
				GroupDefault:  true,
			},
		},
		Upstreams: []Upstream{},
		Maps: []Map{
			{
				Source:   "$apikey_client_name",
				Variable: "$rl_default_cafe_variable_apikey_client_name_route_L3RlYQ",
				Parameters: []Parameter{
					{
						Value:  `"basic"`,
						Result: "rl_default_cafe_match_basic_rate_limit_policy",
					},
					{
						Value:  "default",
						Result: "rl_default_cafe_match_basic_rate_limit_policy",
					},
					{
						Value:  `"premium"`,
						Result: "rl_default_cafe_match_premium_rate_limit_policy",
					},
				},
			},
			{
				Source:   "$rl_default_cafe_variable_apikey_client_name_route_L3RlYQ",
				Variable: "$pol_rl_default_premium_rate_limit_policy_default_cafe",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "rl_default_cafe_match_premium_rate_limit_policy",
						Result: "Val$apikey_client_name",
					},
				},
			},
			{
				Source:   "$rl_default_cafe_variable_apikey_client_name_route_L3RlYQ",
				Variable: "$pol_rl_default_basic_rate_limit_policy_default_cafe",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: "''",
					},
					{
						Value:  "rl_default_cafe_match_basic_rate_limit_policy",
						Result: "Val$apikey_client_name",
					},
				},
			},
			{
				Source:   "$apikey_auth_token",
				Variable: "$apikey_auth_client_name_default_cafe_api_key_policy",
				Parameters: []Parameter{
					{
						Value:  "default",
						Result: `""`,
					},
					{
						Value:  `"e96ac3dd8ef94a6c4bb88f216231c1968e1700add139d722fe406cd0cae73074"`,
						Result: `"premium"`,
					},
					{
						Value:  `"e1e1a4f93c814d938254e6fd7da12f096c9948eae7bc4137656202a413a0f3f4"`,
						Result: `"basic"`,
					},
				},
			},
		},
		Server: Server{
			ServerName:   "cafe.example.com",
			StatusZone:   "cafe.example.com",
			ServerTokens: "off",
			VSNamespace:  "default",
			VSName:       "cafe",

			Locations: []Location{
				{
					Path:                     "/tea",
					ProxyPass:                "http://vs_default_cafe_tea",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "0s",
					ProxyNextUpstreamTries:   0,
					ProxySSLName:             "tea-svc.default.svc",
					ProxyPassRequestHeaders:  true,
					ProxySetHeaders:          []Header{{Name: "Host", Value: "$host"}},
					ServiceName:              "tea-svc",
					LimitReqs: []LimitReq{
						{ZoneName: "pol_rl_default_premium_rate_limit_policy_default_cafe", Burst: 0, NoDelay: false, Delay: 0},
						{ZoneName: "pol_rl_default_basic_rate_limit_policy_default_cafe", Burst: 0, NoDelay: false, Delay: 0},
					},
					LimitReqOptions: LimitReqOptions{
						DryRun:     false,
						LogLevel:   "error",
						RejectCode: 503,
					},
				},
				{
					Path:                     "/coffee",
					ProxyPass:                "http://vs_default_cafe_coffee",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "0s",
					ProxyNextUpstreamTries:   0,
					ProxySSLName:             "coffee-svc.default.svc",
					ProxyPassRequestHeaders:  true,
					ProxySetHeaders:          []Header{{Name: "Host", Value: "$host"}},
					ServiceName:              "coffee-svc",
				},
			},
			APIKeyEnabled: true,
			APIKey: &APIKey{
				Header:  []string{"X-API-Key"},
				Query:   []string{"api-key"},
				MapName: "apikey_auth_client_name_default_cafe_api_key_policy",
			},
		},
	}

	virtualServerCfgWithWAFApBundle = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			WAF: &WAF{
				ApBundle:            "/fake/bundle/path/NginxDefaultPolicy.tgz",
				ApSecurityLogEnable: true,
				Enable:              "on",
				ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default-logconf"},
			},
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithSessionCookieSameSite = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				Name: "test-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:8001",
					},
				},
				// SessionCookie set for test:
				SessionCookie: &SessionCookie{
					Enable:   true,
					Name:     "test",
					Path:     "/tea",
					Expires:  "25s",
					SameSite: "STRICT",
				},
			},
		},
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	// VirtualServer Config data for JWT Policy tests

	virtualServerCfgWithJWTPolicyJWKSWithToken = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				UpstreamLabels: UpstreamLabels{
					Service:           "tea-svc",
					ResourceType:      "virtualserver",
					ResourceName:      "cafe",
					ResourceNamespace: "default",
				},
				Name: "vs_default_cafe_tea",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:80",
					},
				},
				Keepalive: 16,
			},
			{
				UpstreamLabels: UpstreamLabels{
					Service:           "coffee-svc",
					ResourceType:      "virtualserver",
					ResourceName:      "cafe",
					ResourceNamespace: "default",
				},
				Name: "vs_default_cafe_coffee",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.30:80",
					},
				},
				Keepalive: 16,
			},
		},
		Server: Server{
			JWTAuthList: map[string]*JWTAuth{
				"default/jwt-policy": {
					Key:      "default/jwt-policy",
					Realm:    "Spec Realm API",
					Token:    "$http_token",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme:     "https",
						JwksHost:       "idp.spec.example.com",
						JwksPort:       "443",
						JwksPath:       "/spec-keys",
						JwksSNIEnabled: true,
						JwksSNIName:    "sni.idp.spec.example.com",
					},
				},
				"default/jwt-policy-route": {
					Key:      "default/jwt-policy-route",
					Realm:    "Route Realm API",
					Token:    "$http_token",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme:     "http",
						JwksHost:       "idp.route.example.com",
						JwksPort:       "80",
						JwksPath:       "/route-keys",
						JwksSNIEnabled: true,
						JwksSNIName:    "sni.idp.spec.example.com",
					},
				},
			},
			JWTAuth: &JWTAuth{
				Key:      "default/jwt-policy",
				Realm:    "Spec Realm API",
				Token:    "$http_token",
				KeyCache: "1h",
				JwksURI: JwksURI{
					JwksScheme: "https",
					JwksHost:   "idp.spec.example.com",
					JwksPort:   "443",
					JwksPath:   "/spec-keys",
				},
			},
			JWKSAuthEnabled: true,
			ServerName:      "cafe.example.com",
			StatusZone:      "cafe.example.com",
			VSNamespace:     "default",
			VSName:          "cafe",
			Locations: []Location{
				{
					Path:        "/tea",
					ServiceName: "tea-svc",
					ProxyPass:   "http://vs_default_cafe_tea",
					JWTAuth: &JWTAuth{
						Key:      "default/jwt-policy-route",
						Realm:    "Route Realm API",
						Token:    "$http_token",
						KeyCache: "1h",
						JwksURI: JwksURI{
							JwksScheme: "http",
							JwksHost:   "idp.route.example.com",
							JwksPort:   "80",
							JwksPath:   "/route-keys",
						},
					},
				},
				{
					Path:        "/coffee",
					ServiceName: "coffee-svc",
					ProxyPass:   "http://vs_default_cafe_coffee",
					JWTAuth: &JWTAuth{
						Key:      "default/jwt-policy-route",
						Realm:    "Route Realm API",
						Token:    "$http_token",
						KeyCache: "1h",
						JwksURI: JwksURI{
							JwksScheme: "http",
							JwksHost:   "idp.route.example.com",
							JwksPort:   "80",
							JwksPath:   "/route-keys",
						},
					},
				},
			},
		},
	}

	virtualServerCfgWithJWTPolicyJWKSWithoutToken = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				UpstreamLabels: UpstreamLabels{
					Service:           "tea-svc",
					ResourceType:      "virtualserver",
					ResourceName:      "cafe",
					ResourceNamespace: "default",
				},
				Name: "vs_default_cafe_tea",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:80",
					},
				},
				Keepalive: 16,
			},
			{
				UpstreamLabels: UpstreamLabels{
					Service:           "coffee-svc",
					ResourceType:      "virtualserver",
					ResourceName:      "cafe",
					ResourceNamespace: "default",
				},
				Name: "vs_default_cafe_coffee",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.30:80",
					},
				},
				Keepalive: 16,
			},
		},
		Server: Server{
			JWTAuthList: map[string]*JWTAuth{
				"default/jwt-policy": {
					Key:      "default/jwt-policy",
					Realm:    "Spec Realm API",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme: "https",
						JwksHost:   "idp.spec.example.com",
						JwksPort:   "443",
						JwksPath:   "/spec-keys",
					},
				},
				"default/jwt-policy-route": {
					Key:      "default/jwt-policy-route",
					Realm:    "Route Realm API",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme: "http",
						JwksHost:   "idp.route.example.com",
						JwksPort:   "80",
						JwksPath:   "/route-keys",
					},
				},
			},
			JWTAuth: &JWTAuth{
				Key:      "default/jwt-policy",
				Realm:    "Spec Realm API",
				KeyCache: "1h",
				JwksURI: JwksURI{
					JwksScheme: "https",
					JwksHost:   "idp.spec.example.com",
					JwksPort:   "443",
					JwksPath:   "/spec-keys",
				},
			},
			JWKSAuthEnabled: true,
			ServerName:      "cafe.example.com",
			StatusZone:      "cafe.example.com",
			VSNamespace:     "default",
			VSName:          "cafe",
			Locations: []Location{
				{
					Path:        "/tea",
					ProxyPass:   "http://vs_default_cafe_tea",
					ServiceName: "tea-svc",
					JWTAuth: &JWTAuth{
						Key:      "default/jwt-policy-route",
						Realm:    "Route Realm API",
						KeyCache: "1h",
						JwksURI: JwksURI{
							JwksScheme: "http",
							JwksHost:   "idp.route.example.com",
							JwksPort:   "80",
							JwksPath:   "/route-keys",
						},
					},
				},
				{
					Path:        "/coffee",
					ProxyPass:   "http://vs_default_cafe_coffee",
					ServiceName: "coffee-svc",
					JWTAuth: &JWTAuth{
						Key:      "default/jwt-policy-route",
						Realm:    "Route Realm API",
						KeyCache: "1h",
						JwksURI: JwksURI{
							JwksScheme: "http",
							JwksHost:   "idp.route.example.com",
							JwksPort:   "80",
							JwksPath:   "/route-keys",
						},
					},
				},
			},
		},
	}

	virtualServerCfgWithCustomListener = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			HTTP2:      true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			CustomListeners: true,
			HTTPPort:        8082,
			HTTPSPort:       8443,
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithCustomListenerIP = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			HTTP2:      true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			CustomListeners: true,
			HTTPPort:        8082,
			HTTPSPort:       8443,
			HTTPIPv4:        "127.0.0.1",
			HTTPIPv6:        "::1",
			HTTPSIPv4:       "127.0.0.2",
			HTTPSIPv6:       "::2",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithCustomListenerHTTPOnly = VirtualServerConfig{
		Server: Server{
			ServerName:      "example.com",
			StatusZone:      "example.com",
			CustomListeners: true,
			HTTPPort:        8082,
			HTTPSPort:       0,
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithCustomListenerHTTPSOnly = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			HTTP2:      true,
			SSL: &SSL{
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			CustomListeners: true,
			HTTPPort:        0,
			HTTPSPort:       8443,
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithOIDCAndPKCETurnedOn = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			VSNamespace:   "default",
			VSName:        "exampleVS",
			ProxyProtocol: true,
			OIDC: &OIDC{
				PKCEEnable: true,
			},
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithOIDCAndDebugTurnedOn = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			VSNamespace:   "default",
			VSName:        "exampleVS",
			OIDC: &OIDC{
				PKCEEnable: true,
			},
			NGINXDebugLevel: "debug",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithOIDCAndDebugTurnedOff = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			VSNamespace:   "default",
			VSName:        "exampleVS",
			OIDC: &OIDC{
				PKCEEnable: true,
			},
			NGINXDebugLevel: "error",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithOIDCAndCustomRedirectURI = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			OIDC: &OIDC{
				RedirectURI: "/custom-location",
			},
			NGINXDebugLevel: "error",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}

	virtualServerCfgWithOIDCAndTLSVerify = VirtualServerConfig{
		Server: Server{
			ServerName:    "example.com",
			StatusZone:    "example.com",
			ProxyProtocol: true,
			OIDC: &OIDC{
				TLSVerify:             true,
				VerifyDepth:           1,
				CAFile:                "/etc/ssl/certs/ca-certificate.crt",
				RedirectURI:           "/_codexch",
				PostLogoutRedirectURI: "/_logout",
			},
			NGINXDebugLevel: "error",
			Locations: []Location{
				{
					Path: "/",
				},
			},
		},
	}
	virtualServerCfgWithHSTS = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			SSL: &SSL{
				Certificate:    "example.pem",
				CertificateKey: "example.pem",
			},
			HSTS: &HSTS{
				MaxAge:            2592000,
				IncludeSubDomains: true,
			},
			Locations: []Location{{Path: "/"}},
		},
	}
	virtualServerCfgWithHSTSBehindProxy = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			HSTS: &HSTS{
				MaxAge:      2592000,
				BehindProxy: true,
			},
			Locations: []Location{{Path: "/"}},
		},
	}
	virtualServerCfgWithHSTSPreload = VirtualServerConfig{
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			SSL: &SSL{
				Certificate:    "example.pem",
				CertificateKey: "example.pem",
			},
			HSTS: &HSTS{
				MaxAge:            31536000,
				IncludeSubDomains: true,
				Preload:           true,
			},
			Locations: []Location{{Path: "/"}},
		},
	}
	virtualServerCfgWithHSTSAtLocationLevel = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				Name: "upstream",
				Servers: []UpstreamServer{
					{Address: "10.0.0.1:8080"},
				},
			},
		},
		Server: Server{
			ServerName: "example.com",
			StatusZone: "example.com",
			SSL: &SSL{
				Certificate:    "example.pem",
				CertificateKey: "example.pem",
			},
			HSTS: &HSTS{MaxAge: 2592000},
			Locations: []Location{
				{
					Path:      "/",
					ProxyPass: "http://upstream",
					AddHeaders: []AddHeader{
						{Header: Header{Name: "X-Custom", Value: "value"}, Always: true},
					},
					HSTS: &HSTS{MaxAge: 2592000},
				},
			},
		},
	}
	virtualServerCfgWithCachePolicyNGINXPlus = VirtualServerConfig{
		CacheZones: []CacheZone{
			{
				Name:   "test_cache_full_advanced",
				Size:   "50m",
				Path:   "/var/cache/nginx/test_cache_full_advanced",
				Levels: "2:2",
			},
			{
				Name:   "test_cache_location_location_cache",
				Size:   "20m",
				Path:   "/var/cache/nginx/test_cache_location_location_cache",
				Levels: "",
			},
		},
		Upstreams: []Upstream{
			{
				Name: "test-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:8001",
					},
				},
			},
		},
		Server: Server{
			ServerName:   "example.com",
			StatusZone:   "example.com",
			ServerTokens: "off",
			// Server-level cache policy with all advanced options (NGINX Plus)
			Cache: &Cache{
				ZoneName:              "test_cache_full_advanced",
				ZoneSize:              "50m",
				Time:                  "2h",
				Valid:                 map[string]string{"200": "2h", "404": "2h", "301": "2h"},
				AllowedMethods:        []string{"GET", "HEAD", "POST"},
				CachePurgeAllow:       []string{"127.0.0.1", "10.0.0.0/8", "192.168.1.0/24"},
				OverrideUpstreamCache: true,
				Levels:                "2:2",
				CacheKey:              "$scheme$proxy_host$request_uri",
			},
			Locations: []Location{
				{
					Path:      "/",
					ProxyPass: "http://test-upstream",
					// Location-level cache policy with basic options
					Cache: &Cache{
						ZoneName:              "test_cache_location_location_cache",
						ZoneSize:              "20m",
						Time:                  "1h",
						Valid:                 map[string]string{"any": "1h"},
						AllowedMethods:        []string{"GET", "HEAD"},
						CachePurgeAllow:       nil,
						OverrideUpstreamCache: false,
						Levels:                "",
						CacheKey:              "$scheme$proxy_host$request_uri",
					},
				},
			},
		},
	}

	virtualServerCfgWithCachePolicyOSS = VirtualServerConfig{
		CacheZones: []CacheZone{
			{
				Name:   "test_cache_basic_cache",
				Size:   "10m",
				Path:   "/var/cache/nginx/test_cache_basic_cache",
				Levels: "1:2",
			},
			{
				Name:   "test_cache_location_simple_cache",
				Size:   "5m",
				Path:   "/var/cache/nginx/test_cache_location_simple_cache",
				Levels: "",
			},
		},
		Upstreams: []Upstream{
			{
				Name: "test-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.20:8001",
					},
				},
			},
		},
		Server: Server{
			ServerName:   "example.com",
			StatusZone:   "example.com",
			ServerTokens: "off",
			// Server-level cache policy with basic options (OSS)
			Cache: &Cache{
				ZoneName:              "test_cache_basic_cache",
				ZoneSize:              "10m",
				Time:                  "1h",
				Valid:                 map[string]string{"any": "1h"},
				AllowedMethods:        []string{"GET", "HEAD"},
				CachePurgeAllow:       []string{"127.0.0.1"}, // This should be ignored for OSS
				OverrideUpstreamCache: true,
				Levels:                "1:2",
				CacheKey:              "$scheme$proxy_host$request_uri",
			},
			Locations: []Location{
				{
					Path:      "/",
					ProxyPass: "http://test-upstream",
					// Location-level cache policy with specific status codes
					Cache: &Cache{
						ZoneName:              "test_cache_location_simple_cache",
						ZoneSize:              "5m",
						Time:                  "30m",
						Valid:                 map[string]string{"200": "30m", "404": "30m"},
						AllowedMethods:        nil,
						CachePurgeAllow:       nil,
						OverrideUpstreamCache: false,
						Levels:                "",
						CacheKey:              "$scheme$proxy_host$request_uri",
					},
				},
			},
		},
	}

	virtualServerCfgWithExtendedCachePolicy = VirtualServerConfig{
		CacheZones: []CacheZone{
			{
				Name:             "extended_cache_zone",
				Size:             "100m",
				Path:             "/var/cache/nginx/extended_cache_zone",
				Levels:           "2:2",
				UseTempPath:      false,
				MaxSize:          "2g",
				Inactive:         "7d",
				ManagerFiles:     new(500),
				ManagerSleep:     "200ms",
				ManagerThreshold: "1s",
			},
		},
		Upstreams: []Upstream{
			{
				Name: "extended-upstream",
				Servers: []UpstreamServer{
					{
						Address: "10.0.0.50:8001",
					},
				},
			},
		},
		Server: Server{
			ServerName:   "extended.example.com",
			StatusZone:   "extended.example.com",
			ServerTokens: "off",
			// Server-level cache policy with all extended options
			Cache: &Cache{
				ZoneName:              "extended_cache_zone",
				ZoneSize:              "100m",
				Levels:                "2:2",
				Inactive:              "7d",
				UseTempPath:           false,
				MaxSize:               "2g",
				ManagerFiles:          new(500),
				ManagerSleep:          "200ms",
				ManagerThreshold:      "1s",
				CacheKey:              "$scheme$host$request_uri$args",
				OverrideUpstreamCache: false,
				Valid:                 map[string]string{"200": "1h", "404": "10m", "any": "5m"},
				AllowedMethods:        nil,
				CacheUseStale:         []string{"error", "timeout", "updating"},
				CacheRevalidate:       true,
				CacheBackgroundUpdate: true,
				CacheMinUses:          new(3),
				CachePurgeAllow:       nil,
				CacheLock:             true,
				CacheLockTimeout:      "60s",
				NoCacheConditions:     []string{"$cookie_admin"},
				CacheBypassConditions: []string{"$http_cache_control"},
			},
			Locations: []Location{
				{
					Path:      "/api",
					ProxyPass: "http://extended-upstream",
				},
			},
		},
	}

	transportServerCfg = TransportServerConfig{
		Upstreams: []StreamUpstream{
			{
				Name: "udp-upstream",
				Servers: []StreamUpstreamServer{
					{
						Address: "10.0.0.20:5001",
					},
				},
			},
		},
		Match: &Match{
			Name:                "match_udp-upstream",
			Send:                `GET / HTTP/1.0\r\nHost: localhost\r\n\r\n`,
			ExpectRegexModifier: "~*",
			Expect:              "200 OK",
		},
		Server: StreamServer{
			Port:                     1234,
			UDP:                      true,
			StatusZone:               "udp-app",
			ProxyRequests:            new(1),
			ProxyResponses:           new(2),
			ProxyPass:                "udp-upstream",
			ProxyTimeout:             "10s",
			ProxyConnectTimeout:      "10s",
			ProxyNextUpstream:        true,
			ProxyNextUpstreamTimeout: "10s",
			ProxyNextUpstreamTries:   5,
			HealthCheck: &StreamHealthCheck{
				Enabled:  false,
				Timeout:  "5s",
				Jitter:   "0",
				Port:     8080,
				Interval: "5s",
				Passes:   1,
				Fails:    1,
				Match:    "match_udp-upstream",
			},
		},
	}

	transportServerCfgWithResolver = TransportServerConfig{
		Upstreams: []StreamUpstream{
			{
				Name: "udp-upstream",
				Servers: []StreamUpstreamServer{
					{
						Address: "10.0.0.20:5001",
					},
				},
				Resolve: true,
			},
		},
		Match: &Match{
			Name:                "match_udp-upstream",
			Send:                `GET / HTTP/1.0\r\nHost: localhost\r\n\r\n`,
			ExpectRegexModifier: "~*",
			Expect:              "200 OK",
		},
		Server: StreamServer{
			Port:                     1234,
			UDP:                      true,
			StatusZone:               "udp-app",
			ProxyRequests:            new(1),
			ProxyResponses:           new(2),
			ProxyPass:                "udp-upstream",
			ProxyTimeout:             "10s",
			ProxyConnectTimeout:      "10s",
			ProxyNextUpstream:        true,
			ProxyNextUpstreamTimeout: "10s",
			ProxyNextUpstreamTries:   5,
			HealthCheck: &StreamHealthCheck{
				Enabled:  false,
				Timeout:  "5s",
				Jitter:   "0",
				Port:     8080,
				Interval: "5s",
				Passes:   1,
				Fails:    1,
				Match:    "match_udp-upstream",
			},
		},
	}

	transportServerCfgWithSNI = TransportServerConfig{
		Upstreams: []StreamUpstream{
			{
				Name: "cafe-upstream",
				Servers: []StreamUpstreamServer{
					{
						Address: "10.0.0.20:5001",
					},
				},
			},
		},
		Server: StreamServer{
			Port:           1234,
			ServerName:     "cafe.example.com",
			TLSPassthrough: false,
			SSL: &StreamSSL{
				Enabled:        true,
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
			ProxyRequests:            new(1),
			ProxyResponses:           new(2),
			ProxyPass:                "cafe-upstream",
			ProxyTimeout:             "10s",
			ProxyConnectTimeout:      "10s",
			ProxyNextUpstream:        true,
			ProxyNextUpstreamTimeout: "10s",
			ProxyNextUpstreamTries:   5,
		},
	}

	transportServerCfgWithSSL = TransportServerConfig{
		Upstreams: []StreamUpstream{
			{
				Name: "udp-upstream",
				Servers: []StreamUpstreamServer{
					{
						Address: "10.0.0.20:5001",
					},
				},
			},
		},
		Match: &Match{
			Name:                "match_udp-upstream",
			Send:                `GET / HTTP/1.0\r\nHost: localhost\r\n\r\n`,
			ExpectRegexModifier: "~*",
			Expect:              "200 OK",
		},
		Server: StreamServer{
			Port:                     1234,
			UDP:                      true,
			StatusZone:               "udp-app",
			ProxyRequests:            new(1),
			ProxyResponses:           new(2),
			ProxyPass:                "udp-upstream",
			ProxyTimeout:             "10s",
			ProxyConnectTimeout:      "10s",
			ProxyNextUpstream:        true,
			ProxyNextUpstreamTimeout: "10s",
			ProxyNextUpstreamTries:   5,
			HealthCheck: &StreamHealthCheck{
				Enabled:  false,
				Timeout:  "5s",
				Jitter:   "0",
				Port:     8080,
				Interval: "5s",
				Passes:   1,
				Fails:    1,
				Match:    "match_udp-upstream",
			},
			SSL: &StreamSSL{
				Enabled:        true,
				Certificate:    "cafe-secret.pem",
				CertificateKey: "cafe-secret.pem",
			},
		},
	}

	// JWT SSL Verification test configs
	virtualServerCfgWithJWTSSLDefaultCert = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				Name: "vs_default_cafe_tea",
				Servers: []UpstreamServer{
					{Address: "10.0.0.20:80"},
				},
			},
		},
		Server: Server{
			JWTAuthList: map[string]*JWTAuth{
				"default/jwt-ssl-policy": {
					Key:      "default/jwt-ssl-policy",
					Realm:    "SSL API",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme:     "https",
						JwksHost:       "idp.example.com",
						JwksPath:       "/keys",
						SSLVerify:      true,
						SSLVerifyDepth: 1,
					},
				},
			},
			Locations: []Location{
				{
					Path:      "/",
					ProxyPass: "http://vs_default_cafe_tea",
					JWTAuth: &JWTAuth{
						Key: "default/jwt-ssl-policy",
					},
				},
			},
		},
	}

	virtualServerCfgWithJWTSSLSecretCert = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				Name: "vs_default_cafe_tea",
				Servers: []UpstreamServer{
					{Address: "10.0.0.20:80"},
				},
			},
		},
		Server: Server{
			JWTAuthList: map[string]*JWTAuth{
				"default/jwt-ssl-policy": {
					Key:      "default/jwt-ssl-policy",
					Realm:    "SSL API",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme:     "https",
						JwksHost:       "idp.example.com",
						JwksPath:       "/keys",
						SSLVerify:      true,
						TrustedCert:    "/etc/nginx/secrets/default-my-ca-secret",
						SSLVerifyDepth: 2,
					},
				},
			},
			Locations: []Location{
				{
					Path:      "/",
					ProxyPass: "http://vs_default_cafe_tea",
					JWTAuth: &JWTAuth{
						Key: "default/jwt-ssl-policy",
					},
				},
			},
		},
	}

	virtualServerCfgWithJWTNoSSL = VirtualServerConfig{
		Upstreams: []Upstream{
			{
				Name: "vs_default_cafe_tea",
				Servers: []UpstreamServer{
					{Address: "10.0.0.20:80"},
				},
			},
		},
		Server: Server{
			JWTAuthList: map[string]*JWTAuth{
				"default/jwt-no-ssl-policy": {
					Key:      "default/jwt-no-ssl-policy",
					Realm:    "No SSL API",
					KeyCache: "1h",
					JwksURI: JwksURI{
						JwksScheme: "https",
						JwksHost:   "idp.example.com",
						JwksPath:   "/keys",
						SSLVerify:  false,
					},
				},
			},
			Locations: []Location{
				{
					Path:      "/",
					ProxyPass: "http://vs_default_cafe_tea",
					JWTAuth: &JWTAuth{
						Key: "default/jwt-no-ssl-policy",
					},
				},
			},
		},
	}
)

func TestJWTSSLVerificationDefaultCert(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithJWTSSLDefaultCert)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("proxy_ssl_verify on;")) {
		t.Error("want `proxy_ssl_verify on;` in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;")) {
		t.Error("want system CA bundle path in generated template")
	}
}

func TestJWTSSLVerificationSecretCert(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithJWTSSLSecretCert)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("proxy_ssl_verify on;")) {
		t.Error("want `proxy_ssl_verify on;` in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_ssl_trusted_certificate /etc/nginx/secrets/default-my-ca-secret;")) {
		t.Error("want custom CA secret path in generated template")
	}
	if !bytes.Contains(got, []byte("proxy_ssl_verify_depth 2;")) {
		t.Error("want custom SSL verify depth in generated template")
	}
}

func TestJWTNoSSLVerification(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithJWTNoSSL)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Contains(got, []byte("proxy_ssl_verify off;")) {
		t.Error("want `proxy_ssl_verify off;` in generated template")
	}
	if bytes.Contains(got, []byte("proxy_ssl_trusted_certificate")) {
		t.Error("want no SSL trusted certificate directive in generated template")
	}
}

var virtualServerCfgAllPathTypes = VirtualServerConfig{
	Server: Server{
		ServerName: "path-types.example.com",
		StatusZone: "path-types.example.com",
		Locations: []Location{
			{Path: "/images/"},
			{Path: "=/images/logo.jpg"},
			{Path: "^~ /images/static/"},
			{Path: `~ "\.jpg$"`},
			{Path: `~* "\.png$"`},
		},
	},
}

var virtualServerCfgWithExternalAuthSigninURL = VirtualServerConfig{
	Upstreams: []Upstream{
		{
			Name: "vs_default_cafe_tea",
			Servers: []UpstreamServer{
				{Address: "10.0.0.20:80"},
			},
		},
		{
			Name: "vs_exauth_default_external-auth-policy",
			Servers: []UpstreamServer{
				{Address: "10.0.0.40:4180"},
			},
		},
	},
	Server: Server{
		ServerName: "cafe.example.com",
		StatusZone: "cafe.example.com",
		ExternalAuth: &ExternalAuth{
			URI: &AuthURI{
				Service:      "oauth2-proxy",
				Upstream:     "vs_exauth_default_external-auth-policy",
				Path:         "/oauth2/auth",
				InternalPath: "/_external_auth/oauth2/auth",
			},
			SigninURL:              "/oauth2/start?rd=$scheme://$host$request_uri",
			SigninRedirectBasePath: "/oauth2",
		},
		Locations: []Location{
			{
				Path:        "/tea",
				ProxyPass:   "http://vs_default_cafe_tea",
				ServiceName: "tea-svc",
				ExternalAuth: &ExternalAuth{
					URI: &AuthURI{
						Service:      "oauth2-proxy",
						Upstream:     "vs_exauth_default_external-auth-policy",
						Path:         "/oauth2/auth",
						InternalPath: "/_external_auth/oauth2/auth",
					},
					SigninURL:              "/oauth2/start?rd=$scheme://$host$request_uri",
					SigninRedirectBasePath: "/oauth2",
				},
				ProxyInterceptErrors: true,
			},
		},
	},
}

func TestVirtualServerForNginxWithAllPathTypes(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINX(t)
	data, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgAllPathTypes)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestVirtualServerAllPathTypesKeepModifiersOutsideQuotedURIs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	}
	wantLocations := []string{
		`location "/images/" {`,
		`location = "/images/logo.jpg" {`,
		`location ^~ "/images/static/" {`,
		`location ~ "\.jpg$" {`,
		`location ~* "\.png$" {`,
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			data, err := test.newTmpl(t).ExecuteVirtualServerTemplate(&virtualServerCfgAllPathTypes)
			if err != nil {
				t.Fatal(err)
			}

			for _, want := range wantLocations {
				if !strings.Contains(string(data), want) {
					t.Errorf("generated config missing %q", want)
				}
			}
			snaps.MatchSnapshot(t, string(data))
		})
	}
}

func TestVirtualServerForNginxWithExternalAuthSigninURL(t *testing.T) {
	t.Parallel()
	if !hasExternalAuthSignin(virtualServerCfgWithExternalAuthSigninURL.Server) {
		t.Error("hasExternalAuthSignin() = false, want true")
	}
	if hasExternalAuthNoSignin(virtualServerCfgWithExternalAuthSigninURL.Server) {
		t.Error("hasExternalAuthNoSignin() = true, want false")
	}
	data, err := newTmplExecutorNGINX(t).ExecuteVirtualServerTemplate(&virtualServerCfgWithExternalAuthSigninURL)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	for _, want := range []string{
		`set $external_auth_signin_uri "/oauth2/start?rd=$scheme://$host$request_uri";`,
		`error_page 401 = @external_auth_signin;`,
		`return 302 $external_auth_signin_uri;`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("rendered config missing %q\n---\n%s", want, string(data))
		}
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestVirtualServerLocationExternalAuthWithoutSigninURL(t *testing.T) {
	t.Parallel()

	cfg := VirtualServerConfig{
		Server: Server{
			ServerName: "cafe.example.com",
			ExternalAuth: &ExternalAuth{
				URI:       &AuthURI{InternalPath: "/_external_auth/server"},
				SigninURL: "/oauth2/start",
			},
			Locations: []Location{
				{
					Path:         "/tea",
					ExternalAuth: &ExternalAuth{URI: &AuthURI{InternalPath: "/_external_auth/location"}},
				},
			},
		},
	}
	if !hasExternalAuthSignin(cfg.Server) {
		t.Error("hasExternalAuthSignin() = false, want true")
	}
	if !hasExternalAuthNoSignin(cfg.Server) {
		t.Error("hasExternalAuthNoSignin() = false, want true")
	}

	for _, test := range []struct {
		name    string
		newTmpl func(*testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			data, err := test.newTmpl(t).ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			got := string(data)
			for _, want := range []string{
				`error_page 401 = @external_auth_unauthorized;`,
				`location @external_auth_unauthorized {`,
				`return 401;`,
			} {
				if !strings.Contains(got, want) {
					t.Errorf("rendered config missing %q\n---\n%s", want, got)
				}
			}
			snaps.MatchSnapshot(t, got)
		})
	}
}

func TestVirtualServerForNginxPlusWithOIDCNative(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	cfg := VirtualServerConfig{
		KeyValZones: []KeyValZone{
			{
				Name:    "oidc_sessions_oidc_default_my_provider_default_cafe",
				Size:    "10m",
				Sync:    true,
				Timeout: "4h",
			},
		},
		OIDCProviders: []OIDCProvider{
			{
				Name:                  "oidc_default_my_provider_default_cafe",
				Issuer:                "https://accounts.google.com",
				ClientID:              "my-client-id",
				ClientSecret:          "my-resolved-secret",
				ConfigURL:             "https://accounts.google.com/.well-known/openid-configuration",
				Scope:                 "openid profile",
				RedirectURI:           "/callback",
				CookieName:            "MY_SESSION",
				ExtraAuthArgs:         "prompt=login",
				PKCE:                  "on",
				LogoutURI:             "/logout",
				PostLogoutURI:         "/logged_out",
				FrontChannelLogoutURI: "/frontchannel_logout",
				LogoutTokenHint:       true,
				SessionStore:          "oidc_sessions_oidc_default_my_provider_default_cafe",
				SessionTimeout:        "4h",
				Sync:                  true,
				UserInfoEnable:        true,
				SSLTrustedCert:        "/etc/nginx/secrets/default-google-ca-secret",
				SSLCrl:                "/etc/nginx/secrets/default-google-ca-secret-ca.crl",
				SSLVerify:             true,
				SSLName:               "accounts.google.com",
				SSLVerifyDepth:        3,
				ProxyLocation:         "/_oidc_idp_oidc_default_my_provider_default_cafe",
				ProxyBufferSize:       "16k",
				ProxyTrustedCertPath:  "/etc/nginx/secrets/default-google-ca-secret",
				PostLogoutLocation: &AuthOIDCReturnLocation{
					Path:        "/logged_out",
					DefaultType: "text/plain",
					Return: Return{
						Code: 200,
						Text: "You have been logged out.\n",
					},
				},
			},
		},
		Upstreams: []Upstream{
			{
				Name:             "test-upstream",
				Servers:          []UpstreamServer{{Address: "10.0.0.20:8001"}},
				MaxFails:         1,
				FailTimeout:      "10s",
				UpstreamZoneSize: "256k",
			},
		},
		Server: Server{
			ServerName:       "cafe.example.com",
			StatusZone:       "cafe.example.com",
			OIDCProviderName: "oidc_default_my_provider_default_cafe",
			VSNamespace:      "default",
			VSName:           "cafe",
			Locations: []Location{
				{
					Path:             "/",
					ProxyPass:        "http://test-upstream",
					OIDCProviderName: "oidc_default_my_provider_default_cafe",
				},
				{
					Path:      "/public",
					ProxyPass: "http://test-upstream",
				},
			},
		},
	}
	data, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Errorf("Failed to execute template: %v", err)
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestVirtualServerForNginxPlusWithExternalAuthSigninURL(t *testing.T) {
	t.Parallel()
	data, err := newTmplExecutorNGINXPlus(t).ExecuteVirtualServerTemplate(&virtualServerCfgWithExternalAuthSigninURL)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	for _, want := range []string{
		`set $external_auth_signin_uri "/oauth2/start?rd=$scheme://$host$request_uri";`,
		`error_page 401 = @external_auth_signin;`,
		`return 302 $external_auth_signin_uri;`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("rendered config missing %q\n---\n%s", want, string(data))
		}
	}
	snaps.MatchSnapshot(t, string(data))
	t.Log(string(data))
}

func TestVirtualServerWithExternalAuthHeaders(t *testing.T) {
	t.Parallel()

	cfg := VirtualServerConfig{
		Upstreams: []Upstream{
			{
				Name:    "vs_default_cafe_tea",
				Servers: []UpstreamServer{{Address: "10.0.0.20:80"}},
			},
			{
				Name:    "vs_exauth_default_external-auth-policy",
				Servers: []UpstreamServer{{Address: "10.0.0.40:4180"}},
			},
		},
		Server: Server{
			ServerName: "cafe.example.com",
			StatusZone: "cafe.example.com",
			Locations: []Location{
				{
					Path:        "/tea",
					ProxyPass:   "http://vs_default_cafe_tea",
					ServiceName: "tea-svc",
					ExternalAuth: &ExternalAuth{
						URI: &AuthURI{
							Service:      "oauth2-proxy",
							Upstream:     "vs_exauth_default_external-auth-policy",
							Path:         "/oauth2/auth",
							InternalPath: "/_external_auth/oauth2/auth",
						},
					},
				},
				{
					Path:                 "/_external_auth/oauth2/auth",
					Internal:             true,
					DisableWAF:           true,
					ProxyPass:            "http://vs_exauth_default_external-auth-policy/oauth2/auth",
					ProxyPassRequestBody: "off",
					ClientMaxBodySize:    "0",
					ProxySetHeaders: []Header{
						{Name: "Content-Length", Value: "0"},
						{Name: "Host", Value: "$host"},
						{Name: "X-Scheme", Value: "$scheme"},
						{Name: "X-Forwarded-Prefix", Value: ""},
						{Name: "X-Forwarded-URI", Value: "$request_uri"},
						{Name: "X-Forwarded-Method", Value: "$request_method"},
						{Name: "X-Original-URI", Value: "$request_uri"},
					},
					ProxyConnectTimeout:      "10s",
					ProxyReadTimeout:         "15s",
					ProxySendTimeout:         "15s",
					ProxyNextUpstream:        "error timeout",
					ProxyNextUpstreamTimeout: "0s",
					ServiceName:              "oauth2-proxy",
				},
			},
		},
	}

	for _, test := range []struct {
		name    string
		newTmpl func(t *testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			data, err := test.newTmpl(t).ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}
			got := string(data)

			for _, wantHeader := range []string{
				`proxy_set_header Content-Length "0";`,
				`proxy_set_header Host "$host";`,
				`proxy_set_header X-Scheme "$scheme";`,
				`proxy_set_header X-Forwarded-Prefix "";`,
				`proxy_set_header X-Forwarded-URI "$request_uri";`,
				`proxy_set_header X-Forwarded-Method "$request_method";`,
				`proxy_set_header X-Original-URI "$request_uri";`,
			} {
				if !strings.Contains(got, wantHeader) {
					t.Errorf("rendered config missing %q\n---\n%s", wantHeader, got)
				}
			}

			snaps.MatchSnapshot(t, got)
		})
	}
}

// TestErrorPageRendering guards the rendered `error_page` directive for the two
// supported ResponseCode encodings: 0 (emit no `=`) and >0 (emit `=<code>`).
func TestErrorPageRendering(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		pages []ErrorPage
		want  string
	}{
		{
			name:  "ResponseCode 0 renders `error_page CODES \"NAME\"` without `=`",
			pages: []ErrorPage{{Name: "@error_page_2", Codes: "500", ResponseCode: 0}},
			want:  `error_page 500 "@error_page_2";`,
		},
		{
			name:  "Positive ResponseCode renders `error_page CODES =CODE \"NAME\"`",
			pages: []ErrorPage{{Name: "@error_page_1", Codes: "400 500", ResponseCode: 200}},
			want:  `error_page 400 500 =200 "@error_page_1";`,
		},
		{
			name:  "Redirect ErrorPage renders `error_page CODES =301 \"URL\"`",
			pages: []ErrorPage{{Name: "https://example.com/", Codes: "404", ResponseCode: 301}},
			want:  `error_page 404 =301 "https://example.com/";`,
		},
		{
			name:  "Named location with ResponseCode 0 renders without `=`",
			pages: []ErrorPage{{Name: "@fallback", Codes: "404", ResponseCode: 0}},
			want:  `error_page 404 "@fallback";`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			scopes := map[string]VirtualServerConfig{
				"server": {
					Server: Server{
						ServerName: "cafe.example.com",
						StatusZone: "cafe.example.com",
						ErrorPages: tc.pages,
					},
				},
				"location": {
					Server: Server{
						ServerName: "cafe.example.com",
						StatusZone: "cafe.example.com",
						Locations: []Location{
							{
								Path:       "/tea",
								ProxyPass:  "http://tea-svc",
								ErrorPages: tc.pages,
							},
						},
					},
				},
			}
			for scope, cfg := range scopes {
				t.Run(scope, func(t *testing.T) {
					t.Parallel()
					data, err := newTmplExecutorNGINX(t).ExecuteVirtualServerTemplate(&cfg)
					if err != nil {
						t.Fatalf("ExecuteVirtualServerTemplate: %v", err)
					}
					if !strings.Contains(string(data), tc.want) {
						t.Errorf("rendered config missing %q\n---\n%s", tc.want, string(data))
					}
				})
			}
		})
	}
}

func TestVirtualServerForNginxPlusDisablesInheritedOIDCNative(t *testing.T) {
	t.Parallel()
	executor := newTmplExecutorNGINXPlus(t)
	cfg := VirtualServerConfig{
		Server: Server{
			OIDC:             &OIDC{},
			OIDCProviderName: "native-provider",
			Locations: []Location{{
				Path:      "/njs",
				ProxyPass: "http://test-upstream",
				OIDC:      true,
			}},
		},
	}
	data, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)location "/njs" \{.*?auth_oidc off;`).Match(data) {
		t.Error("NJS OIDC locations must disable an inherited native OIDC policy")
	}
}

// virtualServerCfgProxyHTTPVersion exercises every rendering branch of proxy_http_version in
// one server: unset (directive omitted), 1.0 ("Connection: close" only, even with keepalive),
// 1.1, 2 (hop-by-hop headers and the $default_connection_header variable suppressed) and a
// gRPC location (never rendered).
var virtualServerCfgProxyHTTPVersion = VirtualServerConfig{
	Server: Server{
		ServerName: "cafe.example.com",
		StatusZone: "cafe.example.com",
		Locations: []Location{
			{
				Path:         "/unset",
				ProxyPass:    "http://test-upstream",
				HasKeepalive: true,
			},
			{
				Path:             "/http-1-0",
				ProxyPass:        "http://test-upstream",
				ProxyHTTPVersion: "1.0",
				HasKeepalive:     true,
			},
			{
				Path:             "/http-1-1",
				ProxyPass:        "http://test-upstream",
				ProxyHTTPVersion: "1.1",
				HasKeepalive:     true,
			},
			{
				Path:             "/http-2",
				ProxyPass:        "http://test-upstream",
				ProxyHTTPVersion: "2",
				HasKeepalive:     true,
			},
			{
				Path:     "/grpc",
				GRPCPass: "grpc://test-upstream",
			},
		},
	},
	Upstreams: []Upstream{
		{
			Name: "test-upstream",
			Servers: []UpstreamServer{
				{Address: "10.0.0.20:8001"},
			},
		},
	},
}

func TestExecuteVirtualServerTemplate_RendersProxyHTTPVersion(t *testing.T) {
	t.Parallel()

	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgProxyHTTPVersion)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(got))

	assertVSProxyHTTPVersionRendering(t, string(got))
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersProxyHTTPVersionForNGINXPlus(t *testing.T) {
	t.Parallel()

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgProxyHTTPVersion)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(got))

	assertVSProxyHTTPVersionRendering(t, string(got))
	snaps.MatchSnapshot(t, string(got))
}

// assertVSProxyHTTPVersionRendering checks the invariants that the snapshot alone would not
// make obvious: the directive is never emitted with an empty argument, an unset version omits
// it entirely, and HTTP/2 locations carry no hop-by-hop headers (RFC 9113 8.2.2).
func assertVSProxyHTTPVersionRendering(t *testing.T, conf string) {
	t.Helper()

	if strings.Contains(conf, "proxy_http_version ;") {
		t.Error("generated config contains proxy_http_version with an empty argument")
	}

	for _, want := range []string{
		"proxy_http_version 1.0;",
		"proxy_http_version 1.1;",
		"proxy_http_version 2;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	unsetLocation := vsLocationBlock(t, conf, `location "/unset" {`)
	if strings.Contains(unsetLocation, "proxy_http_version") {
		t.Errorf("an unset version must omit the directive, got:\n%s", unsetLocation)
	}
	if !strings.Contains(unsetLocation, "proxy_set_header Connection $vs_connection_header;") {
		t.Errorf("an unset version must keep the Connection header, got:\n%s", unsetLocation)
	}

	grpcLocation := vsLocationBlock(t, conf, `location "/grpc" {`)
	if strings.Contains(grpcLocation, "proxy_http_version") {
		t.Errorf("gRPC locations must not render proxy_http_version, got:\n%s", grpcLocation)
	}

	// HTTP/1.0 has no keep-alive or Upgrade, so the connection is closed explicitly and nothing
	// else is sent, even for keepalive upstreams.
	http10Location := vsLocationBlock(t, conf, `location "/http-1-0" {`)
	if !strings.Contains(http10Location, "proxy_set_header Connection close;") {
		t.Errorf("an HTTP/1.0 location must contain %q, got:\n%s", "proxy_set_header Connection close;", http10Location)
	}
	for _, unwanted := range []string{
		"proxy_set_header Upgrade",
		"$vs_connection_header",
		"set $default_connection_header",
	} {
		if strings.Contains(http10Location, unwanted) {
			t.Errorf("an HTTP/1.0 location must not contain %q, got:\n%s", unwanted, http10Location)
		}
	}

	http2Location := vsLocationBlock(t, conf, `location "/http-2" {`)
	for _, unwanted := range []string{
		"proxy_set_header Connection",
		"proxy_set_header Upgrade",
		"set $default_connection_header",
	} {
		if strings.Contains(http2Location, unwanted) {
			t.Errorf("an HTTP/2 location must not contain %q, got:\n%s", unwanted, http2Location)
		}
	}
}

// vsLocationBlock returns the text of the location block starting at header, up to the start of
// the next location block. It is a crude but sufficient way of scoping directive assertions.
func vsLocationBlock(t *testing.T, conf string, header string) string {
	t.Helper()

	start := strings.Index(conf, header)
	if start == -1 {
		t.Fatalf("no %s in generated config", header)
	}

	rest := conf[start+len(header):]
	if end := strings.Index(rest, "location \""); end != -1 {
		return rest[:end]
	}
	return rest
}

const (
	clZonePerClient      = "pol_cl_default_per-client_vs_default_cafe_666c983e93f9457d8016308ec730332d1bb1d990f59522a4e5a63f264620399a"
	clZoneDownloadsTotal = "pol_cl_default_downloads-total_vs_default_cafe_11239872d178729acc9e5aeaf7fc001a0ffd878c922330be43712b9b3be043a7"
	clZoneTeaRoutes      = "pol_cl_default_per-client_vs_default_cafe_vsr_tea_tea-routes_666c983e93f9457d8016308ec730332d1bb1d990f59522a4e5a63f264620399a"
)

var virtualServerCfgWithConnectionLimit = VirtualServerConfig{
	LimitConnZones: []LimitConnZone{
		{Key: "${binary_remote_addr}", ZoneName: clZonePerClient, ZoneSize: "10m"},
		{Key: "total", ZoneName: clZoneDownloadsTotal, ZoneSize: "10m"},
		{Key: "${binary_remote_addr}", ZoneName: clZoneTeaRoutes, ZoneSize: "10m"},
	},
	Server: Server{
		ServerName:       "cafe.example.com",
		StatusZone:       "cafe.example.com",
		LimitConnOptions: LimitConnOptions{LogLevel: "error", RejectCode: 503},
		LimitConns:       []LimitConn{{ZoneName: clZonePerClient, Connections: 10}},
		Locations: []Location{
			{
				Path:      "/coffee",
				ProxyPass: "http://vs_default_cafe_coffee",
			},
			{
				Path:             "/downloads",
				ProxyPass:        "http://vs_default_cafe_files",
				LimitConnOptions: LimitConnOptions{LogLevel: "error", RejectCode: 503},
				LimitConns: []LimitConn{
					{ZoneName: clZonePerClient, Connections: 10},
					{ZoneName: clZoneDownloadsTotal, Connections: 200},
				},
			},
			{
				Path:             "/tea",
				ProxyPass:        "http://vs_default_cafe_vsr_tea_tea-routes_tea",
				LimitConnOptions: LimitConnOptions{LogLevel: "error", RejectCode: 503},
				LimitConns:       []LimitConn{{ZoneName: clZoneTeaRoutes, Connections: 10}},
			},
			{
				Path:             "/dry-run",
				ProxyPass:        "http://vs_default_cafe_coffee",
				LimitConnOptions: LimitConnOptions{DryRun: true, LogLevel: "warn", RejectCode: 429},
				LimitConns:       []LimitConn{{ZoneName: clZonePerClient, Connections: 10}},
			},
			{
				Path:             "/options-only",
				ProxyPass:        "http://vs_default_cafe_coffee",
				LimitConnOptions: LimitConnOptions{DryRun: true, LogLevel: "warn", RejectCode: 429},
			},
		},
	},
}

func TestExecuteVirtualServerTemplate_RendersConnectionLimitForNGINX(t *testing.T) {
	t.Parallel()

	executor := newTmplExecutorNGINX(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithConnectionLimit)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(got))

	assertVSConnectionLimitRendering(t, string(got))
	snaps.MatchSnapshot(t, string(got))
}

func TestExecuteVirtualServerTemplate_RendersConnectionLimitForNGINXPlus(t *testing.T) {
	t.Parallel()

	executor := newTmplExecutorNGINXPlus(t)
	got, err := executor.ExecuteVirtualServerTemplate(&virtualServerCfgWithConnectionLimit)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(got))

	assertVSConnectionLimitRendering(t, string(got))
	snaps.MatchSnapshot(t, string(got))
}

// assertVSConnectionLimitRendering checks that every block with limit_conn sets all three
// options explicitly, and that blocks without limit_conn render none of them.
func assertVSConnectionLimitRendering(t *testing.T, conf string) {
	t.Helper()

	for _, want := range []string{
		"limit_conn_zone ${binary_remote_addr} zone=" + clZonePerClient + ":10m;",
		"limit_conn_zone total zone=" + clZoneDownloadsTotal + ":10m;",
		"limit_conn_zone ${binary_remote_addr} zone=" + clZoneTeaRoutes + ":10m;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	firstLocation := strings.Index(conf, "location \"")
	if firstLocation == -1 {
		t.Fatal("no location in generated config")
	}

	blocks := []struct {
		name string
		text string
		want []string
	}{
		{
			name: "server",
			text: conf[:firstLocation],
			want: []string{
				"limit_conn_dry_run off;",
				"limit_conn_log_level error;",
				"limit_conn_status 503;",
				"limit_conn " + clZonePerClient + " 10;",
			},
		},
		{
			name: "/downloads",
			text: vsLocationBlock(t, conf, `location "/downloads" {`),
			want: []string{
				"limit_conn_dry_run off;",
				"limit_conn_log_level error;",
				"limit_conn_status 503;",
				"limit_conn " + clZonePerClient + " 10;",
				"limit_conn " + clZoneDownloadsTotal + " 200;",
			},
		},
		{
			name: "/tea",
			text: vsLocationBlock(t, conf, `location "/tea" {`),
			want: []string{
				"limit_conn_dry_run off;",
				"limit_conn_log_level error;",
				"limit_conn_status 503;",
				"limit_conn " + clZoneTeaRoutes + " 10;",
			},
		},
		{
			name: "/dry-run",
			text: vsLocationBlock(t, conf, `location "/dry-run" {`),
			want: []string{
				"limit_conn_dry_run on;",
				"limit_conn_log_level warn;",
				"limit_conn_status 429;",
				"limit_conn " + clZonePerClient + " 10;",
			},
		},
		{
			name: "/coffee",
			text: vsLocationBlock(t, conf, `location "/coffee" {`),
		},
		{
			name: "/options-only",
			text: vsLocationBlock(t, conf, `location "/options-only" {`),
		},
	}

	for _, b := range blocks {
		if b.want == nil && strings.Contains(b.text, "limit_conn") {
			t.Errorf("%s must not contain limit_conn directives, got:\n%s", b.name, b.text)
		}
		for _, want := range b.want {
			if !strings.Contains(b.text, want) {
				t.Errorf("want %q in %s, got:\n%s", want, b.name, b.text)
			}
		}
	}
}

const (
	acmeChallengeTestPath     = "/.well-known/acme-challenge/tok"
	acmeChallengeRedirectExpr = `if ($uri ~ "^/\.well-known/acme-challenge/")`
	// acmeChallengeTestLocArg is the challenge location argument as rendered: VirtualServer
	// challenge locations are exact-match so regex routes cannot capture the token.
	acmeChallengeTestLocArg = `= "` + acmeChallengeTestPath + `"`
)

// acmeChallengeTestLocation returns a fresh ACME HTTP-01 challenge location.
func acmeChallengeTestLocation() Location {
	return Location{
		Path:                "= " + acmeChallengeTestPath,
		ProxyConnectTimeout: "30s",
		ProxyReadTimeout:    "31s",
		ProxySendTimeout:    "32s",
		ClientMaxBodySize:   "1m",
		ProxyPass:           "http://vs_default_cafe_cm-acme-http-solver-abcde",
		ServiceName:         "cm-acme-http-solver-abcde",
		ACMEChallenge:       true,
	}
}

// acmeChallengeTestCfg returns a copy of base whose Server serves loc next to a plain "/coffee"
// location. The locations slice is built fresh so the shared package-level fixtures are never
// mutated by tests running in parallel.
func acmeChallengeTestCfg(base VirtualServerConfig, loc Location) VirtualServerConfig {
	cfg := base
	cfg.Server.ACMEChallengeActive = true
	cfg.Server.Locations = []Location{
		{
			Path:                "/coffee",
			ProxyConnectTimeout: "30s",
			ProxyReadTimeout:    "31s",
			ProxySendTimeout:    "32s",
			ClientMaxBodySize:   "1m",
			ProxyPass:           "http://coffee-v1",
			ServiceName:         "coffee-svc",
		},
		loc,
	}
	return cfg
}

// locationBlock returns the text of the location block whose header is `location <path> {`, up to
// and including its matching closing brace. path is the location argument as rendered, for
// example `"/tea"` or `= "/tea"`.
func locationBlock(t *testing.T, conf, path string) string {
	t.Helper()

	header := "location " + path + " {"
	start := strings.Index(conf, header)
	if start == -1 {
		t.Fatalf("no %q in generated config:\n%s", header, conf)
	}

	depth := 0
	for i := start + len(header) - 1; i < len(conf); i++ {
		switch conf[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return conf[start : i+1]
			}
		}
	}
	t.Fatalf("no closing brace for %q in generated config", header)
	return ""
}

func assertCount(t *testing.T, text, substr string, want int) {
	t.Helper()
	if got := strings.Count(text, substr); got != want {
		t.Errorf("want %d occurrences of %q, got %d in:\n%s", want, substr, got, text)
	}
}

func testVirtualServerACMEChallengeRedirectBypass(t *testing.T, executor *TemplateExecutor, base VirtualServerConfig) {
	t.Helper()

	cfg := acmeChallengeTestCfg(base, acmeChallengeTestLocation())
	cfg.Server.TLSRedirect = &TLSRedirect{BasedOn: "$scheme", Code: 301}

	data, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	assertCount(t, conf, acmeChallengeRedirectExpr, 1)
	assertCount(t, conf, "location "+acmeChallengeTestLocArg+" {", 1)
	assertCount(t, conf, `^/\\.well-known`, 0)
	assertCount(t, conf, "set $vs_redirect_to_https 0;", 2)
	assertCount(t, conf, "set $vs_redirect_to_https 1;", 1)
	assertCount(t, conf, "if ($vs_redirect_to_https = 1) {", 1)
	assertCount(t, conf, "return 301 https://$host$request_uri;", 1)
	snaps.MatchSnapshot(t, conf)
}

func TestVirtualServerForNginxACMEChallengeRedirectBypass(t *testing.T) {
	t.Parallel()
	testVirtualServerACMEChallengeRedirectBypass(t, newTmplExecutorNGINX(t), virtualServerCfg)
}

func TestVirtualServerForNginxPlusACMEChallengeRedirectBypass(t *testing.T) {
	t.Parallel()
	testVirtualServerACMEChallengeRedirectBypass(t, newTmplExecutorNGINXPlus(t), virtualServerCfgPlus)
}

// acmeChallengeAuthTestCfg returns a config with server-level basic auth and external auth whose
// challenge location also carries location-level basic auth, external auth and API key, to prove
// that the template suppresses them rather than emitting them next to the "off" directives.
func acmeChallengeAuthTestCfg(base VirtualServerConfig) VirtualServerConfig {
	extAuth := &ExternalAuth{
		URI: &AuthURI{
			Service:      "oauth2-proxy",
			Upstream:     "vs_exauth_default_external-auth-policy",
			Path:         "/oauth2/auth",
			InternalPath: "/_external_auth/oauth2/auth",
		},
		SigninRedirectBasePath: "/oauth2",
	}
	loc := acmeChallengeTestLocation()
	loc.BasicAuth = &BasicAuth{Secret: "/etc/nginx/secrets/location-htpasswd", Realm: "location realm"}
	loc.ExternalAuth = extAuth
	loc.APIKey = &APIKey{Header: []string{"X-API-Key"}, MapName: "apikey_auth_client_name_loc"}

	cfg := acmeChallengeTestCfg(base, loc)
	cfg.Server.TLSRedirect = &TLSRedirect{BasedOn: "$scheme", Code: 301}
	cfg.Server.BasicAuth = &BasicAuth{Secret: "/etc/nginx/secrets/server-htpasswd", Realm: "server realm"}
	cfg.Server.ExternalAuth = extAuth
	return cfg
}

func assertACMEChallengeLocationOSSAuthOff(t *testing.T, block string) {
	t.Helper()
	assertCount(t, block, "auth_basic off;", 1)
	assertCount(t, block, "auth_request off;", 1)
	assertCount(t, block, `auth_basic "`, 0)
	assertCount(t, block, "auth_basic_user_file", 0)
	assertCount(t, block, `auth_request "/`, 0)
	assertCount(t, block, "auth_request /", 0)
	assertCount(t, block, "error_page 401", 0)
}

func TestVirtualServerForNginxACMEChallengeWithAuth(t *testing.T) {
	t.Parallel()

	cfg := acmeChallengeAuthTestCfg(virtualServerCfg)
	data, err := newTmplExecutorNGINX(t).ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	block := locationBlock(t, conf, acmeChallengeTestLocArg)
	assertACMEChallengeLocationOSSAuthOff(t, block)
	assertCount(t, conf, "auth_jwt", 0)
	assertCount(t, conf, "auth_oidc", 0)

	coffee := locationBlock(t, conf, `"/coffee"`)
	assertCount(t, coffee, "auth_basic off;", 0)
	assertCount(t, coffee, "auth_request off;", 0)
	snaps.MatchSnapshot(t, conf)
}

func TestVirtualServerForNginxPlusACMEChallengeWithAuth(t *testing.T) {
	t.Parallel()

	cfg := acmeChallengeAuthTestCfg(virtualServerCfgPlus)
	data, err := newTmplExecutorNGINXPlus(t).ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	block := locationBlock(t, conf, acmeChallengeTestLocArg)
	assertACMEChallengeLocationOSSAuthOff(t, block)
	assertCount(t, block, "auth_jwt off;", 1)
	assertCount(t, block, "auth_oidc off;", 1)

	coffee := locationBlock(t, conf, `"/coffee"`)
	for _, unwanted := range []string{"auth_basic off;", "auth_request off;", "auth_jwt off;", "auth_oidc off;"} {
		assertCount(t, coffee, unwanted, 0)
	}
	snaps.MatchSnapshot(t, conf)
}

func TestVirtualServerForNginxPlusACMEChallengeWithJWTAndOIDC(t *testing.T) {
	t.Parallel()

	loc := acmeChallengeTestLocation()
	loc.JWTAuth = &JWTAuth{
		Key:      "default/jwt-policy-loc",
		Realm:    "location api",
		Token:    "$http_token",
		KeyCache: "1h",
		JwksURI: JwksURI{
			JwksScheme: "https",
			JwksHost:   "idp.example.com",
			JwksPath:   "/keys",
		},
	}
	loc.OIDC = true
	loc.OIDCProviderName = "oidc_default_my_provider_default_cafe"

	cfg := acmeChallengeTestCfg(virtualServerCfgPlus, loc)
	cfg.Server.TLSRedirect = &TLSRedirect{BasedOn: "$scheme", Code: 301}
	cfg.Server.JWTAuth = &JWTAuth{Realm: "server api", Secret: "jwk-secret"}
	cfg.Server.OIDCProviderName = "oidc_default_my_provider_default_cafe"
	cfg.Server.OIDC = &OIDC{
		AuthEndpoint:          "https://idp.example.com/auth",
		ClientID:              "test-client",
		ClientSecret:          "test-secret",
		JwksURI:               "https://idp.example.com/jwks",
		TokenEndpoint:         "https://idp.example.com/token",
		EndSessionEndpoint:    "https://idp.example.com/logout",
		PostLogoutRedirectURI: "https://example.com/logout",
		Scope:                 "openid+profile+email",
		AccessTokenEnable:     true,
	}

	data, err := newTmplExecutorNGINXPlus(t).ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	block := locationBlock(t, conf, acmeChallengeTestLocArg)
	assertCount(t, block, "auth_jwt off;", 1)
	assertCount(t, block, "auth_oidc off;", 1)
	assertCount(t, block, "auth_basic off;", 1)
	assertCount(t, block, "auth_request off;", 1)
	for _, unwanted := range []string{
		`auth_jwt "`,
		"auth_jwt_key_file",
		"auth_jwt_key_request",
		"auth_jwt_key_cache",
		"@do_oidc_flow",
		"auth_oidc oidc_default_my_provider_default_cafe;",
		"$access_token",
		"error_page 401",
	} {
		assertCount(t, block, unwanted, 0)
	}

	// Server-level auth stays in place, so non-challenge locations remain protected.
	assertCount(t, conf, `auth_jwt "server api";`, 1)
	assertCount(t, conf, "auth_oidc oidc_default_my_provider_default_cafe;", 1)
	snaps.MatchSnapshot(t, conf)
}

func testVirtualServerACMEChallengeWithConnectionLimit(t *testing.T, executor *TemplateExecutor, base VirtualServerConfig) {
	t.Helper()

	cfg := acmeChallengeTestCfg(base, acmeChallengeTestLocation())
	cfg.LimitConnZones = []LimitConnZone{{Key: "total", ZoneName: clZoneDownloadsTotal, ZoneSize: "10m"}}
	cfg.Server.LimitConnOptions = LimitConnOptions{LogLevel: "error", RejectCode: 503}
	cfg.Server.LimitConns = []LimitConn{{ZoneName: clZoneDownloadsTotal, Connections: 200}}

	data, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	challenge := locationBlock(t, conf, acmeChallengeTestLocArg)
	assertCount(t, challenge, "limit_conn_dry_run on;", 1)
	assertCount(t, challenge, "limit_conn", 1)
	assertCount(t, locationBlock(t, conf, `"/coffee"`), "limit_conn", 0)
	assertCount(t, conf, "limit_conn "+clZoneDownloadsTotal+" 200;", 1)
	snaps.MatchSnapshot(t, conf)
}

func TestVirtualServerForNginxACMEChallengeWithConnectionLimit(t *testing.T) {
	t.Parallel()
	testVirtualServerACMEChallengeWithConnectionLimit(t, newTmplExecutorNGINX(t), virtualServerCfg)
}

func TestVirtualServerForNginxPlusACMEChallengeWithConnectionLimit(t *testing.T) {
	t.Parallel()
	testVirtualServerACMEChallengeWithConnectionLimit(t, newTmplExecutorNGINXPlus(t), virtualServerCfgPlus)
}

func testVirtualServerRedirectNoChallengeUnchanged(t *testing.T, executor *TemplateExecutor, base VirtualServerConfig) {
	t.Helper()

	cfg := base
	cfg.Server.TLSRedirect = &TLSRedirect{BasedOn: "$scheme", Code: 301}
	cfg.Server.ACMEChallengeActive = false

	data, err := executor.ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	assertCount(t, conf, "vs_redirect_to_https", 0)
	assertCount(t, conf, "acme-challenge", 0)
	assertCount(t, conf, "if ($scheme = 'http') {\n        return 301 https://$host$request_uri;\n    }", 1)
	snaps.MatchSnapshot(t, conf)
}

func TestVirtualServerForNginxRedirectNoChallengeUnchanged(t *testing.T) {
	t.Parallel()
	testVirtualServerRedirectNoChallengeUnchanged(t, newTmplExecutorNGINX(t), virtualServerCfg)
}

func TestVirtualServerForNginxPlusRedirectNoChallengeUnchanged(t *testing.T) {
	t.Parallel()
	testVirtualServerRedirectNoChallengeUnchanged(t, newTmplExecutorNGINXPlus(t), virtualServerCfgPlus)
}

// TestVirtualServerWithAuthResponseHeaders covers the rendering of the ExternalAuth response headers design: a pair of
// directives per listed name, grpc_set_header for gRPC backends, nothing for unlisted names or locations without a
// list, and unchanged auth_request handling.
func TestVirtualServerWithAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	extAuth := &ExternalAuth{
		URI: &AuthURI{
			Service:      "auth-svc",
			Upstream:     "vs_exauth_default_p",
			Path:         "/auth",
			InternalPath: "/_external_auth/auth",
		},
	}
	tenantUUID := AuthResponseHeader{Name: "Tenant-UUID", Variable: "$auth_resp_tenant_uuid", Source: "$upstream_http_tenant_uuid"}
	sessionID := AuthResponseHeader{Name: "X-Session-ID", Variable: "$auth_resp_x_session_id", Source: "$upstream_http_x_session_id"}
	cfg := VirtualServerConfig{
		Upstreams: []Upstream{
			{Name: "vs_default_cafe_tea", Servers: []UpstreamServer{{Address: "10.0.0.20:80"}}},
			{Name: "vs_default_cafe_coffee", Servers: []UpstreamServer{{Address: "10.0.0.30:80"}}},
			{Name: "vs_default_cafe_grpc", Servers: []UpstreamServer{{Address: "10.0.0.50:50051"}}},
			{Name: "vs_exauth_default_p", Servers: []UpstreamServer{{Address: "10.0.0.40:80"}}},
		},
		Server: Server{
			ServerName: "cafe.example.com",
			StatusZone: "cafe.example.com",
			Locations: []Location{
				{
					Path:         "/tea",
					ProxyPass:    "http://vs_default_cafe_tea",
					ServiceName:  "tea-svc",
					ExternalAuth: extAuth,
					AuthResponseHeaders: &AuthResponseHeaders{
						Policy:  "default/p",
						Headers: []AuthResponseHeader{tenantUUID, sessionID},
					},
				},
				{
					Path:                "/helloworld.Greeter",
					GRPCPass:            "grpc://vs_default_cafe_grpc",
					ServiceName:         "grpc-svc",
					ExternalAuth:        extAuth,
					AuthResponseHeaders: &AuthResponseHeaders{Policy: "default/p", Headers: []AuthResponseHeader{tenantUUID}},
				},
				{
					Path:         "/coffee",
					ProxyPass:    "http://vs_default_cafe_coffee",
					ServiceName:  "coffee-svc",
					ExternalAuth: extAuth,
				},
				{
					Path:                 "/_external_auth/auth",
					Internal:             true,
					DisableWAF:           true,
					ProxyPass:            "http://vs_exauth_default_p/auth",
					ProxyPassRequestBody: "off",
					ServiceName:          "auth-svc",
				},
			},
		},
	}

	authLines := func(block string) []string {
		var lines []string
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "auth_request ") || strings.HasPrefix(line, "error_page 401") {
				lines = append(lines, line)
			}
		}
		return lines
	}

	for _, test := range []struct {
		name    string
		newTmpl func(t *testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			data, err := test.newTmpl(t).ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}
			conf := string(data)

			tea := locationBlock(t, conf, `"/tea"`)
			assertCount(t, tea, "auth_request_set $auth_resp_tenant_uuid $upstream_http_tenant_uuid;", 1)
			assertCount(t, tea, "proxy_set_header Tenant-UUID $auth_resp_tenant_uuid;", 1)
			assertCount(t, tea, "auth_request_set $auth_resp_x_session_id $upstream_http_x_session_id;", 1)
			assertCount(t, tea, "proxy_set_header X-Session-ID $auth_resp_x_session_id;", 1)

			grpc := locationBlock(t, conf, `"/helloworld.Greeter"`)
			assertCount(t, grpc, "auth_request_set $auth_resp_tenant_uuid $upstream_http_tenant_uuid;", 1)
			assertCount(t, grpc, "grpc_set_header Tenant-UUID $auth_resp_tenant_uuid;", 1)
			assertCount(t, grpc, "proxy_set_header Tenant-UUID", 0)

			// Unlisted headers stay behind: only listed names render, and only where a list applies.
			coffee := locationBlock(t, conf, `"/coffee"`)
			assertCount(t, coffee, "auth_request_set", 0)
			assertCount(t, locationBlock(t, conf, `"/_external_auth/auth"`), "auth_request_set", 0)
			assertCount(t, conf, "auth_request_set", 3)

			// Rejections are unchanged: a list does not change the auth_request and 401 handling.
			if want, got := authLines(coffee), authLines(tea); len(want) == 0 || !slices.Equal(want, got) {
				t.Errorf("auth_request lines with a list %q, want %q", got, want)
			}

			snaps.MatchSnapshot(t, conf)
		})
	}
}

// TestVirtualServerWithStrippedAuthResponseHeaders covers the scenario "Client copies are removed": a location renders
// an empty header for each listed name that it does not forward, for proxy and gRPC backends.
func TestVirtualServerWithStrippedAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	sessionID := AuthResponseHeader{Name: "X-Session-ID", Variable: "$auth_resp_x_session_id", Source: "$upstream_http_x_session_id"}
	cfg := VirtualServerConfig{
		Upstreams: []Upstream{
			{Name: "vs_default_cafe_tea", Servers: []UpstreamServer{{Address: "10.0.0.20:80"}}},
			{Name: "vs_default_cafe_coffee", Servers: []UpstreamServer{{Address: "10.0.0.30:80"}}},
			{Name: "vs_default_cafe_grpc", Servers: []UpstreamServer{{Address: "10.0.0.50:50051"}}},
		},
		Server: Server{
			ServerName: "cafe.example.com",
			StatusZone: "cafe.example.com",
			Locations: []Location{
				{
					Path:                        "/tea",
					ProxyPass:                   "http://vs_default_cafe_tea",
					ServiceName:                 "tea-svc",
					StrippedAuthResponseHeaders: []string{"Tenant-UUID", "X-Session-ID"},
				},
				{
					Path:                        "/helloworld.Greeter",
					GRPCPass:                    "grpc://vs_default_cafe_grpc",
					ServiceName:                 "grpc-svc",
					StrippedAuthResponseHeaders: []string{"Tenant-UUID"},
				},
				{
					Path:                        "/coffee",
					ProxyPass:                   "http://vs_default_cafe_coffee",
					ServiceName:                 "coffee-svc",
					AuthResponseHeaders:         &AuthResponseHeaders{Policy: "default/q", Headers: []AuthResponseHeader{sessionID}},
					StrippedAuthResponseHeaders: []string{"Tenant-UUID"},
				},
			},
		},
	}

	for _, test := range []struct {
		name    string
		newTmpl func(t *testing.T) *TemplateExecutor
	}{
		{name: "nginx", newTmpl: newTmplExecutorNGINX},
		{name: "nginx-plus", newTmpl: newTmplExecutorNGINXPlus},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			data, err := test.newTmpl(t).ExecuteVirtualServerTemplate(&cfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}
			conf := string(data)

			tea := locationBlock(t, conf, `"/tea"`)
			assertCount(t, tea, `proxy_set_header Tenant-UUID "";`, 1)
			assertCount(t, tea, `proxy_set_header X-Session-ID "";`, 1)

			grpc := locationBlock(t, conf, `"/helloworld.Greeter"`)
			assertCount(t, grpc, `grpc_set_header Tenant-UUID "";`, 1)
			assertCount(t, grpc, "proxy_set_header Tenant-UUID", 0)

			coffee := locationBlock(t, conf, `"/coffee"`)
			assertCount(t, coffee, "proxy_set_header X-Session-ID $auth_resp_x_session_id;", 1)
			assertCount(t, coffee, `proxy_set_header Tenant-UUID "";`, 1)

			// Stripped names read no captured value.
			assertCount(t, conf, "auth_request_set", 1)

			snaps.MatchSnapshot(t, conf)
		})
	}
}

// TestVirtualServerForNginxPlusWithOIDCAndAuthResponseHeaders covers the scenario "Legacy OIDC headers are replaced":
// a location that forwards username or Authorization renders no legacy OIDC line for it.
func TestVirtualServerForNginxPlusWithOIDCAndAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	cfg := VirtualServerConfig{
		Upstreams: []Upstream{
			{Name: "vs_default_cafe_tea", Servers: []UpstreamServer{{Address: "10.0.0.20:80"}}},
			{Name: "vs_default_cafe_coffee", Servers: []UpstreamServer{{Address: "10.0.0.30:80"}}},
		},
		Server: Server{
			ServerName: "cafe.example.com",
			StatusZone: "cafe.example.com",
			OIDC: &OIDC{
				AuthEndpoint:          "https://idp.example.com/auth",
				ClientID:              "test-client",
				ClientSecret:          "test-secret",
				JwksURI:               "https://idp.example.com/jwks",
				TokenEndpoint:         "https://idp.example.com/token",
				EndSessionEndpoint:    "https://idp.example.com/logout",
				PostLogoutRedirectURI: "https://example.com/logout",
				Scope:                 "openid+profile+email",
				AccessTokenEnable:     true,
			},
			Locations: []Location{
				{
					Path:        "/tea",
					ProxyPass:   "http://vs_default_cafe_tea",
					ServiceName: "tea-svc",
					OIDC:        true,
					AuthResponseHeaders: &AuthResponseHeaders{
						Policy: "default/p",
						Headers: []AuthResponseHeader{
							{Name: "username", Variable: "$auth_resp_username", Source: "$upstream_http_username"},
							{Name: "Authorization", Variable: "$auth_resp_authorization", Source: "$upstream_http_authorization"},
						},
					},
				},
				{
					Path:        "/coffee",
					ProxyPass:   "http://vs_default_cafe_coffee",
					ServiceName: "coffee-svc",
					OIDC:        true,
				},
			},
		},
	}

	data, err := newTmplExecutorNGINXPlus(t).ExecuteVirtualServerTemplate(&cfg)
	if err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	conf := string(data)

	tea := locationBlock(t, conf, `"/tea"`)
	assertCount(t, tea, "username $jwt_claim_sub;", 0)
	assertCount(t, tea, "$access_token", 0)
	assertCount(t, tea, "proxy_set_header username $auth_resp_username;", 1)
	assertCount(t, tea, "proxy_set_header Authorization $auth_resp_authorization;", 1)

	coffee := locationBlock(t, conf, `"/coffee"`)
	assertCount(t, coffee, "proxy_set_header username $jwt_claim_sub;", 1)
	assertCount(t, coffee, "$access_token", 1)
	assertCount(t, coffee, "auth_request_set", 0)

	snaps.MatchSnapshot(t, conf)
}
