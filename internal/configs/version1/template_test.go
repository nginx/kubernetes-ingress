package version1

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/template"

	"github.com/gkampitakis/go-snaps/snaps"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/nginx"
)

var fakeManager = nginx.NewFakeManager("/etc/nginx")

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

func TestExecuteTemplate_FailsOnBogusMainTemplatePath(t *testing.T) {
	t.Parallel()

	_, err := NewTemplateExecutor("bogus-tmpl-path", "nginx.ingress.tmpl")
	if err == nil {
		t.Fatal(err)
	}
}

func TestExecuteTemplate_FailsOnBogusIngressTemplatePath(t *testing.T) {
	t.Parallel()

	_, err := NewTemplateExecutor("nginx-plus.tmpl", "bogus-tmpl-path")
	if err == nil {
		t.Fatal(err)
	}
}

func TestExecuteMainTemplateForNGINXPlusMGMTProxyHost(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithMGMTProxyWithNoAuth)
	if err != nil {
		t.Error(err)
	}

	if !strings.Contains(buf.String(), "proxy proxy.example.com;") {
		t.Errorf("want %q in generated config", "proxy proxy.example.com;")
	}

	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

func TestExecuteMainTemplateForNGINXPlusMGMTProxyUser(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithMGMTProxyWithUser)
	if err != nil {
		t.Error(err)
	}

	if !strings.Contains(buf.String(), `proxy_username "user";`) {
		t.Errorf("want %q in generated config", `proxy_username "user";`)
	}

	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

func TestExecuteMainTemplateForNGINXPlusMGMTProxyUserAndPass(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithMGMTProxyWithUserAndPass)
	if err != nil {
		t.Error(err)
	}

	if !strings.Contains(buf.String(), `proxy_username "user";`) {
		t.Errorf("want %q in generated config", `proxy_username "user";`)
	}

	if !strings.Contains(buf.String(), `proxy_password "pass";`) {
		t.Errorf("want %q in generated config", `proxy_password "pass";`)
	}

	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

func TestExecuteMainTemplateForNGINXPlusQuotesOpaqueValues(t *testing.T) {
	t.Parallel()

	cfg := mainCfgWithMGMTProxyWithUserAndPass
	cfg.MGMTConfig.ProxyUser = `u"ser`
	cfg.MGMTConfig.ProxyPass = `pa"ss`
	cfg.MainOtelLoadModule = true
	cfg.MainOtelExporterEndpoint = "https://otel.example.com:4317"
	cfg.MainOtelServiceName = `service "blue"`

	buf := &bytes.Buffer{}
	if err := newNGINXPlusMainTmpl(t).Execute(buf, cfg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`proxy_username "u\"ser";`,
		`proxy_password "pa\"ss";`,
		`otel_service_name "service \"blue\"";`,
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("want %q in generated config", want)
		}
	}
}

// TestExecuteMainTemplateRendersPreEscapedOtelHeaderVerbatim covers the other
// half of the escaping contract. otel-exporter-header-value has always been
// rendered with plain template quoting, so an accepted value such as
// tenant \"blue\" is already escaped for NGINX and reaches it as tenant "blue".
// Rendering it with printf "%q" instead would escape the backslashes a second
// time and change the header NGINX sends, so this test fails if that is
// reintroduced. Unlike the opaque values above, this value cannot carry a bare
// double quote: such a value produced a broken directive before this change and
// is now rejected by ValidateQuotedDirectiveValue at parse time.
func TestExecuteMainTemplateRendersPreEscapedOtelHeaderVerbatim(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXMainTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusMainTmpl},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := mainCfg
			cfg.MainOtelLoadModule = true
			cfg.MainOtelExporterEndpoint = "https://otel.example.com:4317"
			cfg.MainOtelExporterHeaderName = "X-Tenant"
			cfg.MainOtelExporterHeaderValue = `tenant \"blue\"`

			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			want := `header X-Tenant "tenant \"blue\"";`
			if !strings.Contains(buf.String(), want) {
				t.Errorf("want %q in generated config:\n%s", want, buf.String())
			}
		})
	}
}

// TestExecuteMainTemplateRendersSSLCiphers renders the http-level ssl_ciphers
// line, which only runs when the ssl-ciphers ConfigMap key is set. Template
// fields inside an {{if}} are only resolved when the branch runs, so without
// this a broken reference would surface only for users who set the key.
func TestExecuteMainTemplateRendersSSLCiphers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXMainTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusMainTmpl},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := mainCfg
			cfg.SSLCiphers = "HIGH:!aNULL:!MD5"

			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			want := `ssl_ciphers "HIGH:!aNULL:!MD5";`
			if !strings.Contains(buf.String(), want) {
				t.Errorf("want %q in generated config:\n%s", want, buf.String())
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

// TestExecuteMainTemplateRendersSSLConfigMapKeys renders ssl_ecdh_curve and
// ssl_conf_command in both http and stream blocks, and proxy_ssl_conf_command
// in the http block only, for both NGINX OSS and NGINX Plus.
func TestExecuteMainTemplateRendersSSLConfigMapKeys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXMainTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusMainTmpl},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := mainCfg
			cfg.SSLECDHCurve = "MLKEM1024"
			cfg.SSLConfCommands = []SSLConfCommand{
				{Name: "Ciphersuites", Value: "TLS_AES_256_GCM_SHA384"},
				{Name: "SignatureAlgorithms", Value: "ECDSA+SHA384"},
			}
			cfg.ProxySSLConfCommands = []SSLConfCommand{
				{Name: "Groups", Value: "MLKEM1024"},
				{Name: "Ciphersuites", Value: "TLS_AES_256_GCM_SHA384"},
				{Name: "SignatureAlgorithms", Value: "ECDSA+SHA384"},
			}

			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			rendered := buf.String()
			httpBlock, streamBlock, ok := strings.Cut(rendered, "\nstream {")
			if !ok {
				t.Fatalf("expected stream block in rendered config:\n%s", rendered)
			}

			for _, want := range []string{
				"ssl_ecdh_curve MLKEM1024;",
				"ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
				"ssl_conf_command SignatureAlgorithms ECDSA+SHA384;",
				"proxy_ssl_conf_command Groups MLKEM1024;",
				"proxy_ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
				"proxy_ssl_conf_command SignatureAlgorithms ECDSA+SHA384;",
			} {
				if !strings.Contains(httpBlock, want) {
					t.Errorf("http block missing %q:\n%s", want, httpBlock)
				}
			}

			for _, want := range []string{
				"ssl_ecdh_curve MLKEM1024;",
				"ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
				"ssl_conf_command SignatureAlgorithms ECDSA+SHA384;",
			} {
				if !strings.Contains(streamBlock, want) {
					t.Errorf("stream block missing %q:\n%s", want, streamBlock)
				}
			}
			if strings.Contains(streamBlock, "proxy_ssl_conf_command") {
				t.Errorf("stream block must not contain proxy_ssl_conf_command:\n%s", streamBlock)
			}

			snaps.MatchSnapshot(t, rendered)
		})
	}
}

func TestExecuteMainTemplateForNGINXPlus(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfg)
	if err != nil {
		t.Error(err)
	}
	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

func TestExecuteMainTemplateForNGINX(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfg)
	if err != nil {
		t.Error(err)
	}
	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

// The http2 ConfigMap key sets http2 in the http context; servers only override it.
func TestExecuteMainTemplateWithHTTP2(t *testing.T) {
	t.Parallel()
	for name, newTmpl := range map[string]func(*testing.T) *template.Template{"OSS": newNGINXMainTmpl, "Plus": newNGINXPlusMainTmpl} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := mainCfg
			cfg.HTTP2 = true
			buf := &bytes.Buffer{}
			if err := newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXPlus(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlus_DisablesWAFOnInternalLocations(t *testing.T) {
	t.Parallel()

	baseCfg := IngressNginxConfig{
		Upstreams: []Upstream{
			{Name: "test-upstream", UpstreamServers: []UpstreamServer{{Address: "10.0.0.20:8001"}}, UpstreamZoneSize: "256k"},
		},
		Servers: []Server{
			{
				Name:         "example.com",
				StatusZone:   "example.com",
				ServerTokens: "off",
				Locations: []Location{
					{Path: "/", Upstream: Upstream{Name: "test-upstream"}, ServiceName: "svc"},
					{
						Path:        "/_external_auth/authsvc",
						Internal:    true,
						DisableWAF:  true,
						ProxyPass:   "http://ext-auth-authsvc/verify",
						ServiceName: "authsvc",
					},
				},
			},
		},
		Ingress: Ingress{Name: "ing", Namespace: "default"},
	}

	t.Run("module not loaded emits no override", func(t *testing.T) {
		t.Parallel()
		tmpl := newNGINXPlusIngressTmpl(t)
		buf := &bytes.Buffer{}
		cfg := baseCfg
		if err := tmpl.Execute(buf, cfg); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(buf.Bytes(), []byte("app_protect_enable off;")) {
			t.Errorf("expected no app_protect_enable off; when AppProtectLoadModule is false, got:\n%s", buf.String())
		}
	})

	t.Run("module loaded disables WAF on internal locations", func(t *testing.T) {
		t.Parallel()
		tmpl := newNGINXPlusIngressTmpl(t)
		buf := &bytes.Buffer{}
		cfg := baseCfg
		cfg.AppProtectLoadModule = true
		if err := tmpl.Execute(buf, cfg); err != nil {
			t.Fatal(err)
		}
		out := buf.Bytes()
		marker := []byte(`location "/_external_auth/authsvc"`)
		idx := bytes.Index(out, marker)
		if idx < 0 {
			t.Fatalf("marker %q missing from rendered template", marker)
		}
		end := idx + 400
		if end > len(out) {
			end = len(out)
		}
		if !bytes.Contains(out[idx:end], []byte("app_protect_enable off;")) {
			t.Errorf("missing app_protect_enable off; inside external auth location\nrendered slice:\n%s", out[idx:end])
		}
		snaps.MatchSnapshot(t, buf.String())
	})

	t.Run("module loaded disables WAF on OIDC native proxy location", func(t *testing.T) {
		t.Parallel()
		tmpl := newNGINXPlusIngressTmpl(t)
		buf := &bytes.Buffer{}
		cfg := baseCfg
		cfg.AppProtectLoadModule = true
		cfg.OIDCProviders = []version2.OIDCProvider{{
			Name:            "default_oidc",
			Issuer:          "https://idp.example.com",
			ClientID:        "nic",
			ClientSecret:    "secret",
			ProxyLocation:   "/_oidc_idp_default_oidc",
			ProxyBufferSize: "32k",
		}}
		if err := tmpl.Execute(buf, cfg); err != nil {
			t.Fatal(err)
		}
		out := buf.Bytes()
		idx := bytes.Index(out, []byte("location = /_oidc_idp_default_oidc"))
		if idx < 0 {
			t.Fatalf("OIDC native proxy location missing:\n%s", out)
		}
		body := out[idx:]
		if end := bytes.Index(body, []byte("}")); end >= 0 {
			body = body[:end]
		}
		if !bytes.Contains(body, []byte("app_protect_enable off;")) {
			t.Errorf("missing app_protect_enable off; inside OIDC native proxy location:\n%s", body)
		}
	})

	t.Run("internal location without DisableWAF keeps WAF", func(t *testing.T) {
		t.Parallel()
		tmpl := newNGINXPlusIngressTmpl(t)
		buf := &bytes.Buffer{}
		cfg := baseCfg
		cfg.AppProtectLoadModule = true
		cfg.Servers = []Server{baseCfg.Servers[0]}
		cfg.Servers[0].Locations = []Location{{Path: "/_internal", Internal: true, ServiceName: "svc", Upstream: Upstream{Name: "test-upstream"}}}
		if err := tmpl.Execute(buf, cfg); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(buf.Bytes(), []byte("app_protect_enable off;")) {
			t.Errorf("app_protect_enable off; must only be emitted for DisableWAF locations:\n%s", buf.String())
		}
	})
}

func TestExecuteTemplate_ForIngressForNGINX(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressWithKubernetesExactPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		newTmpl      func(t *testing.T) *template.Template
		annotations  map[string]string
		wantLocation string
		wantRewrite  string
	}{
		{
			name:         "nginx exact",
			newTmpl:      newNGINXIngressTmpl,
			wantLocation: `location = "/coffee" {`,
			wantRewrite:  `rewrite "/coffee" /new break;`,
		},
		{
			name:         "nginx-plus exact",
			newTmpl:      newNGINXPlusIngressTmpl,
			wantLocation: `location = "/coffee" {`,
			wantRewrite:  `rewrite "/coffee" /new break;`,
		},
		{
			name:         "nginx case insensitive regex",
			newTmpl:      newNGINXIngressTmpl,
			annotations:  map[string]string{"nginx.org/path-regex": "case_insensitive"},
			wantLocation: `location ~* "^/coffee" {`,
			wantRewrite:  `rewrite "(?i)^/coffee" /new break;`,
		},
		{
			name:         "nginx-plus case insensitive regex",
			newTmpl:      newNGINXPlusIngressTmpl,
			annotations:  map[string]string{"nginx.org/path-regex": "case_insensitive"},
			wantLocation: `location ~* "^/coffee" {`,
			wantRewrite:  `rewrite "(?i)^/coffee" /new break;`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{{
					Name:       "cafe.example.com",
					StatusZone: "cafe.example.com",
					Locations: []Location{{
						Path:          "= /coffee",
						Upstream:      testUpstream,
						ProxyPass:     "http://test",
						RewriteTarget: "/new",
					}},
				}},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default", Annotations: test.annotations},
			}

			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(buf.String(), test.wantLocation) {
				t.Errorf("want %q in generated config", test.wantLocation)
			}
			if !strings.Contains(buf.String(), test.wantRewrite) {
				t.Errorf("want %q in generated config", test.wantRewrite)
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressWithEmptyHostForNGINX(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgEmptyHost)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"server_name _;",
		"set $resource_type \"ingress\";",
		"set $resource_name \"cafe-ingress\";",
		"ssl_reject_handshake on;",
		"set $redirect 0;",
		`if ($request_uri = "/nginx-health") {`,
		"if ($redirect = 1) {",
		"return 301 https://$host:443$request_uri;",
		`location = "/nginx-health"`,
		"access_log off;",
		`location "/tea"`,
		"location / {",
		"return 404;",
	}

	rendered := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(rendered, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressWithEmptyHostForNGINXPlus(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgEmptyHost)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"server_name _;",
		`status_zone "_";`,
		"set $resource_type \"ingress\";",
		"set $redirect 0;",
		`if ($request_uri = "/nginx-health") {`,
		"if ($redirect = 1) {",
		"return 301 https://$host:443$request_uri;",
		`location = "/nginx-health"`,
		"access_log off;",
		`location "/tea"`,
		"location / {",
		"return 404;",
	}

	rendered := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(rendered, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForNGINXPlusQuotesCustomServerTokens(t *testing.T) {
	t.Parallel()

	cfg := ingressCfgEmptyHost
	cfg.Servers = append([]Server(nil), cfg.Servers...)
	cfg.Servers[0].ServerTokens = `NGINX \"Plus\"`
	buf := &bytes.Buffer{}
	if err := newNGINXPlusIngressTmpl(t).Execute(buf, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `server_tokens "NGINX \"Plus\"";`) {
		t.Errorf("custom server token was not escaped exactly once:\n%s", buf.String())
	}
}

func TestExecuteTemplate_ForIngressWithEmptyHostWithRootLocation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgEmptyHostWithRootLocation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "listen 80 default_server;") {
		t.Error("want default_server on listen")
	}
	if !strings.Contains(rendered, "server_name _;") {
		t.Error("want server_name _")
	}
	if !strings.Contains(rendered, `location "/" {`) {
		t.Error("want location / from user ingress")
	}
	// Fallback return should NOT render because a user-defined root location already exists.
	if strings.Contains(rendered, "return 404;") {
		t.Error("unwant return 404; - existing root location should suppress fallback")
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressWithEmptyHostForNGINXPlus(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgEmptyHostMasterMinion)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"server_name _;",
		`location "/coffee" {`,
		`location "/tea" {`,
		"return 404;",
	}

	rendered := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(rendered, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressWithCORS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{
			name:    "nginx",
			newTmpl: newNGINXIngressTmpl,
		},
		{
			name:    "nginx-plus",
			newTmpl: newNGINXPlusIngressTmpl,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}

			err := tmpl.Execute(buf, ingressCfgWithCORS)
			if err != nil {
				t.Fatal(err)
			}

			cfg := buf.String()
			// Validate both map rendering and preflight rendering in one compact assertion set.
			wantedStrings := []string{
				"map $http_origin $cors_origin_default_cafe_ingress_ing_default_cors_policy {",
				`add_header Access-Control-Allow-Origin "$cors_origin_default_cafe_ingress_ing_default_cors_policy" always;`,
				"if ($request_method = 'OPTIONS') {",
				"add_header Content-Length 0;",
				"return 204;",
			}

			for _, want := range wantedStrings {
				if !strings.Contains(cfg, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			snaps.MatchSnapshot(t, cfg)
		})
	}
}

func TestExecuteTemplate_ForIngressWithHeadersOnlyNoCORS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{
			name:    "nginx",
			newTmpl: newNGINXIngressTmpl,
		},
		{
			name:    "nginx-plus",
			newTmpl: newNGINXPlusIngressTmpl,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}

			err := tmpl.Execute(buf, ingressCfgWithHeadersOnlyNoCORS)
			if err != nil {
				t.Fatal(err)
			}

			cfg := buf.String()
			if !strings.Contains(cfg, `add_header X-Test-Header "enabled" always;`) {
				t.Errorf("want %q in generated config", `add_header X-Test-Header "enabled" always;`)
			}
			// CORSEnabled=false must not emit the OPTIONS preflight block.
			if strings.Contains(cfg, "if ($request_method = 'OPTIONS') {") {
				t.Errorf("did not expect CORS preflight block when CORSEnabled is false")
			}

			snaps.MatchSnapshot(t, cfg)
		})
	}
}

// TestExecuteMainTemplateWithAddHeaders verifies that MainConfig.AddHeaders emits
// add_header directives inside the http {} block for both OSS and Plus templates.
// This covers the ConfigMap "add-header" path: ConfigMap → MainAddHeaders →
// MainConfig.AddHeaders → http {} block (global, applies to every server via NGINX
// inheritance).
func TestExecuteMainTemplateWithAddHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXMainTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusMainTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := mainCfg
			// Attach headers sourced from ConfigMap "add-header". In production these
			// flow via ConfigParams.MainAddHeaders → MainConfig.AddHeaders.
			cfg.AddHeaders = []version2.AddHeader{
				{Header: version2.Header{Name: "X-Frame-Options", Value: "DENY"}, Always: true},
				{Header: version2.Header{Name: "X-Content-Type-Options", Value: "nosniff"}, Always: false},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()

			// Both directives must appear at http level. The server template format
			// uses `{{if $h.Always}} always{{end}};` (no trailing space before ;).
			if !strings.Contains(out, `add_header X-Frame-Options "DENY" always;`) {
				t.Errorf("want http-level add_header X-Frame-Options in output")
			}
			if !strings.Contains(out, `add_header X-Content-Type-Options "nosniff";`) {
				t.Errorf("want http-level add_header X-Content-Type-Options in output")
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForIngressWithServerLevelAddHeaders verifies that
// Server.AddHeaders produces add_header directives in the server {} block for
// both OSS and Plus templates (regular Ingress, annotation/ConfigMap path).
func TestExecuteTemplate_ForIngressWithServerLevelAddHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "test.example.com",
						ServerTokens: "off",
						StatusZone:   "test.example.com",
						// AddHeaders is populated by parseAnnotations / configmap path.
						// It lands in the server {} block; all locations inherit it unless
						// they define their own add_header (NGINX inheritance rule).
						AddHeaders: []version2.AddHeader{
							{Header: version2.Header{Name: "X-Frame-Options", Value: "DENY"}, Always: true},
							{Header: version2.Header{Name: "X-Content-Type-Options", Value: "nosniff"}, Always: false},
						},
						Locations: []Location{
							{
								Path:      "/tea",
								Upstream:  testUpstream,
								ProxyPass: "http://test",
							},
						},
					},
				},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()

			// Both headers must appear at server level.
			if !strings.Contains(out, `add_header X-Frame-Options "DENY" always;`) {
				t.Errorf("want server-level add_header X-Frame-Options in output")
			}
			if !strings.Contains(out, `add_header X-Content-Type-Options "nosniff";`) {
				t.Errorf("want server-level add_header X-Content-Type-Options in output")
			}
			// No location-level add_header block should be emitted (no CORSEnabled,
			// no Location.AddHeaders).
			if strings.Contains(out, "if ($request_method = 'OPTIONS')") {
				t.Errorf("did not expect CORS OPTIONS block in output")
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForIngressWithCustomHTTPErrors verifies that the
// nginx.org/custom-http-errors annotation on a standard Ingress renders at
// server context (proxy_intercept_errors + error_page inside the server {}
// block, applying to all locations via NGINX inheritance) and that the
// shared @custom_default_backend named location is emitted once per server.
func TestExecuteTemplate_ForIngressWithCustomHTTPErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{{
					Name:                   "cafe.example.com",
					ServerTokens:           "off",
					StatusZone:             "cafe.example.com",
					CustomHTTPErrorCodes:   []int{404, 500, 502},
					CustomHTTPErrorBackend: "default-cafe-ingress--error-pages-svc-80",
					Locations: []Location{{
						Path:      "/coffee",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					}},
				}},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			out := buf.String()

			if !strings.Contains(out, "proxy_intercept_errors on;") {
				t.Errorf("want 'proxy_intercept_errors on;' in output")
			}
			if !strings.Contains(out, "error_page 404 500 502 @custom_default_backend;") {
				t.Errorf("want combined error_page directive in output")
			}
			if !strings.Contains(out, "location @custom_default_backend {") {
				t.Errorf("want @custom_default_backend named location in output")
			}
			if !strings.Contains(out, "proxy_pass http://default-cafe-ingress--error-pages-svc-80;") {
				t.Errorf("want handler proxy_pass to default-backend upstream in output")
			}
			if !strings.Contains(out, "proxy_intercept_errors off;") {
				t.Errorf("want handler-location 'proxy_intercept_errors off;' to prevent recursion")
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForIngressWithCustomHTTPErrors_NoHandler verifies that
// when the annotation is present but the server has no @custom_default_backend
// (e.g. the Ingress has no spec.defaultBackend), server-level
// proxy_intercept_errors on; is still emitted (NGINX serves its built-in
// error pages for the codes) but no error_page directive and no handler
// location are emitted.
func TestExecuteTemplate_ForIngressWithCustomHTTPErrors_NoHandler(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{{
					Name:                 "cafe.example.com",
					ServerTokens:         "off",
					StatusZone:           "cafe.example.com",
					CustomHTTPErrorCodes: []int{404, 500},
					// CustomHTTPErrorBackend intentionally empty — no default backend, so
					// the handler location and server-level error_page must not render.
					Locations: []Location{{
						Path:      "/coffee",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					}},
				}},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			out := buf.String()

			if !strings.Contains(out, "proxy_intercept_errors on;") {
				t.Errorf("want 'proxy_intercept_errors on;' in output")
			}
			if strings.Contains(out, "@custom_default_backend") {
				t.Errorf("did not expect @custom_default_backend reference when no handler is configured")
			}
			if strings.Contains(out, "@custom_default_backend;") {
				t.Errorf("did not expect error_page routed to handler when no handler is configured")
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForMergeableIngressWithCustomHTTPErrors_MinionOverride
// verifies the mergeable model: master sets server-level codes; a minion
// location sets its own codes and NGINX's error_page inheritance rule
// replaces (not merges) the server-level directive for that specific
// location. The shared @custom_default_backend handler is emitted once.
func TestExecuteTemplate_ForMergeableIngressWithCustomHTTPErrors_MinionOverride(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{{
					Name:                   "cafe.example.com",
					ServerTokens:           "off",
					StatusZone:             "cafe.example.com",
					CustomHTTPErrorCodes:   []int{404},
					CustomHTTPErrorBackend: "default-cafe-ingress--error-pages-svc-80",
					Locations: []Location{
						{
							Path:      "/coffee",
							Upstream:  testUpstream,
							ProxyPass: "http://test",
							// Minion inherits server-level 404 via NGINX inheritance —
							// no location-level codes needed.
						},
						{
							Path:                 "/tea",
							Upstream:             testUpstream,
							ProxyPass:            "http://test",
							CustomHTTPErrorCodes: []int{502, 503},
							// Minion overrides: this location's error_page block replaces
							// the server's 404 with 502 503.
						},
					},
				}},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			out := buf.String()

			// Server-level directive with master's codes.
			if !strings.Contains(out, "error_page 404 @custom_default_backend;") {
				t.Errorf("want server-level error_page 404 @custom_default_backend in output")
			}
			// Minion-level override with its own codes.
			if !strings.Contains(out, "error_page 502 503 @custom_default_backend;") {
				t.Errorf("want minion-level error_page 502 503 @custom_default_backend in output")
			}
			// Handler location appears exactly once.
			if got := strings.Count(out, "location @custom_default_backend {"); got != 1 {
				t.Errorf("want @custom_default_backend location emitted once, got %d", got)
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForIngressWithCustomHTTPErrors_SkipDefaultBackendLocation
// verifies that the synthesized default-backend location emits
// proxy_intercept_errors off; to break the intercept loop that would
// otherwise send its own responses back through @custom_default_backend.
func TestExecuteTemplate_ForIngressWithCustomHTTPErrors_SkipDefaultBackendLocation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{{
					Name:                   "cafe.example.com",
					ServerTokens:           "off",
					StatusZone:             "cafe.example.com",
					CustomHTTPErrorCodes:   []int{404},
					CustomHTTPErrorBackend: "default-cafe-ingress--error-pages-svc-80",
					Locations: []Location{{
						Path:                 "/",
						Upstream:             testUpstream,
						ProxyPass:            "http://test",
						SkipCustomHTTPErrors: true,
					}},
				}},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			out := buf.String()

			if !strings.Contains(out, "proxy_intercept_errors off;") {
				t.Errorf("want 'proxy_intercept_errors off;' inside the synthesized location")
			}
			// The location block must not carry an error_page to @custom_default_backend
			// (that would keep the loop alive despite intercept being off).
			if strings.Contains(out, "\t\terror_page 404 = @custom_default_backend;") {
				t.Errorf("did not expect location-level error_page inside the skipped location")
			}
		})
	}
}

// TestExecuteTemplate_ForIngressWithoutCustomHTTPErrors verifies that when the
// annotation is absent, neither proxy_intercept_errors nor the handler
// location are emitted.
func TestExecuteTemplate_ForIngressWithoutCustomHTTPErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{{
					Name:         "cafe.example.com",
					ServerTokens: "off",
					StatusZone:   "cafe.example.com",
					Locations: []Location{{
						Path:      "/coffee",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					}},
				}},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			out := buf.String()

			if strings.Contains(out, "proxy_intercept_errors") {
				t.Errorf("did not expect proxy_intercept_errors when annotation is absent")
			}
			if strings.Contains(out, "@custom_default_backend") {
				t.Errorf("did not expect @custom_default_backend when annotation is absent")
			}
		})
	}
}

// TestExecuteTemplate_ForMergeableIngressWithMasterOnlyAddHeaderAnnotation verifies
// that a master-only nginx.org/add-header annotation emits add_header in the server {}
// block only. Minion locations carry no location-level add_header for this case;
// NGINX inheritance applies them naturally (add-header-inherit will extend this).
func TestExecuteTemplate_ForMergeableIngressWithMasterOnlyAddHeaderAnnotation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			masterAnnotations := map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/add-header":             "X-Master:master-val:always",
			}
			coffeeAnnotations := map[string]string{"nginx.org/mergeable-ingress-type": "minion"}
			teaAnnotations := map[string]string{"nginx.org/mergeable-ingress-type": "minion"}

			cfg := createAddHeaderIngressConfig(masterAnnotations, coffeeAnnotations, teaAnnotations)

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()

			// Master header must appear exactly once — in the server block.
			// It must NOT be duplicated inside location blocks (no Go-level injection).
			if count := strings.Count(out, `add_header X-Master "master-val" always;`); count != 1 {
				t.Errorf("want exactly 1 occurrence of master header (server block only), got %d", count)
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForMergeableIngressWithMinionOnlyAddHeaderAnnotation verifies
// that a minion-only nginx.org/add-header annotation emits add_header only inside
// that minion's location block. The other minion location and the server block are
// unaffected (no server-level add_header, no cross-minion injection).
func TestExecuteTemplate_ForMergeableIngressWithMinionOnlyAddHeaderAnnotation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			masterAnnotations := map[string]string{"nginx.org/mergeable-ingress-type": "master"}
			coffeeAnnotations := map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/add-header":             "X-Coffee:espresso",
			}
			teaAnnotations := map[string]string{"nginx.org/mergeable-ingress-type": "minion"}

			cfg := createAddHeaderIngressConfig(masterAnnotations, coffeeAnnotations, teaAnnotations)

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()

			// The location template emits a trailing space before ";" when Always=false:
			//   add_header {{ $h.Name }} {{ printf "%q" $h.Value }} {{ if $h.Always }}always{{ end }};
			// Non-always headers render as `add_header X-Foo "bar" ;`.

			// X-Coffee must appear exactly once — in the coffee location only.
			// Tea location has no add-header; no server-level header is injected.
			if count := strings.Count(out, `add_header X-Coffee "espresso" ;`); count != 1 {
				t.Errorf("want exactly 1 occurrence of X-Coffee header (coffee location only), got %d", count)
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// TestExecuteTemplate_ForMergeableIngressWithMasterAndMinionAddHeaderAnnotation verifies
// strict context separation when both master and minion carry nginx.org/add-header:
//   - master headers → server {} block only (no injection into location blocks)
//   - minion headers → that minion's location {} block only (no master mixing)
//
// A header name shared between master and minion does NOT produce a conflict in the
// rendered config: the two scopes are independent. add-header-inherit will later
// provide an explicit opt-in for minion locations to also receive server-level headers.
func TestExecuteTemplate_ForMergeableIngressWithMasterAndMinionAddHeaderAnnotation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Master sets X-Shared and X-Master-Only in the server block.
			// Coffee minion sets X-Shared (same name as master) and X-Coffee-Only in its location.
			// Tea minion has no add-header; its location carries no add_header directives.
			masterAnnotations := map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/add-header":             "X-Shared:master-val,X-Master-Only:monly",
			}
			coffeeAnnotations := map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/add-header":             "X-Shared:coffee-val,X-Coffee-Only:conly",
			}
			teaAnnotations := map[string]string{"nginx.org/mergeable-ingress-type": "minion"}

			cfg := createAddHeaderIngressConfig(masterAnnotations, coffeeAnnotations, teaAnnotations)

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()

			// Non-always headers render with a trailing space: `add_header X-Foo "bar" ;`.

			// Server-level template: `{{$h.Name}} {{ printf "%q" $h.Value }}{{if $h.Always}} always{{end}};`
			// No space before ";" when Always=false → `add_header X-Foo "bar";`
			// Location-level template: `{{ printf "%q" $h.Value }} {{ if $h.Always }}always{{ end }};`
			// Space before ";" when Always=false → `add_header X-Foo "bar" ;`

			// Server block: master headers present (both), server-level format (no trailing space).
			wantServer := []string{
				`add_header X-Shared "master-val";`,
				`add_header X-Master-Only "monly";`,
			}
			for _, want := range wantServer {
				if !strings.Contains(out, want) {
					t.Errorf("want %q in server block", want)
				}
			}

			// Coffee location: only the coffee minion's own headers; no master injection.
			// Location-level format has trailing space before ";".
			if count := strings.Count(out, `add_header X-Shared "coffee-val" ;`); count != 1 {
				t.Errorf("want X-Shared coffee-val exactly once (coffee location), got %d", count)
			}
			if count := strings.Count(out, `add_header X-Coffee-Only "conly" ;`); count != 1 {
				t.Errorf("want X-Coffee-Only exactly once (coffee location), got %d", count)
			}
			// X-Master-Only appears exactly once in the server block (no ";" space variant).
			// If it appeared as `add_header X-Master-Only "monly" ;` (space), a location was injected.
			if count := strings.Count(out, `add_header X-Master-Only "monly";`); count != 1 {
				t.Errorf("want X-Master-Only exactly once (server block only, no location injection), got %d", count)
			}
			if strings.Contains(out, `add_header X-Master-Only "monly" ;`) {
				t.Errorf("X-Master-Only must not appear at location level (server block only)")
			}

			// Tea location: no location-level add_header at all (no minion annotation,
			// no master injection). Tea inherits server-level headers via NGINX.
			// X-Shared at server level: exactly one occurrence in server format (no trailing space).
			if count := strings.Count(out, `add_header X-Shared "master-val";`); count != 1 {
				t.Errorf("want X-Shared master-val exactly once (server block), got %d", count)
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

// createAddHeaderIngressConfig builds a mergeable-Ingress config that mirrors
// the strict context separation enforced by ingress.go at runtime:
//
//	master annotation  → Server.AddHeaders (server {} block only)
//	minion annotation  → Location.AddHeaders (location {} block only, no master mixing)
//
// There is no merging between master and minion. Minion locations that carry
// their own add_header will not inherit server-level master headers via NGINX;
// that behavior is addressed by add-header-inherit.
func createAddHeaderIngressConfig(masterAnnotations, coffeeAnnotations, teaAnnotations map[string]string) IngressNginxConfig {
	masterAH := masterAnnotations["nginx.org/add-header"]
	coffeeAH := coffeeAnnotations["nginx.org/add-header"]
	teaAH := teaAnnotations["nginx.org/add-header"]

	return IngressNginxConfig{
		Servers: []Server{
			{
				Name: "cafe.example.com",
				// Master annotation goes to the server block only.
				AddHeaders: ParseAddHeaders(masterAH),
				Locations: []Location{
					{
						MinionIngress: &Ingress{
							Name:        "cafe-ingress-coffee-minion",
							Namespace:   "default",
							Annotations: coffeeAnnotations,
						},
						// Minion annotation goes to the location block only.
						// No master headers are injected here.
						AddHeaders: ParseAddHeaders(coffeeAH),
						ProxyPass:  "http://test",
					},
					{
						MinionIngress: &Ingress{
							Name:        "cafe-ingress-tea-minion",
							Namespace:   "default",
							Annotations: teaAnnotations,
						},
						AddHeaders: ParseAddHeaders(teaAH),
						ProxyPass:  "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:        "cafe-ingress-master",
			Namespace:   "default",
			Annotations: masterAnnotations,
		},
	}
}

func TestExecuteTemplate_ForIngressForNGINXWithACPolicyAllow(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPolicyAnnotationForAccessControlAllow)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	wantedStrings := []string{
		"allow 10.0.0.0/8;",
		"deny all;",
	}

	for _, want := range wantedStrings {
		if !strings.Contains(bufString, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXWithACPolicyDeny(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPolicyAnnotationForAccessControlDeny)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	wantedStrings := []string{
		"deny 10.0.0.0/8;",
		"allow all;",
	}

	for _, want := range wantedStrings {
		if !strings.Contains(bufString, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithACPolicyAllow(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPolicyAnnotationForAccessControlAllow)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	wantedStrings := []string{
		"allow 10.0.0.0/8;",
		"deny all;",
	}

	for _, want := range wantedStrings {
		if !strings.Contains(bufString, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithACPolicyDeny(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPolicyAnnotationForAccessControlDeny)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	wantedStrings := []string{
		"deny 10.0.0.0/8;",
		"allow all;",
	}

	for _, want := range wantedStrings {
		if !strings.Contains(bufString, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXWithIngressMTLSPolicy(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPolicyAnnotationForIngressMTLS)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	wantedStrings := []string{
		"ssl_client_certificate /etc/nginx/secrets/default-ingress-mtls-ca-secret;",
		"ssl_verify_client on;",
		"ssl_verify_depth 2;",
	}

	for _, want := range wantedStrings {
		if !strings.Contains(bufString, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithIngressMTLSPolicy(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPolicyAnnotationForIngressMTLS)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	wantedStrings := []string{
		"ssl_client_certificate /etc/nginx/secrets/default-ingress-mtls-ca-secret;",
		"ssl_verify_client on;",
		"ssl_verify_depth 2;",
	}

	for _, want := range wantedStrings {
		if !strings.Contains(bufString, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXWithHTTPRedirectCode(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithHTTPRedirectCode)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyRedirectOff(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectOff)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect off;") {
		t.Errorf("want %q in generated config", "proxy_redirect off;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithProxyRedirectOff(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectOff)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect off;") {
		t.Errorf("want %q in generated config", "proxy_redirect off;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyRedirectPair(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectPair)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;") {
		t.Errorf("want %q in generated config", "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithProxyRedirectPair(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectPair)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;") {
		t.Errorf("want %q in generated config", "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyRedirectDefault(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectDefault)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if strings.Contains(rendered, "proxy_redirect default;") {
		t.Errorf("do not want %q in generated config", "proxy_redirect default;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithProxyRedirectDefault(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectDefault)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if strings.Contains(rendered, "proxy_redirect default;") {
		t.Errorf("do not want %q in generated config", "proxy_redirect default;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyRedirectMinionOff(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectMinionOff)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	// directive must appear inside the location block, not in the server block
	if !strings.Contains(rendered, "proxy_redirect off;") {
		t.Errorf("want %q in generated config", "proxy_redirect off;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithProxyRedirectMinionOff(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectMinionOff)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect off;") {
		t.Errorf("want %q in generated config", "proxy_redirect off;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyRedirectMinionPair(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectMinionPair)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;") {
		t.Errorf("want %q in generated config", "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithProxyRedirectMinionPair(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithProxyRedirectMinionPair)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()
	if !strings.Contains(rendered, "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;") {
		t.Errorf("want %q in generated config", "proxy_redirect http://cafe.example.com/v1/ http://cafe.example.com/coffee/;")
	}
	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForIngressForNGINXWithServiceBeforeRedirect(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}
	setServiceString := "set $service \"-\";"
	returnRegex := `return \d{3} .+;`

	err := tmpl.Execute(buf, ingressCfg)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()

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

	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithServiceBeforeRedirect(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}
	setServiceString := "set $service \"-\";"
	returnRegex := `return \d{3} .+;`

	err := tmpl.Execute(buf, ingressCfg)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()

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

	snaps.MatchSnapshot(t, buf.String())
	t.Log(buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRegexAnnotationCaseSensitiveModifier(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithRegExAnnotationCaseSensitive)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantLocation := "~ \"^/tea/[A-Z0-9]{3}\""
	if !strings.Contains(buf.String(), wantLocation) {
		t.Errorf("want %q in generated config", wantLocation)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRegexAnnotationCaseInsensitiveModifier(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithRegExAnnotationCaseInsensitive)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantLocation := "~* \"^/tea/[A-Z0-9]{3}\""
	if !strings.Contains(buf.String(), wantLocation) {
		t.Errorf("want %q in generated config", wantLocation)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRegexAnnotationExactMatchModifier(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithRegExAnnotationExactMatch)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantLocation := "= \"/tea\""
	if !strings.Contains(buf.String(), wantLocation) {
		t.Errorf("want %q in generated config", wantLocation)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRegexAnnotationEmpty(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithRegExAnnotationEmptyString)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantLocation := "/tea"
	if !strings.Contains(buf.String(), wantLocation) {
		t.Errorf("want %q in generated config", wantLocation)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressForNGINXPlus(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlus)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	want := `location "/coffee" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	want = `location "/tea" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressForNGINXPlusWithMasterPathRegex(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusMasterMinions)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	want := `location "/coffee" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	want = `location "/tea" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressWithOneMinionWithPathRegexAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusMinionWithPathRegexAnnotation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	// Observe location /coffee updated with regex
	want := "location ~* \"^/coffee\" {"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	// Observe location /tea not updated with regex
	want = `location "/tea" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressWithClientBodyBufferSize(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithClientBodyBufferSize)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	want := "client_body_buffer_size 16k;"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressWithSecondMinionWithPathRegexAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusSecondMinionWithPathRegexAnnotation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	// Observe location /coffee not updated
	want := `location "/coffee" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	// Observe location /tea updated with regex
	want = "location ~ \"^/tea\" {"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressForNGINXPlusWithPathRegexAnnotationOnMaster(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusMasterWithPathRegexAnnotation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	want := `location "/coffee" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	want = `location "/tea" {`
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressForNGINXPlusWithPathRegexAnnotationOnMasterAndMinions(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusMasterAndAllMinionsWithPathRegexAnnotation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	want := "location ~* \"^/coffee\""
	if !strings.Contains(buf.String(), want) {
		t.Errorf("did not get %q in generated config", want)
	}
	want = "location ~* \"^/tea\""
	if !strings.Contains(buf.String(), want) {
		t.Errorf("did not get %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressForNGINXPlusWithPathRegexAnnotationOnMinionsNotOnMaster(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusMasterWithoutPathRegexMinionsWithPathRegexAnnotation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	want := "location ~* \"^/coffee\" {"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	want = "location ~ \"^/tea\" {"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("want %q in generated config", want)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithCustomTLSPassthroughPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgCustomTLSPassthroughPort)
	t.Log(buf.String())
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 8443;",
		"listen [::]:8443;",
		"proxy_pass $dest_internal_passthrough",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusWithCustomTLSPassthroughPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgCustomTLSPassthroughPort)
	t.Log(buf.String())
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 8443;",
		"listen [::]:8443;",
		"proxy_pass $dest_internal_passthrough",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithoutCustomTLSPassthroughPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgDefaultTLSPassthroughPort)
	t.Log(buf.String())
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 443;",
		"listen [::]:443;",
		"proxy_pass $dest_internal_passthrough",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusWithoutCustomTLSPassthroughPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgDefaultTLSPassthroughPort)
	t.Log(buf.String())
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 443;",
		"listen [::]:443;",
		"proxy_pass $dest_internal_passthrough",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXTLSPassthroughDisabled(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithoutTLSPassthrough)
	t.Log(buf.String())
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	unwantDirectives := []string{
		"listen 8443;",
		"listen [::]:8443;",
		"proxy_pass $dest_internal_passthrough",
	}

	mainConf := buf.String()
	for _, want := range unwantDirectives {
		if strings.Contains(mainConf, want) {
			t.Errorf("unwant %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusTLSPassthroughPortDisabled(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithoutTLSPassthrough)
	t.Log(buf.String())
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	unwantDirectives := []string{
		"listen 443;",
		"listen [::]:443;",
		"proxy_pass $dest_internal_passthrough",
	}

	mainConf := buf.String()
	for _, want := range unwantDirectives {
		if strings.Contains(mainConf, want) {
			t.Errorf("unwant %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithOIDCNative(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	providerName := "oidc_default_oidc_native_policy_default_cafe_ingress"

	ingressCfg := IngressNginxConfig{
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
		KeyValZones: []version2.KeyValZone{
			{
				Name: "oidc_sessions_" + providerName,
				Size: "10m",
			},
		},
		OIDCProviders: []version2.OIDCProvider{
			{
				Name:            providerName,
				PolicyKey:       "default/oidc-native-policy",
				Issuer:          "https://keycloak.example.com/realms/master",
				ClientID:        "client-id",
				RedirectURI:     "/oidc_callback_" + providerName,
				CookieName:      "NGX_OIDC_" + providerName,
				SessionStore:    "oidc_sessions_" + providerName,
				SSLVerify:       true,
				SSLName:         "keycloak.example.com",
				SSLVerifyDepth:  1,
				ProxyLocation:   "/_oidc_idp_" + providerName,
				ProxyBufferSize: "32k",
				PostLogoutLocation: &version2.AuthOIDCReturnLocation{
					Path:        "/_logout",
					DefaultType: "text/plain",
					Return: version2.Return{
						Code: 200,
						Text: "You have been logged out.",
					},
				},
			},
		},
		Servers: []Server{
			{
				Name:             "cafe.example.com",
				OIDCProviderName: providerName,
				Locations: []Location{
					{
						Path:             "/tea",
						OIDCProviderName: providerName,
					},
				},
			},
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	if err != nil {
		t.Fatal(err)
	}

	rendered := buf.String()

	expectedDirectives := []string{
		"keyval_zone zone=oidc_sessions_" + providerName + ":10m;",
		"oidc_provider " + providerName + " {",
		"auth_oidc " + providerName + ";",
		"location = /oidc_callback_" + providerName + " {",
		"location = /_logout {",
		"location = /_oidc_idp_" + providerName + " {",
	}

	for _, directive := range expectedDirectives {
		if !strings.Contains(rendered, directive) {
			t.Errorf("want %q in generated config", directive)
		}
	}

	snaps.MatchSnapshot(t, rendered)
}

func TestExecuteTemplate_ForDefaultServerForNGINXWithCustomDefaultHTTPAndHTTPSListenerPorts(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerCustomHTTPAndHTTPSListenerPorts)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 8083 default_server;",
		"listen [::]:8083 default_server;",
		"listen 8443 ssl default_server;",
		"listen [::]:8443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXPlusWithCustomDefaultHTTPAndHTTPSListenerPorts(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerCustomHTTPAndHTTPSListenerPorts)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 8083 default_server;",
		"listen [::]:8083 default_server;",
		"listen 8443 ssl default_server;",
		"listen [::]:8443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXWithoutCustomDefaultHTTPAndHTTPSListenerPorts(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServer)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"listen [::]:80 default_server;",
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXPlusWithoutCustomDefaultHTTPAndHTTPSListenerPorts(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServer)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"listen [::]:80 default_server;",
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	if strings.Contains(mainConf, "status_zone") {
		t.Errorf("status_zone directive should not be present in default server config, got: %s", mainConf)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXWithCustomDefaultHTTPListenerPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerCustomHTTPListenerPort)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 8083 default_server;",
		"listen [::]:8083 default_server;",
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXWithCustomDefaultHTTPSListenerPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerCustomHTTPSListenerPort)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"listen [::]:80 default_server;",
		"listen 8443 ssl default_server;",
		"listen [::]:8443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXPlusWithCustomDefaultHTTPListenerPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerCustomHTTPListenerPort)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 8083 default_server;",
		"listen [::]:8083 default_server;",
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXPlusWithCustomDefaultHTTPSListenerPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerCustomHTTPSListenerPort)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 80 default_server;",
		"listen [::]:80 default_server;",
		"listen 8443 ssl default_server;",
		"listen [::]:8443 ssl default_server;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusWithOIDCTimeoutDefault(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithOIDCTimeoutDefault)
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	mainConf := buf.String()
	t.Log(mainConf)

	expectedDirectives := []string{
		"keyval_zone zone=oidc_pkce:128K timeout=90s sync;",
		"keyval_zone zone=oidc_id_tokens:1M timeout=1h sync;",
		"keyval_zone zone=oidc_access_tokens:1M timeout=1h sync;",
		"keyval_zone zone=refresh_tokens:1M timeout=8h sync;",
		"keyval_zone zone=oidc_sids:1M timeout=8h sync;",
		"include oidc/oidc_common.conf;",
	}

	for _, directive := range expectedDirectives {
		if !strings.Contains(mainConf, directive) {
			t.Errorf("oidc timeout directive not found: %s", directive)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusWithOIDCTimeoutCustom(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithOIDCTimeoutCustom)
	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	mainConf := buf.String()
	t.Log(mainConf)

	expectedDirectives := []string{
		"keyval_zone zone=oidc_pkce:512K timeout=2m sync;",
		"keyval_zone zone=oidc_id_tokens:2M timeout=2h sync;",
		"keyval_zone zone=oidc_access_tokens:3M timeout=30m sync;",
		"keyval_zone zone=refresh_tokens:4M timeout=1h sync;",
		"keyval_zone zone=oidc_sids:5M timeout=120s sync;",
		"include oidc/oidc_common.conf;",
	}

	for _, directive := range expectedDirectives {
		if !strings.Contains(mainConf, directive) {
			t.Errorf("oidc timeout directive not found: %s", directive)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXWithHTTP2On(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerHTTP2On)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
		"http2 on;",
	}

	unwantDirectives := []string{
		"listen 443 ssl default_server http2;",
		"listen [::]:443 ssl default_server http2;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXPlusWithHTTP2On(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServerHTTP2On)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
		"http2 on;",
	}

	unwantDirectives := []string{
		"listen 443 ssl default_server http2;",
		"listen [::]:443 ssl default_server http2;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXWithHTTP2Off(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServer)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
	}

	unwantDirectives := []string{
		"http2 on;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForDefaultServerForNGINXPlusWithHTTP2Off(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgDefaultServer)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
	}

	unwantDirectives := []string{
		"http2 on;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithZoneSyncEnabledDefaultPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithZoneSyncEnabledDefaultPort)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"zone_sync;",
		"zone_sync_server nginx-ingress-headless.nginx-ingress.svc.cluster.local:12345 resolve;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithZoneSyncEnabledCustomPort(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithZoneSyncEnabledCustomPort)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"zone_sync;",
		"zone_sync_server nginx-ingress-headless.nginx-ingress.svc.cluster.local:1337 resolve;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithZoneSyncEnabledCustomResolverAddress(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithZoneSyncEnabledCustomResolverAddress)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"resolver example.com",
		"zone_sync;",
		"zone_sync_server nginx-ingress-headless.nginx-ingress.svc.cluster.local:12345 resolve;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithZoneSyncEnabledCustomResolverAddressAndValid(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithZoneSyncEnabledCustomResolverAddressAndValid)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"resolver example.com valid",
		"zone_sync;",
		"zone_sync_server nginx-ingress-headless.nginx-ingress.svc.cluster.local:1223 resolve;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithZoneSyncEnabledCustomResolverAddressAndValidAndIPV6Off(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithZoneSyncEnabledCustomResolverAddressAndValidAndIPV6Off)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"resolver example.com valid=20s ipv6=off;",
		"zone_sync;",
		"zone_sync_server nginx-ingress-headless.nginx-ingress.svc.cluster.local:1223 resolve;",
	}

	unwantedDirectives := []string{
		"listen [::]:1223;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, unwanted := range unwantedDirectives {
		if strings.Contains(mainConf, unwanted) {
			t.Errorf("do not want %q in generated config", unwanted)
		}
	}

	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithOtel(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithOTel)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"otel_exporter {",
		"endpoint https://otel-collector:4317;",
		"header X-Custom-Header \"custom-value\";",
		`otel_service_name "nginx-ingress-controller:nginx";`,
		"otel_trace on;",
		"otel_trace_context inject;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusWithOtel(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithOTel)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	wantDirectives := []string{
		"otel_exporter {",
		"endpoint https://otel-collector:4317;",
		"header X-Custom-Header \"custom-value\";",
		`otel_service_name "nginx-ingress-controller:nginx";`,
		"otel_trace on;",
		"otel_trace_context inject;",
	}

	mainConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(mainConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXWithOtelTraceContextModuleDisabled(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithOTelTraceContextModuleDisabled)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	mainConf := buf.String()
	if strings.Contains(mainConf, "load_module modules/ngx_otel_module.so;") {
		t.Errorf("did not want load_module directive in generated config when otel module is disabled")
	}
	if strings.Contains(mainConf, "otel_trace_context") {
		t.Errorf("did not want otel_trace_context directive in generated config when otel module is disabled")
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMainForNGINXPlusWithOtelTraceContextModuleDisabled(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusMainTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, mainCfgWithOTelTraceContextModuleDisabled)
	t.Log(buf.String())

	if err != nil {
		t.Fatalf("Failed to write template %v", err)
	}

	mainConf := buf.String()
	if strings.Contains(mainConf, "load_module modules/ngx_otel_module.so;") {
		t.Errorf("did not want load_module directive in generated config when otel module is disabled")
	}
	if strings.Contains(mainConf, "otel_trace_context") {
		t.Errorf("did not want otel_trace_context directive in generated config when otel module is disabled")
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithProxySetHeadersAnnotationWithDefaultValue(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/proxy-set-headers": "X-Forwarded-ABC",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForIngressForNGINXMasterWithProxySetHeadersAnnotationWithCustomValue(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/proxy-set-headers": "X-Forwarded-ABC: valueABC",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "valueABC";`,
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "valueABC";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForNGINXMasterWithoutAnnotationMinionsWithDefaultValuesWithProxySetHeadersAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Coffee",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-Coffee "$http_x_forwarded_coffee";`,
			},
			teaAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Tea",
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-Tea "$http_x_forwarded_tea";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForProxySetHeaderAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMasterMinionNGINXPlusMasterWithProxySetHeaderAnnotation)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	wantHeader := `proxy_set_header X-Forwarded-ABC "coffee";`

	if !strings.Contains(buf.String(), wantHeader) {
		t.Errorf("expected header %q not found in generated coffee config", wantHeader)
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForMergeableIngressForNGINXMasterWithoutAnnotationMinionsWithCustomValuesProxySetHeadersAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Minion: coffee",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-Minion "coffee";`,
			},
			teaAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Minion: tea",
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-Minion "tea";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForNGINXMasterWithoutAnnotationMinionsWithDifferentHeadersForProxySetHeadersAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Coffee: mocha",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-Coffee "mocha";`,
			},
			teaAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Tea: green",
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-Tea "green";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForNGINXMasterWithAnnotationForProxySetHeadersAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/proxy-set-headers":      "X-Forwarded-ABC",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
			teaAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForNGINXMasterMinionsWithDifferentHeadersForProxySetHeadersAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/proxy-set-headers":      "X-Forwarded-ABC",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Coffee: espresso",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-Coffee "espresso";`,
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
			teaAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Tea: chai",
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-Tea "chai";`,
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForNGINXWithProxySetHeadersAnnotationForMinionOverrideMaster(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/proxy-set-headers":      "X-Forwarded-ABC",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-ABC: coffee",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "coffee";`,
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressForNGINXMasterMinionsWithMultipleDifferentHeadersForProxySetHeadersAnnotation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	testCases := []struct {
		masterAnnotations map[string]string
		coffeeAnnotations map[string]string
		teaAnnotations    map[string]string
		wantCoffeeHeaders []string
		wantTeaHeaders    []string
	}{
		{
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/proxy-set-headers":      "X-Forwarded-ABC,BVC,Location: master",
			},
			coffeeAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Coffee: espresso,X-Forwarded-Minion: coffee, Location: minion",
			},
			wantCoffeeHeaders: []string{
				`proxy_set_header X-Forwarded-Coffee "espresso"`,
				`proxy_set_header X-Forwarded-Minion "coffee"`,
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
				`proxy_set_header BVC "$http_bvc";`,
				`proxy_set_header Location "minion";`,
			},
			teaAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/proxy-set-headers":      "X-Forwarded-Tea: chai",
			},
			wantTeaHeaders: []string{
				`proxy_set_header X-Forwarded-Tea "chai";`,
				`proxy_set_header X-Forwarded-ABC "$http_x_forwarded_abc";`,
				`proxy_set_header BVC "$http_bvc";`,
				`proxy_set_header Location "master";`,
			},
		},
	}

	for _, tc := range testCases {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(tc.masterAnnotations, tc.coffeeAnnotations, tc.teaAnnotations)

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, wantHeader := range tc.wantCoffeeHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated coffee config", wantHeader)
			}
		}

		for _, wantHeader := range tc.wantTeaHeaders {
			if !strings.Contains(buf.String(), wantHeader) {
				t.Errorf("expected header %q not found in generated tea config", wantHeader)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressMasterPolicy(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)

	tests := []struct {
		name              string
		masterAnnotations map[string]string
		allow             []string
		deny              []string
		wanted            []string
	}{
		{
			name: "Mergeable Ingress Master Policy with AccessControl Policy Annotation - Allow",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "test-access-control-policy",
			},
			allow: []string{"10.0.0.0/16"},
			deny:  []string{},
			wanted: []string{
				"allow 10.0.0.0/16;",
				"deny all;",
			},
		},
		{
			name: "Mergeable Ingress Master Policy with AccessControl Policy Annotation - Deny",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "test-access-control-policy",
			},
			allow: []string{},
			deny:  []string{"10.0.0.0/16"},
			wanted: []string{
				"deny 10.0.0.0/16;",
				"allow all;",
			},
		},
	}

	for _, tt := range tests {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(
			tt.masterAnnotations,
			nil,
			nil,
		)

		for s := range ingressCfg.Servers {
			ingressCfg.Servers[s].Allow = tt.allow
			ingressCfg.Servers[s].Deny = tt.deny
		}

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, want := range tt.wanted {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("expected directive %q not found in generated config for test case %q", want, tt.name)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
		t.Log(buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressMinionPolicy(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)

	tests := []struct {
		name              string
		minionAnnotations map[string]string
		allow             []string
		deny              []string
		wanted            []string
	}{
		{
			name: "Mergeable Ingress Master Policy with AccessControl Policy Annotation - Allow",
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "test-access-control-policy",
			},
			allow: []string{"10.0.0.0/16"},
			deny:  []string{},
			wanted: []string{
				"allow 10.0.0.0/16;",
				"deny all;",
			},
		},
		{
			name: "Mergeable Ingress Master Policy with AccessControl Policy Annotation - Deny",
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "test-access-control-policy",
			},
			allow: []string{},
			deny:  []string{"10.0.0.0/16"},
			wanted: []string{
				"deny 10.0.0.0/16;",
				"allow all;",
			},
		},
	}

	for _, tt := range tests {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(
			map[string]string{ // master annotations
				"nginx.org/mergeable-ingress-type": "master",
			},
			tt.minionAnnotations,
			nil,
		)

		for s := range ingressCfg.Servers {
			for l := range ingressCfg.Servers[s].Locations {
				ingressCfg.Servers[s].Locations[l].Allow = tt.allow
				ingressCfg.Servers[s].Locations[l].Deny = tt.deny
			}
		}

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		for _, want := range tt.wanted {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("expected directive %q not found in generated config for test case %q", want, tt.name)
			}
		}
		snaps.MatchSnapshot(t, buf.String())
		t.Log(buf.String())
	}
}

func TestExecuteTemplate_ForMergeableIngressMasterMinionPolicy(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)

	tests := []struct {
		name              string
		masterAnnotations map[string]string
		minionAnnotations map[string]string
		masterAllow       []string
		masterDeny        []string
		minionAllow       []string
		minionDeny        []string
		wantedMaster      []string
		wantedMinion      []string
	}{
		{
			name: "Mergeable Ingress Master + Minion Policy with AccessControl Policy Annotation - Allow",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "master-access-control-policy",
			},
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "minion-access-control-policy",
			},
			masterAllow: []string{"10.0.0.0/16"},
			masterDeny:  []string{},
			minionAllow: []string{"10.1.1.1/16"},
			minionDeny:  []string{},
			wantedMaster: []string{
				"allow 10.0.0.0/16;",
				"deny all;",
			},
			wantedMinion: []string{
				"allow 10.1.1.1/16",
				"deny all;",
			},
		},
		{
			name: "Mergeable Ingress Master + Minion Policy with AccessControl Policy Annotation - Deny",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "master-access-control-policy",
			},
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "test-access-control-policy",
			},
			masterAllow: []string{},
			masterDeny:  []string{"10.0.0.0/16"},
			minionAllow: []string{},
			minionDeny:  []string{"10.1.1.1/16"},
			wantedMaster: []string{
				"deny 10.0.0.0/16;",
				"allow all;",
			},
			wantedMinion: []string{
				"deny 10.1.1.1/16",
				"allow all;",
			},
		},
		{
			name: "Mergeable Ingress Master + Minion Policy with AccessControl Policy Annotation - Master Allow Minion Deny",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "master-access-control-policy",
			},
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "test-access-control-policy",
			},
			masterAllow: []string{"10.0.0.0/16"},
			masterDeny:  []string{},
			minionAllow: []string{},
			minionDeny:  []string{"10.1.1.1/16"},
			wantedMaster: []string{
				"allow 10.0.0.0/16;",
				"deny all;",
			},
			wantedMinion: []string{
				"deny 10.1.1.1/16",
				"allow all;",
			},
		},
		{
			name: "Mergeable Ingress Master + Minion Policy with AccessControl Policy Annotation - Master Deny Minion Allow",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "master-access-control-policy",
			},
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "test-access-control-policy",
			},
			masterAllow: []string{},
			masterDeny:  []string{"10.0.0.0/16"},
			minionAllow: []string{"10.1.1.1/16"},
			minionDeny:  []string{},
			wantedMaster: []string{
				"deny 10.0.0.0/16;",
				"allow all;",
			},
			wantedMinion: []string{
				"allow 10.1.1.1/16",
				"deny all;",
			},
		},
		{
			name: "Mergeable Ingress Master + Minion Policy with AccessControl Policy Annotation - Mixed + Reused AccessControl Policy",
			masterAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/policies":               "master-access-control-policy, another-policy",
			},
			minionAnnotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "minion",
				"nginx.org/policies":               "test-access-control-policy, another-policy",
			},
			masterAllow: []string{"10.2.0.0/16"},
			masterDeny:  []string{"10.0.0.0/16"},
			minionAllow: []string{"10.1.0.0/16", "10.2.0.0/16"},
			minionDeny:  []string{},
			wantedMaster: []string{
				"allow 10.2.0.0/16;",
				"deny all;",
				"deny 10.0.0.0/16;",
				"allow all;",
			},
			wantedMinion: []string{
				"allow 10.1.0.0/16",
				"allow 10.2.0.0/16",
				"deny all;",
			},
		},
	}

	for _, tt := range tests {
		buf := &bytes.Buffer{}
		ingressCfg := createProxySetHeaderIngressConfig(
			map[string]string{ // master annotations
				"nginx.org/mergeable-ingress-type": "master",
			},
			tt.minionAnnotations,
			nil,
		)

		for s := range ingressCfg.Servers {
			ingressCfg.Servers[s].Allow = tt.masterAllow
			ingressCfg.Servers[s].Deny = tt.masterDeny
			for l := range ingressCfg.Servers[s].Locations {
				ingressCfg.Servers[s].Locations[l].Path = "/"
				ingressCfg.Servers[s].Locations[l].Allow = tt.minionAllow
				ingressCfg.Servers[s].Locations[l].Deny = tt.minionDeny
			}
		}

		err := tmpl.Execute(buf, ingressCfg)
		if err != nil {
			t.Fatal(err)
		}

		sections := strings.Split(buf.String(), `location "/" {`)

		serverBlock := sections[0]
		locationBlock := sections[1]

		for _, want := range tt.wantedMaster {
			if !strings.Contains(serverBlock, want) {
				t.Errorf("expected directive %q not found in generated config for test case %q", want, tt.name)
			}
		}

		for _, want := range tt.wantedMinion {
			if !strings.Contains(locationBlock, want) {
				t.Errorf("expected directive %q not found in generated config for test case %q", want, tt.name)
			}
		}

		snaps.MatchSnapshot(t, buf.String())
		t.Log(buf.String())
	}
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyNextUpstreamTimeout(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name: "test.example.com",
				Locations: []Location{
					{
						ProxyNextUpstreamTimeout: "",
						Upstream:                 testUpstream,
						ProxyPass:                "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:      "test-ingress",
			Namespace: "default",
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	unwantDirectives := []string{
		"proxy_next_upstream_timeout",
	}

	ingConf := buf.String()
	for _, unwant := range unwantDirectives {
		if strings.Contains(ingConf, unwant) {
			t.Errorf("unwant %q in generated config", unwant)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyNextUpstreamTries(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name: "test.example.com",
				Locations: []Location{
					{
						ProxyNextUpstreamTries: nil,
						Upstream:               testUpstream,
						ProxyPass:              "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:      "test-ingress",
			Namespace: "default",
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	unwantDirectives := []string{
		"proxy_next_upstream_tries",
	}

	ingConf := buf.String()
	for _, unwant := range unwantDirectives {
		if strings.Contains(ingConf, unwant) {
			t.Errorf("unwant %q in generated config", unwant)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithHTTP2On(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgHTTP2On)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()

	wantDirectives := []string{
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
		"http2 on;",
	}

	unwantDirectives := []string{
		"listen 443 ssl http2;",
		"listen [::]:443 ssl http2;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithHTTP2OnAndMixedGRPCLocations(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgHTTP2OnAndMixedGRPCLocations)
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()
	wantDirectives := []string{
		"error_page 400 @grpcerror400;",
		"location @grpcerror400 { default_type application/grpc; return 400 \"\\n\"; }",
		"grpc_pass grpc://test;",
	}
	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

// TestExecuteTemplate_ForIngressForNGINXPlusWithMixedKeepaliveUpstreams renders
// a config with two upstreams behind two locations -- one upstream with
// keepalive, one without -- and confirms `keepalive N;` and
// `proxy_set_header Connection "";` are only emitted for the upstream/location
// pair that has it configured.
func TestExecuteTemplate_ForIngressForNGINXPlusWithMixedKeepaliveUpstreams(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMixedKeepaliveUpstreams)
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()
	if strings.Count(ingConf, "keepalive 16;") != 1 {
		t.Errorf("want exactly one %q in generated config, got:\n%s", "keepalive 16;", ingConf)
	}
	if strings.Count(ingConf, `proxy_set_header Connection "";`) != 1 {
		t.Errorf("want exactly one %q in generated config, got:\n%s", `proxy_set_header Connection "";`, ingConf)
	}
	snaps.MatchSnapshot(t, ingConf)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithHTTP2OnAndGRPCOnlyLocations(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgHTTP2OnAndGRPCOnlyLocations)
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()
	wantDirectives := []string{
		"error_page 400 @grpcerror400;",
		"location @grpcerror400 { default_type application/grpc; return 400 \"\\n\"; }",
		"grpc_pass grpc://test;",
	}
	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithHTTP2Off(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	wantDirectives := []string{
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
	}

	unwantDirectives := []string{
		"http2 on;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressWithHTTP2OnWithoutTLS(t *testing.T) {
	t.Parallel()
	for name, newTmpl := range map[string]func(*testing.T) *template.Template{"OSS": newNGINXIngressTmpl, "Plus": newNGINXPlusIngressTmpl} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			buf := &bytes.Buffer{}
			if err := newTmpl(t).Execute(buf, ingressCfgHTTP2OnNoTLS); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(buf.String(), "http2 on;") {
				t.Error("want `http2 on;` in generated template")
			}
			if strings.Contains(buf.String(), "ssl") {
				t.Error("unwant `ssl` in generated template for a server without TLS")
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

// http2 off; is only rendered when the http2 ConfigMap key turns HTTP/2 on in the http context.
func TestExecuteTemplate_ForIngressWithHTTP2OffOverridingConfigMap(t *testing.T) {
	t.Parallel()
	cfg := ingressCfgHTTP2OnNoTLS
	cfg.HTTP2 = true
	cfg.Servers = []Server{cfg.Servers[0]}
	cfg.Servers[0].HTTP2 = false
	for name, newTmpl := range map[string]func(*testing.T) *template.Template{"OSS": newNGINXIngressTmpl, "Plus": newNGINXPlusIngressTmpl} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			buf := &bytes.Buffer{}
			if err := newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(buf.String(), "http2 off;") {
				t.Error("want `http2 off;` in generated template")
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressGRPCOnlyWithoutTLS(t *testing.T) {
	t.Parallel()
	for name, newTmpl := range map[string]func(*testing.T) *template.Template{"OSS": newNGINXIngressTmpl, "Plus": newNGINXPlusIngressTmpl} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			buf := &bytes.Buffer{}
			if err := newTmpl(t).Execute(buf, ingressCfgGRPCOnlyNoTLS); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"listen 8080 proxy_protocol;", "listen [::]:8080 proxy_protocol;", "http2 on;", "grpc_pass"} {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("want %q in generated template", want)
				}
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXWithHTTP2On(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgHTTP2On)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	wantDirectives := []string{
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
		"http2 on;",
	}

	unwantDirectives := []string{
		"listen 443 ssl http2;",
		"listen [::]:443 ssl http2;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithHTTP2OnAndMixedGRPCLocations(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgHTTP2OnAndMixedGRPCLocations)
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()
	wantDirectives := []string{
		"error_page 400 @grpcerror400;",
		"location @grpcerror400 { default_type application/grpc; return 400 \"\\n\"; }",
		"grpc_pass grpc://test;",
	}
	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

// TestExecuteTemplate_ForIngressForNGINXWithMixedKeepaliveUpstreams is the OSS
// counterpart of TestExecuteTemplate_ForIngressForNGINXPlusWithMixedKeepaliveUpstreams.
func TestExecuteTemplate_ForIngressForNGINXWithMixedKeepaliveUpstreams(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgMixedKeepaliveUpstreams)
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()
	if strings.Count(ingConf, "keepalive 16;") != 1 {
		t.Errorf("want exactly one %q in generated config, got:\n%s", "keepalive 16;", ingConf)
	}
	if strings.Count(ingConf, `proxy_set_header Connection "";`) != 1 {
		t.Errorf("want exactly one %q in generated config, got:\n%s", `proxy_set_header Connection "";`, ingConf)
	}
	snaps.MatchSnapshot(t, ingConf)
}

func TestExecuteTemplate_ForIngressForNGINXWithHTTP2OnAndGRPCOnlyLocations(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgHTTP2OnAndGRPCOnlyLocations)
	if err != nil {
		t.Fatal(err)
	}

	ingConf := buf.String()
	wantDirectives := []string{
		"error_page 400 @grpcerror400;",
		"location @grpcerror400 { default_type application/grpc; return 400 \"\\n\"; }",
		"grpc_pass grpc://test;",
	}
	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithHTTP2Off(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	wantDirectives := []string{
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
	}

	unwantDirectives := []string{
		"http2 on;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}

	for _, want := range unwantDirectives {
		if strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithRequestRateLimit(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgRequestRateLimit)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	limitReq := ingressCfgRequestRateLimit.Servers[0].Locations[0].LimitReq

	wantDirectives := []string{
		"limit_req_zone ${binary_remote_addr} zone=default/myingress:10m rate=200r/s;",
		"limit_req zone=default/myingress burst=" + strconv.Itoa(limitReq.Burst) + " delay=" + strconv.Itoa(limitReq.Delay) + ";",
		"limit_req_status " + strconv.Itoa(limitReq.RejectCode) + ";",
		"limit_req_dry_run on;",
		"limit_req_log_level info;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithRequestRateLimitMinions(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgRequestRateLimitMinions)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	limitReqTea := ingressCfgRequestRateLimitMinions.Servers[0].Locations[0].LimitReq
	limitReqCoffee := ingressCfgRequestRateLimitMinions.Servers[0].Locations[1].LimitReq

	wantDirectives := []string{
		"limit_req_zone ${binary_remote_addr} zone=default/tea-minion:10m rate=200r/s;",
		"limit_req_zone ${binary_remote_addr} zone=default/coffee-minion:20m rate=400r/s;",
		"limit_req zone=" + limitReqTea.Zone + " burst=" + strconv.Itoa(limitReqTea.Burst) + " delay=" + strconv.Itoa(limitReqTea.Delay) + ";",
		"limit_req zone=" + limitReqCoffee.Zone + " burst=" + strconv.Itoa(limitReqCoffee.Burst) + " nodelay;",
		"limit_req_status " + strconv.Itoa(limitReqTea.RejectCode) + ";",
		"limit_req_status " + strconv.Itoa(limitReqCoffee.RejectCode) + ";",
		"limit_req_log_level " + limitReqTea.LogLevel + ";",
		"limit_req_log_level " + limitReqCoffee.LogLevel + ";",
		"limit_req_dry_run on;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRequestRateLimit(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgRequestRateLimit)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	limitReq := ingressCfgRequestRateLimit.Servers[0].Locations[0].LimitReq

	wantDirectives := []string{
		"limit_req_zone ${binary_remote_addr} zone=default/myingress:10m rate=200r/s;",
		"limit_req zone=default/myingress burst=" + strconv.Itoa(limitReq.Burst) + " delay=" + strconv.Itoa(limitReq.Delay) + ";",
		"limit_req_status " + strconv.Itoa(limitReq.RejectCode) + ";",
		"limit_req_dry_run on;",
		"limit_req_log_level info;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRequestRateLimitMinions(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgRequestRateLimitMinions)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	limitReqTea := ingressCfgRequestRateLimitMinions.Servers[0].Locations[0].LimitReq
	limitReqCoffee := ingressCfgRequestRateLimitMinions.Servers[0].Locations[1].LimitReq

	wantDirectives := []string{
		"limit_req_zone ${binary_remote_addr} zone=default/tea-minion:10m rate=200r/s;",
		"limit_req_zone ${binary_remote_addr} zone=default/coffee-minion:20m rate=400r/s;",
		"limit_req zone=" + limitReqTea.Zone + " burst=" + strconv.Itoa(limitReqTea.Burst) + " delay=" + strconv.Itoa(limitReqTea.Delay) + ";",
		"limit_req zone=" + limitReqCoffee.Zone + " burst=" + strconv.Itoa(limitReqCoffee.Burst) + " nodelay;",
		"limit_req_status " + strconv.Itoa(limitReqTea.RejectCode) + ";",
		"limit_req_status " + strconv.Itoa(limitReqCoffee.RejectCode) + ";",
		"limit_req_log_level " + limitReqTea.LogLevel + ";",
		"limit_req_log_level " + limitReqCoffee.LogLevel + ";",
		"limit_req_dry_run on;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithRequestRateLimitZoneSync(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Ingress: Ingress{
			Name:      "myingress",
			Namespace: "default",
		},
		Servers: []Server{
			{
				Name: "test.example.com",
				Locations: []Location{
					{
						Path:     "/",
						Upstream: testUpstream,
						LimitReq: &LimitReq{
							Zone:       "default/myingress_sync",
							Burst:      100,
							RejectCode: 429,
						},
						ProxyPass: "http://test",
					},
				},
			},
		},
		LimitReqZones: []LimitReqZone{
			{
				Name: "default/zone1_sync",
				Key:  "${binary_remote_addr}",
				Size: "10m",
				Rate: "200r/s",
				Sync: true,
			},
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}
	ingConf := buf.String()

	wantDirectives := []string{
		"limit_req_zone ${binary_remote_addr} zone=default/zone1_sync:10m rate=200r/s sync;",
		"limit_req zone=default/myingress_sync burst=100;",
	}

	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func newNGINXPlusIngressTmpl(t *testing.T) *template.Template {
	t.Helper()
	tmpl, err := template.New("nginx-plus.ingress.tmpl").Funcs(helperFunctions).ParseFiles("nginx-plus.ingress.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

func newNGINXIngressTmpl(t *testing.T) *template.Template {
	t.Helper()
	tmpl, err := template.New("nginx.ingress.tmpl").Funcs(helperFunctions).ParseFiles("nginx.ingress.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

func newNGINXPlusMainTmpl(t *testing.T) *template.Template {
	t.Helper()
	tmpl, err := template.New("nginx-plus.tmpl").Funcs(helperFunctions).ParseFiles("nginx-plus.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

func newNGINXMainTmpl(t *testing.T) *template.Template {
	t.Helper()
	tmpl, err := template.New("nginx.tmpl").Funcs(helperFunctions).ParseFiles("nginx.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

func TestExecuteTemplate_ForIngressWithAddHeaderInherit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{
			name:    "nginx",
			newTmpl: newNGINXIngressTmpl,
		},
		{
			name:    "nginx-plus",
			newTmpl: newNGINXPlusIngressTmpl,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}

			ingressCfg := IngressNginxConfig{
				Ingress: Ingress{
					Name:      "test-ingress",
					Namespace: "default",
				},
				Servers: []Server{
					{
						Name:             "test.example.com",
						AddHeaderInherit: "merge",
						Locations: []Location{
							{
								Path:             "/tea",
								AddHeaderInherit: "off",
								Upstream:         testUpstream,
								ProxyPass:        "http://test",
							},
						},
					},
				},
			}

			err := tmpl.Execute(buf, ingressCfg)
			if err != nil {
				t.Fatal(err)
			}

			ingConf := buf.String()
			wantDirectives := []string{
				"add_header_inherit merge;",
				"add_header_inherit off;",
			}

			for _, want := range wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			snaps.MatchSnapshot(t, ingConf)
			t.Log(ingConf)
		})
	}
}

func TestExecuteTemplate_ForIngressWithDisableForwardedHeaders(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgForwardedHeaderDisabled)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	notWantDirectives := []string{
		"proxy_set_header X-Forwarded-For",
		"proxy_set_header X-Forwarded-Host",
		"proxy_set_header X-Forwarded-Port",
		"proxy_set_header X-Forwarded-Proto",
	}

	rendered := buf.String()
	for _, notWant := range notWantDirectives {
		if strings.Contains(rendered, notWant) {
			t.Errorf("not want %q in generated config", notWant)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteMainTemplate_WithUseForwardedHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXMainTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusMainTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := mainCfg
			cfg.UseForwardedHeaders = true

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()
			wantDirectives := []string{
				"map $http_x_forwarded_host $forwarded_host",
				"map $http_x_forwarded_port $forwarded_port",
				"map $http_x_forwarded_proto $forwarded_proto",
			}

			for _, want := range wantDirectives {
				if !strings.Contains(out, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

func TestExecuteTemplate_ForIngressWithUseForwardedHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}

			err := tmpl.Execute(buf, ingressCfgForwardedHeaderUsed)
			t.Log(buf.String())
			if err != nil {
				t.Fatal(err)
			}

			wantDirectives := []string{
				"proxy_set_header Host $forwarded_host;",
				"proxy_set_header X-Forwarded-Host $forwarded_host;",
				"proxy_set_header X-Forwarded-Port $forwarded_port;",
				"proxy_set_header X-Forwarded-Proto $forwarded_proto;",
				"proxy_set_header Host coffee.internal;",
			}

			rendered := buf.String()
			for _, want := range wantDirectives {
				if !strings.Contains(rendered, want) {
					t.Errorf("want %q in generated config", want)
				}
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressWithUseForwardedHeadersGRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(t *testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}

			err := tmpl.Execute(buf, ingressCfgForwardedHeaderUsedGRPC)
			t.Log(buf.String())
			if err != nil {
				t.Fatal(err)
			}

			wantDirectives := []string{
				"grpc_set_header Host $forwarded_host;",
				"grpc_set_header X-Real-IP $remote_addr;",
				"grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
				"grpc_set_header X-Forwarded-Host $forwarded_host;",
				"grpc_set_header X-Forwarded-Port $forwarded_port;",
				"grpc_set_header X-Forwarded-Proto $forwarded_proto;",
				"grpc_set_header Host coffee.internal;",
			}

			unwantDirectives := []string{
				"grpc_set_header Host $host;",
				"grpc_set_header X-Forwarded-Host $host;",
				"grpc_set_header X-Forwarded-Port $server_port;",
				"grpc_set_header X-Forwarded-Proto $scheme;",
			}

			rendered := buf.String()
			for _, want := range wantDirectives {
				if !strings.Contains(rendered, want) {
					t.Errorf("want %q in generated config", want)
				}
			}
			for _, unwant := range unwantDirectives {
				if strings.Contains(rendered, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

var (
	// Ingress Config example without added annotations
	ingressCfg = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
				AppProtectEnable: "on",
				AppProtectPolicy: "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				AppProtectLogConfs: []string{
					"/etc/nginx/waf/nac-logconfs/test_logconf syslog:server=127.0.0.1:514",
					"/etc/nginx/waf/nac-logconfs/test_logconf2",
				},
				AppProtectLogEnable:          "on",
				AppProtectDosEnable:          "on",
				AppProtectDosPolicyFile:      "/test/policy.json",
				AppProtectDosLogConfFile:     "/test/logConf.json",
				AppProtectDosLogEnable:       true,
				AppProtectDosMonitorURI:      "/path/to/monitor",
				AppProtectDosMonitorProtocol: "http1",
				AppProtectDosMonitorTimeout:  30,
				AppProtectDosName:            "testdos",
				AppProtectDosAccessLogDst:    "/var/log/dos",
				AppProtectDosAllowListPath:   "/etc/nginx/dos/allowlist/default_test.example.com",
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with CORS map + headers
	ingressCfgWithCORS = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						CORSEnabled:         true,
						AddHeaders: []version2.AddHeader{
							{
								Header: version2.Header{Name: "Vary", Value: "Origin"},
								Always: true,
							},
							{
								Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: "$cors_origin_default_cafe_ingress_ing_default_cors_policy"},
								Always: true,
							},
							{
								Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: "GET, POST, OPTIONS"},
								Always: true,
							},
						},
						ProxyPass: "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Maps: []version2.Map{
			{
				Source:   "$http_origin",
				Variable: "$cors_origin_default_cafe_ingress_ing_default_cors_policy",
				Parameters: []version2.Parameter{
					{Value: "default", Result: `""`},
					{Value: `"https://example.com"`, Result: "https://example.com"},
				},
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with access-control Allow Policy via annotation
	ingressCfgWithPolicyAnnotationForAccessControlAllow = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Locations: []Location{
					{
						Path:      "/tea",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
				Allow: []string{
					"10.0.0.0/8",
				},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/policies": "access-control-policy",
			},
		},
	}

	// Ingress Config example with IngressMTLS Policy via annotation
	ingressCfgWithPolicyAnnotationForIngressMTLS = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Locations: []Location{
					{
						Path:      "/tea",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
				IngressMTLS: &version2.IngressMTLS{
					ClientCert:   "/etc/nginx/secrets/default-ingress-mtls-ca-secret",
					VerifyClient: "on",
					VerifyDepth:  2,
				},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/policies": "ingress-mtls-policy",
			},
		},
	}

	// Ingress Config example with custom headers only (CORSEnabled=false)
	ingressCfgWithHeadersOnlyNoCORS = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						CORSEnabled:         false,
						AddHeaders: []version2.AddHeader{
							{
								Header: version2.Header{Name: "X-Test-Header", Value: "enabled"},
								Always: true,
							},
						},
						ProxyPass: "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with access-control Deny Policy via annotation
	ingressCfgWithPolicyAnnotationForAccessControlDeny = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Locations: []Location{
					{
						Path:      "/tea",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
				Deny: []string{
					"10.0.0.0/8",
				},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/policies": "access-control-policy",
			},
		},
	}

	// Ingress Config with PoliciesErrorReturn at server level (missing/invalid policy returns 500)
	ingressCfgWithPoliciesErrorReturnServer = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				PoliciesErrorReturn: &version2.Return{
					Code: 500,
				},
				Locations: []Location{
					{
						Path:      "/tea",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/policies": "missing-policy",
			},
		},
	}

	// Ingress Config with PoliciesErrorReturn at location level (minion with missing/invalid policy)
	ingressCfgWithPoliciesErrorReturnLocation = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Locations: []Location{
					{
						Path:     "/tea",
						Upstream: testUpstream,
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/policies": "missing-policy",
							},
						},
						PoliciesErrorReturn: &version2.Return{
							Code: 500,
						},
						ProxyPass: "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	ingressCfgWithClientBodyBufferSize = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                 "/tea",
						Upstream:             testUpstreamWithKeepalive,
						ProxyConnectTimeout:  "10s",
						ProxyReadTimeout:     "10s",
						ProxySendTimeout:     "10s",
						ClientMaxBodySize:    "2m",
						ClientBodyBufferSize: "16k",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
				AppProtectEnable: "on",
				AppProtectPolicy: "/etc/nginx/waf/nac-policies/default-dataguard-alarm",
				AppProtectLogConfs: []string{
					"/etc/nginx/waf/nac-logconfs/test_logconf syslog:server=127.0.0.1:514",
					"/etc/nginx/waf/nac-logconfs/test_logconf2",
				},
				AppProtectLogEnable:          "on",
				AppProtectDosEnable:          "on",
				AppProtectDosPolicyFile:      "/test/policy.json",
				AppProtectDosLogConfFile:     "/test/logConf.json",
				AppProtectDosLogEnable:       true,
				AppProtectDosMonitorURI:      "/path/to/monitor",
				AppProtectDosMonitorProtocol: "http1",
				AppProtectDosMonitorTimeout:  30,
				AppProtectDosName:            "testdos",
				AppProtectDosAccessLogDst:    "/var/log/dos",
				AppProtectDosAllowListPath:   "/etc/nginx/dos/allowlist/default_test.example.com",
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	ingressCfgForwardedHeaderDisabled = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                    "/tea",
						Upstream:                testUpstreamWithKeepalive,
						ProxyConnectTimeout:     "10s",
						DisableForwardedHeaders: true,
						ProxyReadTimeout:        "10s",
						ProxySendTimeout:        "10s",
						ClientMaxBodySize:       "2m",
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	ingressCfgForwardedHeaderUsed = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						UseForwardedHeaders: true,
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						UseForwardedHeaders: true,
						UpstreamVhost:       "coffee.internal",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						ProxyPass:           "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example for GRPC with use-forwarded-headers enabled
	ingressCfgForwardedHeaderUsedGRPC = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				HTTP2:             true,
				HasGRPCLocations:  true,
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						UseForwardedHeaders: true,
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						GRPC:                true,
					},
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						UseForwardedHeaders: true,
						UpstreamVhost:       "coffee.internal",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						GRPC:                true,
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with ssl-redirect and redirect-to-https enabled with custom http-redirect-code
	ingressCfgWithHTTPRedirectCode = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				RedirectToHTTPS:   true,
				HTTPRedirectCode:  308,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						ProxyPass:           "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with proxy_redirect off annotation (standard/master — server context)
	ingressCfgWithProxyRedirectOff = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "cafe.example.com",
				ServerTokens:      "off",
				StatusZone:        "cafe.example.com",
				ProxyRedirectFrom: "off",
				Locations: []Location{
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyPass:           "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with explicit proxy_redirect from/to pair annotation (standard/master — server context)
	ingressCfgWithProxyRedirectPair = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "cafe.example.com",
				ServerTokens:      "off",
				StatusZone:        "cafe.example.com",
				ProxyRedirectFrom: "http://cafe.example.com/v1/",
				ProxyRedirectTo:   "http://cafe.example.com/coffee/",
				Locations: []Location{
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyPass:           "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with proxy_redirect default annotation (standard/master — server context)
	ingressCfgWithProxyRedirectDefault = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "cafe.example.com",
				ServerTokens:      "off",
				StatusZone:        "cafe.example.com",
				ProxyRedirectFrom: "default",
				Locations: []Location{
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyPass:           "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with proxy_redirect off annotation (minion — location context)
	ingressCfgWithProxyRedirectMinionOff = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "off",
				StatusZone:   "cafe.example.com",
				Locations: []Location{
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyRedirectFrom:   "off",
						ProxyPass:           "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with explicit proxy_redirect pair annotation (minion — location context)
	ingressCfgWithProxyRedirectMinionPair = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "off",
				StatusZone:   "cafe.example.com",
				Locations: []Location{
					{
						Path:                "/coffee",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyRedirectFrom:   "http://cafe.example.com/v1/",
						ProxyRedirectTo:     "http://cafe.example.com/coffee/",
						ProxyPass:           "http://test",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}

	// Ingress Config example with path-regex annotation value "case_sensitive"
	ingressCfgWithRegExAnnotationCaseSensitive = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea/[A-Z0-9]{3}",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:        "cafe-ingress",
			Namespace:   "default",
			Annotations: map[string]string{"nginx.org/path-regex": "case_sensitive"},
		},
	}

	// Ingress Config example with path-regex annotation value "case_insensitive"
	ingressCfgWithRegExAnnotationCaseInsensitive = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea/[A-Z0-9]{3}",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:        "cafe-ingress",
			Namespace:   "default",
			Annotations: map[string]string{"nginx.org/path-regex": "case_insensitive"},
		},
	}

	// Ingress Config example with path-regex annotation value "exact"
	ingressCfgWithRegExAnnotationExactMatch = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:        "cafe-ingress",
			Namespace:   "default",
			Annotations: map[string]string{"nginx.org/path-regex": "exact"},
		},
	}

	// Ingress Config example with path-regex annotation value of an empty string
	ingressCfgWithRegExAnnotationEmptyString = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:        "cafe-ingress",
			Namespace:   "default",
			Annotations: map[string]string{"nginx.org/path-regex": ""},
		},
	}

	mainCfg = MainConfig{
		StaticSSLPath:                      fakeManager.GetSecretsDir(),
		ServerNamesHashMaxSize:             "512",
		WorkerProcesses:                    "auto",
		WorkerCPUAffinity:                  "auto",
		WorkerShutdownTimeout:              "1m",
		WorkerConnections:                  "1024",
		WorkerRlimitNofile:                 "65536",
		LogFormat:                          []string{"$remote_addr", "$remote_user"},
		LogFormatEscaping:                  "default",
		StreamSnippets:                     []string{"# comment"},
		StreamLogFormat:                    []string{"$remote_addr", "$remote_user"},
		StreamLogFormatEscaping:            "none",
		ResolverAddresses:                  []string{"example.com", "127.0.0.1"},
		ResolverIPV6:                       false,
		ResolverValid:                      "10s",
		ResolverTimeout:                    "15s",
		KeepaliveTimeout:                   "65s",
		KeepaliveRequests:                  100,
		VariablesHashBucketSize:            256,
		VariablesHashMaxSize:               1024,
		NginxVersion:                       nginx.NewVersion("nginx version: nginx/1.27.2 (nginx-plus-r33)"),
		AppProtectLoadModule:               true,
		AppProtectV5LoadModule:             false,
		AppProtectV5EnforcerAddr:           "",
		AppProtectFailureModeAction:        "pass",
		AppProtectCompressedRequestsAction: "pass",
		AppProtectCookieSeed:               "ABCDEFGHIJKLMNOP",
		AppProtectCPUThresholds:            "high=low=100",
		AppProtectPhysicalMemoryThresholds: "high=low=100",
		AppProtectReconnectPeriod:          "10",
		AppProtectDosLoadModule:            true,
		AppProtectDosLogFormat: []string{
			"$remote_addr - $remote_user [$time_local]",
			"\"$request\" $status $body_bytes_sent ",
			"\"$http_referer\" \"$http_user_agent\"",
		},
		AppProtectDosLogFormatEscaping: "json",
		AppProtectDosArbFqdn:           "arb.test.server.com",
		AccessLog:                      "/dev/stdout main",
	}

	mainCfgCustomTLSPassthroughPort = MainConfig{
		StaticSSLPath:           fakeManager.GetSecretsDir(),
		ServerNamesHashMaxSize:  "512",
		WorkerProcesses:         "auto",
		WorkerCPUAffinity:       "auto",
		WorkerShutdownTimeout:   "1m",
		WorkerConnections:       "1024",
		WorkerRlimitNofile:      "65536",
		LogFormat:               []string{"$remote_addr", "$remote_user"},
		LogFormatEscaping:       "default",
		StreamSnippets:          []string{"# comment"},
		StreamLogFormat:         []string{"$remote_addr", "$remote_user"},
		StreamLogFormatEscaping: "none",
		ResolverAddresses:       []string{"example.com", "127.0.0.1"},
		ResolverIPV6:            false,
		ResolverValid:           "10s",
		ResolverTimeout:         "15s",
		KeepaliveTimeout:        "65s",
		KeepaliveRequests:       100,
		VariablesHashBucketSize: 256,
		VariablesHashMaxSize:    1024,
		TLSPassthrough:          true,
		TLSPassthroughPort:      8443,
		NginxVersion:            nginx.NewVersion("nginx version: nginx/1.27.2 (nginx-plus-r33)"),
		AccessLog:               "/dev/stdout main",
	}

	mainCfgWithoutTLSPassthrough = MainConfig{
		StaticSSLPath:           fakeManager.GetSecretsDir(),
		ServerNamesHashMaxSize:  "512",
		WorkerProcesses:         "auto",
		WorkerCPUAffinity:       "auto",
		WorkerShutdownTimeout:   "1m",
		WorkerConnections:       "1024",
		WorkerRlimitNofile:      "65536",
		LogFormat:               []string{"$remote_addr", "$remote_user"},
		LogFormatEscaping:       "default",
		StreamSnippets:          []string{"# comment"},
		StreamLogFormat:         []string{"$remote_addr", "$remote_user"},
		StreamLogFormatEscaping: "none",
		ResolverAddresses:       []string{"example.com", "127.0.0.1"},
		ResolverIPV6:            false,
		ResolverValid:           "10s",
		ResolverTimeout:         "15s",
		KeepaliveTimeout:        "65s",
		KeepaliveRequests:       100,
		VariablesHashBucketSize: 256,
		VariablesHashMaxSize:    1024,
		TLSPassthrough:          false,
		TLSPassthroughPort:      8443,
		NginxVersion:            nginx.NewVersion("nginx version: nginx/1.27.2 (nginx-plus-r33)"),
		AccessLog:               "/dev/stdout main",
	}

	mainCfgDefaultTLSPassthroughPort = MainConfig{
		StaticSSLPath:           fakeManager.GetSecretsDir(),
		ServerNamesHashMaxSize:  "512",
		WorkerProcesses:         "auto",
		WorkerCPUAffinity:       "auto",
		WorkerShutdownTimeout:   "1m",
		WorkerConnections:       "1024",
		WorkerRlimitNofile:      "65536",
		LogFormat:               []string{"$remote_addr", "$remote_user"},
		LogFormatEscaping:       "default",
		StreamSnippets:          []string{"# comment"},
		StreamLogFormat:         []string{"$remote_addr", "$remote_user"},
		StreamLogFormatEscaping: "none",
		ResolverAddresses:       []string{"example.com", "127.0.0.1"},
		ResolverIPV6:            false,
		ResolverValid:           "10s",
		ResolverTimeout:         "15s",
		KeepaliveTimeout:        "65s",
		KeepaliveRequests:       100,
		VariablesHashBucketSize: 256,
		VariablesHashMaxSize:    1024,
		TLSPassthrough:          true,
		TLSPassthroughPort:      443,
		NginxVersion:            nginx.NewVersion("nginx version: nginx/1.27.2 (nginx-plus-r33)"),
		AccessLog:               "/dev/stdout main",
	}

	ingressCfgDefaultServer = IngressNginxConfig{
		Servers: []Server{{
			Name:                "_",
			StatusZone:          "_",
			IsDefaultServer:     true,
			Ports:               []int{80},
			SSLPorts:            []int{443},
			SSL:                 true,
			SSLCertificate:      "/etc/nginx/secrets/default",
			SSLCertificateKey:   "/etc/nginx/secrets/default",
			ServerTokens:        "off",
			DefaultServerReturn: "404",
		}},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           fakeManager.GetSecretsDir(),
	}

	ingressCfgDefaultServerHTTP2On = IngressNginxConfig{
		Servers: []Server{{
			Name:                "_",
			StatusZone:          "_",
			IsDefaultServer:     true,
			Ports:               []int{80},
			SSLPorts:            []int{443},
			SSL:                 true,
			SSLCertificate:      "/etc/nginx/secrets/default",
			SSLCertificateKey:   "/etc/nginx/secrets/default",
			HTTP2:               true,
			ServerTokens:        "off",
			DefaultServerReturn: "404",
		}},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           fakeManager.GetSecretsDir(),
	}

	ingressCfgDefaultServerCustomHTTPAndHTTPSListenerPorts = IngressNginxConfig{
		Servers: []Server{{
			Name:                "_",
			StatusZone:          "_",
			IsDefaultServer:     true,
			Ports:               []int{8083},
			SSLPorts:            []int{8443},
			SSL:                 true,
			SSLCertificate:      "/etc/nginx/secrets/default",
			SSLCertificateKey:   "/etc/nginx/secrets/default",
			ServerTokens:        "off",
			DefaultServerReturn: "404",
		}},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           fakeManager.GetSecretsDir(),
	}

	ingressCfgDefaultServerCustomHTTPListenerPort = IngressNginxConfig{
		Servers: []Server{{
			Name:                "_",
			StatusZone:          "_",
			IsDefaultServer:     true,
			Ports:               []int{8083},
			SSLPorts:            []int{443},
			SSL:                 true,
			SSLCertificate:      "/etc/nginx/secrets/default",
			SSLCertificateKey:   "/etc/nginx/secrets/default",
			ServerTokens:        "off",
			DefaultServerReturn: "404",
		}},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           fakeManager.GetSecretsDir(),
	}

	ingressCfgDefaultServerCustomHTTPSListenerPort = IngressNginxConfig{
		Servers: []Server{{
			Name:                "_",
			StatusZone:          "_",
			IsDefaultServer:     true,
			Ports:               []int{80},
			SSLPorts:            []int{8443},
			SSL:                 true,
			SSLCertificate:      "/etc/nginx/secrets/default",
			SSLCertificateKey:   "/etc/nginx/secrets/default",
			ServerTokens:        "off",
			DefaultServerReturn: "404",
		}},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           "/etc/nginx/secrets",
	}

	// Empty-host ingress test data — same as ingressCfg but IsDefaultServer: true, no host
	ingressCfgEmptyHost = IngressNginxConfig{
		Servers: []Server{
			{
				Name:                "_",
				IsDefaultServer:     true,
				ServerTokens:        "off",
				StatusZone:          "_",
				SSL:                 true,
				SSLCertificate:      "/etc/nginx/secrets/default",
				SSLCertificateKey:   "/etc/nginx/secrets/default",
				SSLRejectHandshake:  true,
				SSLPorts:            []int{443},
				Ports:               []int{80},
				SSLRedirect:         true,
				HTTPRedirectCode:    301,
				DefaultServerReturn: "404",
				HealthStatus:        true,
				HealthStatusURI:     "/nginx-health",
				AccessLogOff:        true,
				HTTP2:               true,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						ProxyPass:           "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           fakeManager.GetSecretsDir(),
	}

	// Empty-host ingress with a root location - fallback return should NOT render.
	ingressCfgEmptyHostWithRootLocation = IngressNginxConfig{
		Servers: []Server{
			{
				Name:                "_",
				IsDefaultServer:     true,
				ServerTokens:        "off",
				StatusZone:          "_",
				SSL:                 true,
				SSLCertificate:      "/etc/nginx/secrets/default",
				SSLCertificateKey:   "/etc/nginx/secrets/default",
				SSLRejectHandshake:  true,
				SSLPorts:            []int{443},
				Ports:               []int{80},
				DefaultServerReturn: "",
				Locations: []Location{
					{
						Path:                "/",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						ProxyPass:           "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "webapp-ingress",
			Namespace: "default",
		},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           fakeManager.GetSecretsDir(),
	}

	// Empty-host master with minions
	ingressCfgEmptyHostMasterMinion = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:                "_",
				IsDefaultServer:     true,
				ServerTokens:        "on",
				StatusZone:          "_",
				SSL:                 true,
				SSLCertificate:      "/etc/nginx/secrets/default",
				SSLCertificateKey:   "/etc/nginx/secrets/default",
				SSLRejectHandshake:  true,
				SSLPorts:            []int{443},
				Ports:               []int{80},
				DefaultServerReturn: "404",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-_-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-_-tea-svc-80",
					},
				},
				HealthChecks: make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	mainCfgWithMGMTProxyWithNoAuth = MainConfig{
		StaticSSLPath: fakeManager.GetSecretsDir(),

		MGMTConfig: MGMTConfig{
			ProxyHost: "proxy.example.com",
		},
	}

	mainCfgWithMGMTProxyWithUser = MainConfig{
		StaticSSLPath: fakeManager.GetSecretsDir(),

		MGMTConfig: MGMTConfig{
			ProxyHost: "proxy.example.com",
			ProxyUser: "user",
		},
	}

	mainCfgWithMGMTProxyWithUserAndPass = MainConfig{
		StaticSSLPath: fakeManager.GetSecretsDir(),

		MGMTConfig: MGMTConfig{
			ProxyHost: "proxy.example.com",
			ProxyUser: "user",
			ProxyPass: "pass",
		},
	}

	mainCfgWithZoneSyncEnabledDefaultPort = MainConfig{
		ZoneSyncConfig: ZoneSyncConfig{
			Enable: true,
			Port:   12345,
			Domain: "nginx-ingress-headless.nginx-ingress.svc.cluster.local",
		},
		NginxVersion: nginx.NewVersion("nginx version: nginx/1.27.2 (nginx-plus-r33)"),
	}

	mainCfgWithZoneSyncEnabledCustomPort = MainConfig{
		ZoneSyncConfig: ZoneSyncConfig{
			Enable: true,
			Port:   1337,
			Domain: "nginx-ingress-headless.nginx-ingress.svc.cluster.local",
		},
	}
	mainCfgWithZoneSyncEnabledCustomResolverAddress = MainConfig{
		ZoneSyncConfig: ZoneSyncConfig{
			Enable:            true,
			Port:              12345,
			Domain:            "nginx-ingress-headless.nginx-ingress.svc.cluster.local",
			ResolverAddresses: []string{"example.com"},
		},
	}

	mainCfgWithZoneSyncEnabledCustomResolverAddressAndValid = MainConfig{
		ZoneSyncConfig: ZoneSyncConfig{
			Enable:            true,
			Port:              1223,
			Domain:            "nginx-ingress-headless.nginx-ingress.svc.cluster.local",
			ResolverAddresses: []string{"example.com"},
			ResolverValid:     "20s",
		},
	}

	mainCfgWithZoneSyncEnabledCustomResolverAddressAndValidAndIPV6Off = MainConfig{
		DisableIPV6: true,
		ZoneSyncConfig: ZoneSyncConfig{
			Enable:            true,
			Port:              1223,
			Domain:            "nginx-ingress-headless.nginx-ingress.svc.cluster.local",
			ResolverAddresses: []string{"example.com"},
			ResolverValid:     "20s",
			ResolverIPV6:      new(false),
		},
	}

	mainCfgWithOTel = MainConfig{
		MainOtelLoadModule:          true,
		MainOtelGlobalTraceEnabled:  true,
		MainOtelExporterEndpoint:    "https://otel-collector:4317",
		MainOtelExporterHeaderName:  "X-Custom-Header",
		MainOtelExporterHeaderValue: "custom-value",
		MainOtelServiceName:         "nginx-ingress-controller:nginx",
		MainOtelTraceContext:        "inject",
	}

	mainCfgWithOTelTraceContextModuleDisabled = MainConfig{
		MainOtelTraceContext: "propagate",
	}

	mainCfgWithOIDCTimeoutDefault = MainConfig{
		OIDC: OIDCConfig{
			Enable:          true,
			PKCETimeout:     "90s",
			PKCEZoneSize:    "128K",
			IDTokenTimeout:  "1h",
			IDTokenZoneSize: "1M",
			AccessTimeout:   "1h",
			AccessZoneSize:  "1M",
			RefreshTimeout:  "8h",
			RefreshZoneSize: "1M",
			SIDSTimeout:     "8h",
			SIDSZoneSize:    "1M",
		},
	}

	mainCfgWithOIDCTimeoutCustom = MainConfig{
		OIDC: OIDCConfig{
			Enable:          true,
			PKCETimeout:     "2m",
			PKCEZoneSize:    "512K",
			IDTokenTimeout:  "2h",
			IDTokenZoneSize: "2M",
			AccessTimeout:   "30m",
			AccessZoneSize:  "3M",
			RefreshTimeout:  "1h",
			RefreshZoneSize: "4M",
			SIDSTimeout:     "120s",
			SIDSZoneSize:    "5M",
		},
	}

	// Vars for Mergable Ingress Master - Minion tests

	coffeeUpstreamNginxPlus = Upstream{
		Name:             "default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: "512k",
		UpstreamServers: []UpstreamServer{
			{
				Address:     "10.0.0.1:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
		UpstreamLabels: UpstreamLabels{
			Service:           "coffee-svc",
			ResourceType:      "ingress",
			ResourceName:      "cafe-ingress-coffee-minion",
			ResourceNamespace: "default",
		},
	}

	teaUpstreamNGINXPlus = Upstream{
		Name:             "default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: "512k",
		UpstreamServers: []UpstreamServer{
			{
				Address:     "10.0.0.2:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
		UpstreamLabels: UpstreamLabels{
			Service:           "tea-svc",
			ResourceType:      "ingress",
			ResourceName:      "cafe-ingress-tea-minion",
			ResourceNamespace: "default",
		},
	}

	ingressCfgMasterMinionNGINXPlus = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusMasterMinions holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//  - Master: with `path-regex` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): without `path-regex` annotation
	//  - Minion 2 (cafe-ingress-tea-minion): without `path-regex` annotation
	ingressCfgMasterMinionNGINXPlusMasterMinions = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/path-regex":             "case_sensitive",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusMinionWithPathRegexAnnotation holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//  - Master: without `path-regex` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): with `path-regex` annotation
	//  - Minion 2 (cafe-ingress-tea-minion): without `path-regex` annotation
	ingressCfgMasterMinionNGINXPlusMinionWithPathRegexAnnotation = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/path-regex":             "case_insensitive",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusSecondMinionWithPathRegexAnnotation holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//  - Master: without `path-regex` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): without `path-regex` annotation
	//  - Minion 2 (cafe-ingress-tea-minion): with `path-regex` annotation
	ingressCfgMasterMinionNGINXPlusSecondMinionWithPathRegexAnnotation = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/path-regex":             "case_sensitive",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusMasterWithPathRegexAnnotation holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//
	//  - Master: with `path-regex` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): without `path-regex` annotation
	//  - Minion 2 (cafe-ingress-tea-minion): without `path-regex` annotation
	ingressCfgMasterMinionNGINXPlusMasterWithPathRegexAnnotation = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/path-regex":             "case_sensitive",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusMasterAndAllMinionsWithPathRegexAnnotation holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//
	//  - Master: with `path-regex` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): with `path-regex` annotation
	//  - Minion 2 (cafe-ingress-tea-minion): with `path-regex` annotation
	ingressCfgMasterMinionNGINXPlusMasterAndAllMinionsWithPathRegexAnnotation = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/path-regex":             "case_insensitive",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/path-regex":             "case_insensitive",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
				"nginx.org/path-regex":             "case_sensitive",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusMasterWithoutPathRegexMinionsWithPathRegexAnnotation holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//  - Master: without `path-regex` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): with `path-regex` annotation
	//  - Minion 2 (cafe-ingress-tea-minion): with `path-regex` annotation
	ingressCfgMasterMinionNGINXPlusMasterWithoutPathRegexMinionsWithPathRegexAnnotation = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/path-regex":             "case_insensitive",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/path-regex":             "case_sensitive",
							},
						},
						ProxySSLName: "tea-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	// ingressCfgMasterMinionNGINXPlusMasterWithProxySetHeaderAnnotation holds data to test the following scenario:
	//
	// Ingress Master - Minion
	//
	//  - Master: without `proxy-set-headers` annotation
	//  - Minion 1 (cafe-ingress-coffee-minion): with `proxy-set-headers annotation
	//  - Minion 2 (cafe-ingress-tea-minion): with `proxy-set-headers` annotation
	ingressCfgMasterMinionNGINXPlusMasterWithProxySetHeaderAnnotation = IngressNginxConfig{
		Upstreams: []Upstream{
			coffeeUpstreamNginxPlus,
			teaUpstreamNGINXPlus,
		},
		Servers: []Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstreamNginxPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/proxy-set-headers":      "X-Forwarded-ABC: coffee",
							},
						},
						ProxyPass:       "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
						ProxySetHeaders: []version2.Header{{Name: "X-Forwarded-ABC", Value: "coffee"}},
						ProxySSLName:    "coffee-svc.default.svc",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstreamNGINXPlus,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/proxy-set-headers":      "X-Forwarded-ABC: tea",
							},
						},
						ProxyPass:       "http://default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
						ProxySetHeaders: []version2.Header{{Name: "X-Forwarded-ABC", Value: "tea"}},
						ProxySSLName:    "tea-svc.default.svc",
					},
				},
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
				StatusZone:        "cafe.example.com",
				HSTSMaxAge:        2592000,
				Ports:             []int{80},
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				HealthChecks:      make(map[string]HealthCheck),
			},
		},
		Ingress: Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	// gRPC-only server without TLS: plaintext listeners must still be rendered
	ingressCfgGRPCOnlyNoTLS = IngressNginxConfig{
		Servers: []Server{
			{
				Name:             "test.example.com",
				ServerTokens:     "off",
				StatusZone:       "test.example.com",
				Ports:            []int{8080},
				ProxyProtocol:    true,
				HTTP2:            true,
				GRPCOnly:         true,
				HasGRPCLocations: true,
				Locations: []Location{{
					Path: "/helloworld.Greeter", Upstream: testUpstream, ProxyPass: "grpc://test", GRPC: true,
					ProxyConnectTimeout: "10s", ProxyReadTimeout: "10s", ProxySendTimeout: "10s", ClientMaxBodySize: "2m",
				}},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
	}

	ingressCfgHTTP2OnNoTLS = IngressNginxConfig{
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				Ports:        []int{80},
				HTTP2:        true,
				Locations: []Location{{
					Path: "/tea", Upstream: testUpstream, ProxyPass: "http://test",
					ProxyConnectTimeout: "10s", ProxyReadTimeout: "10s", ProxySendTimeout: "10s", ClientMaxBodySize: "2m",
				}},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
	}

	ingressCfgHTTP2On = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				SSL:               true,
				HTTP2:             true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}
	ingressCfgHTTP2OnAndMixedGRPCLocations = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				SSL:               true,
				HTTP2:             true,
				HasGRPCLocations:  true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/grpc",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						ProxyPass:           "grpc://test",
						GRPC:                true,
					},
					{
						Path:                "/tea",
						Upstream:            testUpstreamWithKeepalive,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}
	ingressCfgHTTP2OnAndGRPCOnlyLocations = IngressNginxConfig{
		Servers: []Server{
			{
				Name:              "test.example.com",
				ServerTokens:      "off",
				StatusZone:        "test.example.com",
				SSL:               true,
				HTTP2:             true,
				GRPCOnly:          true,
				HasGRPCLocations:  true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/grpc",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						ProxyPass:           "grpc://test",
						GRPC:                true,
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		Upstreams: []Upstream{testUpstreamWithKeepalive},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
		},
	}
	// Ingress Config that includes a request rate limit
	ingressCfgRequestRateLimit = IngressNginxConfig{
		Ingress: Ingress{
			Name:      "myingress",
			Namespace: "default",
		},
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						LimitReq: &LimitReq{
							Zone:       "default/myingress",
							Burst:      100,
							Delay:      50,
							RejectCode: 429,
							DryRun:     true,
							LogLevel:   "info",
						},
						ProxyPass: "http://test",
					},
					{
						Path:                "/coffee",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						LimitReq: &LimitReq{
							Zone:       "default/myingress",
							Burst:      100,
							Delay:      50,
							RejectCode: 429,
							DryRun:     true,
							LogLevel:   "info",
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		LimitReqZones: []LimitReqZone{
			{
				Name: "default/myingress",
				Key:  "${binary_remote_addr}",
				Size: "10m",
				Rate: "200r/s",
			},
		},
	}

	ingressCfgRequestRateLimitMinions = IngressNginxConfig{
		Ingress: Ingress{
			Name:      "myingress",
			Namespace: "default",
		},
		Servers: []Server{
			{
				Name:         "test.example.com",
				ServerTokens: "off",
				StatusZone:   "test.example.com",
				JWTAuth: &JWTAuth{
					Key:                  "/etc/nginx/secrets/key.jwk",
					Realm:                "closed site",
					Token:                "$cookie_auth_token",
					RedirectLocationName: "@login_url-default-cafe-ingress",
				},
				SSL:               true,
				SSLCertificate:    "secret.pem",
				SSLCertificateKey: "secret.pem",
				SSLPorts:          []int{443},
				SSLRedirect:       true,
				HTTPRedirectCode:  301,
				Locations: []Location{
					{
						Path:                "/tea",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "tea-minion",
							Namespace: "default",
						},
						LimitReq: &LimitReq{
							Zone:       "default/tea-minion",
							Burst:      100,
							Delay:      10,
							LogLevel:   "info",
							DryRun:     true,
							RejectCode: 429,
						},
						ProxyPass: "http://test",
					},
					{
						Path:                "/coffee",
						Upstream:            testUpstream,
						ProxyConnectTimeout: "10s",
						ProxyReadTimeout:    "10s",
						ProxySendTimeout:    "10s",
						ClientMaxBodySize:   "2m",
						JWTAuth: &JWTAuth{
							Key:   "/etc/nginx/secrets/location-key.jwk",
							Realm: "closed site",
							Token: "$cookie_auth_token",
						},
						MinionIngress: &Ingress{
							Name:      "coffee-minion",
							Namespace: "default",
						},
						LimitReq: &LimitReq{
							Zone:       "default/coffee-minion",
							Burst:      200,
							NoDelay:    true,
							LogLevel:   "error",
							RejectCode: 503,
						},
						ProxyPass: "http://test",
					},
				},
				HealthChecks: map[string]HealthCheck{"test": healthCheck},
				JWTRedirectLocations: []JWTRedirectLocation{
					{
						Name:     "@login_url-default-cafe-ingress",
						LoginURL: "https://test.example.com/login",
					},
				},
			},
		},
		LimitReqZones: []LimitReqZone{
			{
				Name: "default/tea-minion",
				Key:  "${binary_remote_addr}",
				Size: "10m",
				Rate: "200r/s",
			},
			{
				Name: "default/coffee-minion",
				Key:  "${binary_remote_addr}",
				Size: "20m",
				Rate: "400r/s",
			},
		},
	}
)

var testUpstream = Upstream{
	Name:             "test",
	UpstreamZoneSize: "256k",
	UpstreamServers: []UpstreamServer{
		{
			Address:     "127.0.0.1:8181",
			MaxFails:    0,
			MaxConns:    0,
			FailTimeout: "1s",
			SlowStart:   "5s",
		},
	},
}

var testUpstreamWithKeepalive = func() Upstream {
	u := testUpstream
	u.Keepalive = "16"
	return u
}()

// testUpstreamNoKeepaliveNamed and testUpstreamKeepaliveNamed are distinctly
// named (unlike testUpstream/testUpstreamWithKeepalive, which share the name
// "test") so that a single IngressNginxConfig can render two separate
// upstream blocks -- one with keepalive and one without -- to prove that
// keepalive and `proxy_set_header Connection "";` are emitted per-upstream,
// not globally.
var testUpstreamNoKeepaliveNamed = Upstream{
	Name:             "test-no-keepalive",
	UpstreamZoneSize: "256k",
	UpstreamServers: []UpstreamServer{
		{
			Address:     "127.0.0.1:8181",
			MaxFails:    0,
			MaxConns:    0,
			FailTimeout: "1s",
		},
	},
}

var testUpstreamKeepaliveNamed = func() Upstream {
	u := testUpstreamNoKeepaliveNamed
	u.Name = "test-keepalive"
	u.Keepalive = "16"
	return u
}()

// ingressCfgMixedKeepaliveUpstreams has two upstreams behind two locations on
// the same server: one upstream configured with keepalive, one without. It
// exercises the per-upstream (not per-config) keepalive gate in
// nginx.ingress.tmpl / nginx-plus.ingress.tmpl.
var ingressCfgMixedKeepaliveUpstreams = IngressNginxConfig{
	Servers: []Server{
		{
			Name:         "test.example.com",
			ServerTokens: "off",
			StatusZone:   "test.example.com",
			Locations: []Location{
				{
					Path:                "/no-keepalive",
					Upstream:            testUpstreamNoKeepaliveNamed,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test-no-keepalive",
				},
				{
					Path:                "/keepalive",
					Upstream:            testUpstreamKeepaliveNamed,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test-keepalive",
				},
			},
		},
	},
	Upstreams: []Upstream{testUpstreamNoKeepaliveNamed, testUpstreamKeepaliveNamed},
	Ingress: Ingress{
		Name:      "cafe-ingress",
		Namespace: "default",
	},
}

var (
	headers     = map[string]string{"Test-Header": "test-header-value"}
	healthCheck = HealthCheck{
		UpstreamName: "test",
		Fails:        1,
		Interval:     1,
		Passes:       1,
		Headers:      headers,
	}
)

func createProxySetHeaderIngressConfig(masterAnnotations, coffeeAnnotations, teaAnnotations map[string]string) IngressNginxConfig {
	masterPSH := masterAnnotations["nginx.org/proxy-set-headers"]
	coffeePSH := coffeeAnnotations["nginx.org/proxy-set-headers"]
	teaPSH := teaAnnotations["nginx.org/proxy-set-headers"]

	return IngressNginxConfig{
		Servers: []Server{
			{
				Name: "cafe.example.com",
				Locations: []Location{
					{
						MinionIngress: &Ingress{
							Name:        "cafe-ingress-coffee-minion",
							Namespace:   "default",
							Annotations: coffeeAnnotations,
						},
						ProxySetHeaders: MergeProxySetHeaders(masterPSH, coffeePSH),
						ProxyPass:       "http://test",
					},
					{
						MinionIngress: &Ingress{
							Name:        "cafe-ingress-tea-minion",
							Namespace:   "default",
							Annotations: teaAnnotations,
						},
						ProxySetHeaders: MergeProxySetHeaders(masterPSH, teaPSH),
						ProxyPass:       "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:        "cafe-ingress-master",
			Namespace:   "default",
			Annotations: masterAnnotations,
		},
	}
}

func TestExecuteTemplate_ForIngressForNGINXWithSSLCiphers(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name:                   "test.example.com",
				SSL:                    true,
				SSLCiphers:             "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
				SSLPreferServerCiphers: true,
				Locations: []Location{
					{
						Path:      "/",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:      "test-ingress",
			Namespace: "default",
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantDirectives := []string{
		`ssl_ciphers "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256";`,
		"ssl_prefer_server_ciphers on;",
	}

	ingConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithSSLCiphers(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name:                   "test.example.com",
				SSL:                    true,
				SSLCiphers:             "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
				SSLPreferServerCiphers: true,
				Locations: []Location{
					{
						Path:      "/",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:      "test-ingress",
			Namespace: "default",
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	wantDirectives := []string{
		`ssl_ciphers "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256";`,
		"ssl_prefer_server_ciphers on;",
	}

	ingConf := buf.String()
	for _, want := range wantDirectives {
		if !strings.Contains(ingConf, want) {
			t.Errorf("want %q in generated config", want)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithSSLCiphersDisabled(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name:                   "test.example.com",
				SSL:                    true,
				SSLCiphers:             "",
				SSLPreferServerCiphers: false,
				Locations: []Location{
					{
						Path:      "/",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:      "test-ingress",
			Namespace: "default",
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	unwantDirectives := []string{
		"ssl_ciphers",
		"ssl_prefer_server_ciphers",
	}

	ingConf := buf.String()
	for _, unwant := range unwantDirectives {
		if strings.Contains(ingConf, unwant) {
			t.Errorf("unwant %q in generated config", unwant)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXRewriteTarget(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)

	tests := []struct {
		name             string
		ingressCfg       IngressNginxConfig
		description      string
		wantDirectives   []string
		unwantDirectives []string
	}{
		{
			name: "case_sensitive_regex_rewrite",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/(coffee|tea)",
								RewriteTarget: "/beverages/$1",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_sensitive",
					},
				},
			},
			description: "Should generate rewrite directive with case-sensitive anchored regex pattern",
			wantDirectives: []string{
				`rewrite "^/(coffee|tea)" /beverages/$1 break;`,
			},
			unwantDirectives: []string{
				"rewrite (?i)^/(coffee|tea)",
			},
		},
		{
			name: "case_insensitive_regex_rewrite",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/(latte|espresso)",
								RewriteTarget: "/drinks/$1",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_insensitive",
					},
				},
			},
			description: "Should generate rewrite directive with case-insensitive anchored regex pattern",
			wantDirectives: []string{
				`rewrite "(?i)^/(latte|espresso)" /drinks/$1 break;`,
			},
			unwantDirectives: []string{
				"rewrite ^/(latte|espresso)",
			},
		},
		{
			name: "exact_match_rewrite",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/cappuccino",
								RewriteTarget: "/special/cappuccino",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "exact",
					},
				},
			},
			description: "Should generate rewrite directive with exact path pattern (no anchors)",
			wantDirectives: []string{
				`rewrite "/cappuccino" /special/cappuccino break;`,
			},
			unwantDirectives: []string{
				"rewrite ^/cappuccino",
				"rewrite (?i)/cappuccino",
			},
		},
		{
			name: "no_path_regex_annotation",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/mocha",
								RewriteTarget: "/hot-drinks/mocha",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
				},
			},
			description: "Should generate rewrite directive with original path when no path-regex annotation",
			wantDirectives: []string{
				`rewrite "/mocha" /hot-drinks/mocha break;`,
			},
			unwantDirectives: []string{
				"rewrite ^/mocha",
				"rewrite (?i)/mocha",
			},
		},
		{
			name: "no_rewrite_target",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:      "/americano",
								Upstream:  testUpstream,
								ProxyPass: "http://test",
								// RewriteTarget is empty - should not generate rewrite directive
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_sensitive",
					},
				},
			},
			description:    "Should not generate rewrite directive when RewriteTarget is empty",
			wantDirectives: []string{},
			unwantDirectives: []string{
				"rewrite",
			},
		},
		{
			name: "complex_regex_pattern",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/menu/(hot|cold)/(coffee|tea)",
								RewriteTarget: "/drinks/$1/$2",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-menu-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_sensitive",
					},
				},
			},
			description: "Should handle complex regex patterns with multiple capture groups",
			wantDirectives: []string{
				`rewrite "^/menu/(hot|cold)/(coffee|tea)" /drinks/$1/$2 break;`,
			},
			unwantDirectives: []string{
				"rewrite (?i)^/menu/",
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			err := tmpl.Execute(buf, tt.ingressCfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}

			ingConf := buf.String()

			// Check for expected directives
			for _, want := range tt.wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			// Check for unwanted directives
			for _, unwant := range tt.unwantDirectives {
				if strings.Contains(ingConf, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}

			// Use snapshot testing for consistent comparison
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXPlusRewriteTarget(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)

	tests := []struct {
		name             string
		ingressCfg       IngressNginxConfig
		description      string
		wantDirectives   []string
		unwantDirectives []string
	}{
		{
			name: "case_sensitive_regex_rewrite",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/(coffee|tea)",
								RewriteTarget: "/beverages/$1",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_sensitive",
					},
				},
			},
			description: "Should generate rewrite directive with case-sensitive anchored regex pattern",
			wantDirectives: []string{
				`rewrite "^/(coffee|tea)" /beverages/$1 break;`,
			},
			unwantDirectives: []string{
				"rewrite (?i)^/(coffee|tea)",
			},
		},
		{
			name: "case_insensitive_regex_rewrite",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/(latte|espresso)",
								RewriteTarget: "/drinks/$1",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_insensitive",
					},
				},
			},
			description: "Should generate rewrite directive with case-insensitive anchored regex pattern",
			wantDirectives: []string{
				`rewrite "(?i)^/(latte|espresso)" /drinks/$1 break;`,
			},
			unwantDirectives: []string{
				"rewrite ^/(latte|espresso)",
			},
		},
		{
			name: "exact_match_rewrite",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/cappuccino",
								RewriteTarget: "/special/cappuccino",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "exact",
					},
				},
			},
			description: "Should generate rewrite directive with exact path pattern (no anchors)",
			wantDirectives: []string{
				`rewrite "/cappuccino" /special/cappuccino break;`,
			},
			unwantDirectives: []string{
				"rewrite ^/cappuccino",
				"rewrite (?i)/cappuccino",
			},
		},
		{
			name: "no_path_regex_annotation",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/mocha",
								RewriteTarget: "/hot-drinks/mocha",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
				},
			},
			description: "Should generate rewrite directive with original path when no path-regex annotation",
			wantDirectives: []string{
				`rewrite "/mocha" /hot-drinks/mocha break;`,
			},
			unwantDirectives: []string{
				"rewrite ^/mocha",
				"rewrite (?i)/mocha",
			},
		},
		{
			name: "no_rewrite_target",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:      "/americano",
								Upstream:  testUpstream,
								ProxyPass: "http://test",
								// RewriteTarget is empty - should not generate rewrite directive
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_sensitive",
					},
				},
			},
			description:    "Should not generate rewrite directive when RewriteTarget is empty",
			wantDirectives: []string{},
			unwantDirectives: []string{
				"rewrite",
			},
		},
		{
			name: "complex_regex_pattern",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/menu/(hot|cold)/(coffee|tea)",
								RewriteTarget: "/drinks/$1/$2",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-menu-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/path-regex": "case_sensitive",
					},
				},
			},
			description: "Should handle complex regex patterns with multiple capture groups",
			wantDirectives: []string{
				`rewrite "^/menu/(hot|cold)/(coffee|tea)" /drinks/$1/$2 break;`,
			},
			unwantDirectives: []string{
				"rewrite (?i)^/menu/",
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			err := tmpl.Execute(buf, tt.ingressCfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}

			ingConf := buf.String()

			// Check for expected directives
			for _, want := range tt.wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			// Check for unwanted directives
			for _, unwant := range tt.unwantDirectives {
				if strings.Contains(ingConf, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}

			// Use snapshot testing for consistent comparison
			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXUpstreamVhost(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)

	tests := []struct {
		name             string
		ingressCfg       IngressNginxConfig
		description      string
		wantDirectives   []string
		unwantDirectives []string
	}{
		{
			name: "upstream_vhost_set",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/coffee",
								UpstreamVhost: "example.internal",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/upstream-vhost": "example.internal",
					},
				},
			},
			description: "Should generate proxy_set_header Host with the annotation value when nginx.org/upstream-vhost is set",
			wantDirectives: []string{
				"proxy_set_header Host example.internal;",
			},
			unwantDirectives: []string{
				"proxy_set_header Host $host;",
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			err := tmpl.Execute(buf, tt.ingressCfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}

			ingConf := buf.String()

			for _, want := range tt.wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			for _, unwant := range tt.unwantDirectives {
				if strings.Contains(ingConf, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}

			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXPlusUpstreamVhost(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)

	tests := []struct {
		name             string
		ingressCfg       IngressNginxConfig
		description      string
		wantDirectives   []string
		unwantDirectives []string
	}{
		{
			name: "upstream_vhost_set",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						Locations: []Location{
							{
								Path:          "/coffee",
								UpstreamVhost: "example.internal",
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/upstream-vhost": "example.internal",
					},
				},
			},
			description: "Should generate proxy_set_header Host with the annotation value when nginx.org/upstream-vhost is set",
			wantDirectives: []string{
				"proxy_set_header Host example.internal;",
			},
			unwantDirectives: []string{
				"proxy_set_header Host $host;",
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			err := tmpl.Execute(buf, tt.ingressCfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}

			ingConf := buf.String()

			for _, want := range tt.wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			for _, unwant := range tt.unwantDirectives {
				if strings.Contains(ingConf, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}

			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXUpstreamVhostGRPC(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)

	tests := []struct {
		name             string
		ingressCfg       IngressNginxConfig
		description      string
		wantDirectives   []string
		unwantDirectives []string
	}{
		{
			name: "upstream_vhost_set_grpc",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:             "cafe.example.com",
						ServerTokens:     "off",
						HasGRPCLocations: true,
						Locations: []Location{
							{
								Path:          "/coffee",
								UpstreamVhost: "example.internal",
								Upstream:      testUpstream,
								ProxyPass:     "grpc://test",
								GRPC:          true,
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/upstream-vhost": "example.internal",
					},
				},
			},
			description: "Should generate grpc_set_header Host with the annotation value when nginx.org/upstream-vhost is set on a GRPC location",
			wantDirectives: []string{
				"grpc_set_header Host example.internal;",
			},
			unwantDirectives: []string{
				"grpc_set_header Host $host;",
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			err := tmpl.Execute(buf, tt.ingressCfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}

			ingConf := buf.String()

			for _, want := range tt.wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			for _, unwant := range tt.unwantDirectives {
				if strings.Contains(ingConf, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}

			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXPlusUpstreamVhostGRPC(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)

	tests := []struct {
		name             string
		ingressCfg       IngressNginxConfig
		description      string
		wantDirectives   []string
		unwantDirectives []string
	}{
		{
			name: "upstream_vhost_set_grpc",
			ingressCfg: IngressNginxConfig{
				Servers: []Server{
					{
						Name:             "cafe.example.com",
						ServerTokens:     "off",
						HasGRPCLocations: true,
						Locations: []Location{
							{
								Path:          "/coffee",
								UpstreamVhost: "example.internal",
								Upstream:      testUpstream,
								ProxyPass:     "grpc://test",
								GRPC:          true,
							},
						},
					},
				},
				Ingress: Ingress{
					Name:      "cafe-ingress",
					Namespace: "default",
					Annotations: map[string]string{
						"nginx.org/upstream-vhost": "example.internal",
					},
				},
			},
			description: "Should generate grpc_set_header Host with the annotation value when nginx.org/upstream-vhost is set on a GRPC location",
			wantDirectives: []string{
				"grpc_set_header Host example.internal;",
			},
			unwantDirectives: []string{
				"grpc_set_header Host $host;",
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			buf := &bytes.Buffer{}
			err := tmpl.Execute(buf, tt.ingressCfg)
			if err != nil {
				t.Fatalf("Failed to execute template: %v", err)
			}

			ingConf := buf.String()

			for _, want := range tt.wantDirectives {
				if !strings.Contains(ingConf, want) {
					t.Errorf("want %q in generated config", want)
				}
			}

			for _, unwant := range tt.unwantDirectives {
				if strings.Contains(ingConf, unwant) {
					t.Errorf("unwant %q in generated config", unwant)
				}
			}

			snaps.MatchSnapshot(t, buf.String())
		})
	}
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithSSLCiphersDisabled(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	ingressCfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name:                   "test.example.com",
				SSL:                    true,
				SSLCiphers:             "",
				SSLPreferServerCiphers: false,
				Locations: []Location{
					{
						Path:      "/",
						Upstream:  testUpstream,
						ProxyPass: "http://test",
					},
				},
			},
		},
		Ingress: Ingress{
			Name:      "test-ingress",
			Namespace: "default",
		},
	}

	err := tmpl.Execute(buf, ingressCfg)
	t.Log(buf.String())
	if err != nil {
		t.Fatal(err)
	}

	unwantDirectives := []string{
		"ssl_ciphers",
		"ssl_prefer_server_ciphers",
	}

	ingConf := buf.String()
	for _, unwant := range unwantDirectives {
		if strings.Contains(ingConf, unwant) {
			t.Errorf("unwant %q in generated config", unwant)
		}
	}
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXWithPoliciesErrorReturnServer(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPoliciesErrorReturnServer)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	if !strings.Contains(bufString, "return 500;") {
		t.Error("want \"return 500;\" in generated server-level config")
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithPoliciesErrorReturnServer(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPoliciesErrorReturnServer)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	if !strings.Contains(bufString, "return 500;") {
		t.Error("want \"return 500;\" in generated server-level config")
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXWithPoliciesErrorReturnLocation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPoliciesErrorReturnLocation)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	if !strings.Contains(bufString, "return 500;") {
		t.Error("want \"return 500;\" in generated location-level config")
	}

	// Verify return 500 appears within the location block, not at server level.
	locIdx := strings.Index(bufString, `location "/tea"`)
	retIdx := strings.Index(bufString, "return 500;")
	if locIdx == -1 || retIdx == -1 || retIdx < locIdx {
		t.Error("\"return 500;\" should appear inside the location block, after \"location /tea\"")
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithPoliciesErrorReturnLocation(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	err := tmpl.Execute(buf, ingressCfgWithPoliciesErrorReturnLocation)
	if err != nil {
		t.Fatal(err)
	}

	bufString := buf.String()
	if !strings.Contains(bufString, "return 500;") {
		t.Error("want \"return 500;\" in generated location-level config")
	}

	// Verify return 500 appears within the location block, not at server level.
	locIdx := strings.Index(bufString, `location "/tea"`)
	retIdx := strings.Index(bufString, "return 500;")
	if locIdx == -1 || retIdx == -1 || retIdx < locIdx {
		t.Error("\"return 500;\" should appear inside the location block, after \"location /tea\"")
	}

	snaps.MatchSnapshot(t, bufString)
	t.Log(bufString)
}

func TestExecuteTemplate_ForIngressWithProxyEgressMTLSPolicy(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		newTmpl   func(t *testing.T) *template.Template
		wantLines []string
		notWant   []string
	}{
		{
			name:    "nginx",
			newTmpl: newNGINXIngressTmpl,
			wantLines: []string{
				"proxy_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
				"proxy_ssl_trusted_certificate /etc/nginx/secrets/default-egress-trusted-ca-secret;",
				`proxy_ssl_name "secure-app.example.com";`,
			},
			notWant: []string{
				"grpc_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
			},
		},
		{
			name:    "nginx-plus",
			newTmpl: newNGINXPlusIngressTmpl,
			wantLines: []string{
				"proxy_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
				"proxy_ssl_trusted_certificate /etc/nginx/secrets/default-egress-trusted-ca-secret;",
				`proxy_ssl_name "secure-app.example.com";`,
			},
			notWant: []string{
				"grpc_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
			},
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			cfg := newIngressConfigWithEgressMTLS(false)

			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()
			for _, want := range test.wantLines {
				if !strings.Contains(out, want) {
					t.Fatalf("want %q in generated config", want)
				}
			}

			for _, notWant := range test.notWant {
				if strings.Contains(out, notWant) {
					t.Fatalf("did not expect %q in generated config", notWant)
				}
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

func TestExecuteTemplate_ForIngressWithGRPCEgressMTLSPolicy(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		newTmpl   func(t *testing.T) *template.Template
		wantLines []string
		notWant   []string
	}{
		{
			name:    "nginx",
			newTmpl: newNGINXIngressTmpl,
			wantLines: []string{
				"grpc_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
				"grpc_ssl_trusted_certificate /etc/nginx/secrets/default-egress-trusted-ca-secret;",
				`grpc_ssl_name "secure-app.example.com";`,
			},
			notWant: []string{
				"proxy_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
			},
		},
		{
			name:    "nginx-plus",
			newTmpl: newNGINXPlusIngressTmpl,
			wantLines: []string{
				"grpc_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
				"grpc_ssl_trusted_certificate /etc/nginx/secrets/default-egress-trusted-ca-secret;",
				`grpc_ssl_name "secure-app.example.com";`,
			},
			notWant: []string{
				"proxy_ssl_certificate /etc/nginx/secrets/default-egress-mtls-secret;",
			},
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tmpl := test.newTmpl(t)
			buf := &bytes.Buffer{}
			cfg := newIngressConfigWithEgressMTLS(true)

			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			out := buf.String()
			for _, want := range test.wantLines {
				if !strings.Contains(out, want) {
					t.Fatalf("want %q in generated config", want)
				}
			}

			for _, notWant := range test.notWant {
				if strings.Contains(out, notWant) {
					t.Fatalf("did not expect %q in generated config", notWant)
				}
			}

			snaps.MatchSnapshot(t, out)
		})
	}
}

func newIngressConfigWithEgressMTLS(grpc bool) IngressNginxConfig {
	upstream := Upstream{
		Name: "ups",
		UpstreamServers: []UpstreamServer{
			{Address: "127.0.0.1:8443", MaxFails: 1, FailTimeout: "10s"},
		},
		UpstreamZoneSize: "256k",
	}

	return IngressNginxConfig{
		Ingress: Ingress{
			Name:      "ing",
			Namespace: "default",
		},
		Servers: []Server{
			{
				Name:         "example.com",
				ServerTokens: "on",
				StatusZone:   "example.com",
				Ports:        []int{80},
				SSLPorts:     []int{443},
				EgressMTLS: func() *version2.EgressMTLS {
					if grpc {
						return nil
					}

					return &version2.EgressMTLS{
						Certificate:    "/etc/nginx/secrets/default-egress-mtls-secret",
						CertificateKey: "/etc/nginx/secrets/default-egress-mtls-secret",
						TrustedCert:    "/etc/nginx/secrets/default-egress-trusted-ca-secret",
						VerifyServer:   true,
						VerifyDepth:    2,
						Protocols:      "TLSv1.2 TLSv1.3",
						Ciphers:        "HIGH:!aNULL:!MD5",
						SessionReuse:   false,
						ServerName:     true,
						SSLName:        "secure-app.example.com",
					}
				}(),
				Locations: []Location{
					{
						Path:        "/",
						ServiceName: "secure-app",
						Upstream:    upstream,
						ProxyPass:   "https://ups",
						SSL:         true,
						GRPC:        grpc,
						EgressMTLS: func() *version2.EgressMTLS {
							if !grpc {
								return nil
							}

							return &version2.EgressMTLS{
								Certificate:    "/etc/nginx/secrets/default-egress-mtls-secret",
								CertificateKey: "/etc/nginx/secrets/default-egress-mtls-secret",
								TrustedCert:    "/etc/nginx/secrets/default-egress-trusted-ca-secret",
								VerifyServer:   true,
								VerifyDepth:    2,
								Protocols:      "TLSv1.2 TLSv1.3",
								Ciphers:        "HIGH:!aNULL:!MD5",
								SessionReuse:   false,
								ServerName:     true,
								SSLName:        "secure-app.example.com",
							}
						}(),
					},
				},
			},
		},
		Upstreams: []Upstream{upstream},
	}
}

// newIngressConfigWithExternalAuth builds an Ingress config with an ExternalAuth
// policy at server or location scope, optionally including an OAuth2 signin URL.
func newIngressConfigWithExternalAuth(scope string, signinURL string) IngressNginxConfig {
	auth := &version2.ExternalAuth{
		URI: &version2.AuthURI{
			Service:      "oauth2-proxy",
			Upstream:     "ext_auth_default_oauth2-proxy",
			Path:         "/oauth2/auth",
			InternalPath: "/_external_auth/oauth2/auth",
		},
	}
	if signinURL != "" {
		auth.SigninURL = signinURL
		auth.SigninRedirectBasePath = "/oauth2"
	}

	server := Server{
		Name:         "cafe.example.com",
		ServerTokens: "off",
		StatusZone:   "cafe.example.com",
		Locations: []Location{
			{
				Path:      "/tea",
				Upstream:  testUpstream,
				ProxyPass: "http://test",
			},
		},
	}
	switch scope {
	case "server":
		server.ExternalAuth = auth
	case "location":
		server.Locations[0].ExternalAuth = auth
	}

	return IngressNginxConfig{
		Servers:   []Server{server},
		Upstreams: []Upstream{testUpstream},
		Ingress: Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"nginx.org/policies": "external-auth-policy",
			},
		},
	}
}

func TestExecuteTemplate_ForIngressWithExternalAuthSigninURL(t *testing.T) {
	t.Parallel()

	const signinURL = "/oauth2/start?rd=$scheme://$host$request_uri"
	wants := []string{
		fmt.Sprintf(`set $external_auth_signin_uri "%s";`, signinURL),
		`error_page 401 = @external_auth_signin;`,
		`location @external_auth_signin {`,
		`return 302 $external_auth_signin_uri;`,
	}

	cases := []struct {
		name             string
		scope            string
		signin           string
		wantHit          bool
		wantUnauthorized bool
		newTmpl          func(*testing.T) *template.Template
	}{
		{name: "nginx/server", scope: "server", signin: signinURL, wantHit: true, newTmpl: newNGINXIngressTmpl},
		{name: "nginx/location", scope: "location", signin: signinURL, wantHit: true, newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus/server", scope: "server", signin: signinURL, wantHit: true, newTmpl: newNGINXPlusIngressTmpl},
		{name: "nginx-plus/location", scope: "location", signin: signinURL, wantHit: true, newTmpl: newNGINXPlusIngressTmpl},
		// Guards that ExternalAuth without SigninURL still emits `auth_request` but no `error_page 401`.
		{name: "nginx/server/no-signin", scope: "server", signin: "", wantHit: false, newTmpl: newNGINXIngressTmpl},
		{name: "nginx/location/no-signin", scope: "location", signin: "", wantHit: false, wantUnauthorized: true, newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus/location/no-signin", scope: "location", signin: "", wantHit: false, wantUnauthorized: true, newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpl := tc.newTmpl(t)
			buf := &bytes.Buffer{}
			cfg := newIngressConfigWithExternalAuth(tc.scope, tc.signin)
			if got := hasExternalAuthSignin(cfg.Servers[0]); got != tc.wantHit {
				t.Errorf("hasExternalAuthSignin() = %v, want %v", got, tc.wantHit)
			}
			if got := hasExternalAuthNoSignin(cfg.Servers[0]); got != tc.wantUnauthorized {
				t.Errorf("hasExternalAuthNoSignin() = %v, want %v", got, tc.wantUnauthorized)
			}
			if err := tmpl.Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			got := buf.String()

			if !strings.Contains(got, `auth_request "/_external_auth/oauth2/auth";`) {
				t.Errorf("want auth_request directive in rendered config\n---\n%s", got)
			}

			hasSigninRedirect := true
			for _, want := range wants {
				hasSigninRedirect = hasSigninRedirect && strings.Contains(got, want)
			}
			switch {
			case tc.wantHit && !hasSigninRedirect:
				t.Errorf("want ExternalAuth signin redirect in rendered config\n---\n%s", got)
			case !tc.wantHit && strings.Contains(got, "@external_auth_signin"):
				t.Errorf("did not want ExternalAuth signin redirect when SigninURL is empty\n---\n%s", got)
			}
			if gotUnauthorized := strings.Contains(got, "error_page 401 = @external_auth_unauthorized;"); gotUnauthorized != tc.wantUnauthorized {
				t.Errorf("external auth unauthorized handler present = %v, want %v\n---\n%s", gotUnauthorized, tc.wantUnauthorized, got)
			}

			snaps.MatchSnapshot(t, got)
		})
	}
}

func TestExecuteTemplate_ForIngressWithExternalAuthHeaders(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := IngressNginxConfig{
				Servers: []Server{
					{
						Name:         "cafe.example.com",
						ServerTokens: "off",
						StatusZone:   "cafe.example.com",
						Locations: []Location{
							{
								Path:      "/tea",
								Upstream:  testUpstream,
								ProxyPass: "http://test",
								ExternalAuth: &version2.ExternalAuth{
									URI: &version2.AuthURI{
										Service:      "oauth2-proxy",
										Upstream:     "ext_auth_default_oauth2-proxy",
										Path:         "/oauth2/auth",
										InternalPath: "/_external_auth/oauth2/auth",
									},
								},
							},
							{
								Path:                 "/_external_auth/oauth2/auth",
								Internal:             true,
								DisableWAF:           true,
								ProxyPass:            "http://ext_auth_default_oauth2-proxy/oauth2/auth",
								ProxyPassRequestBody: "off",
								ClientMaxBodySize:    "0",
								ProxySetHeaders: []version2.Header{
									{Name: "Content-Length", Value: "0"},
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
							},
						},
					},
				},
				Upstreams: []Upstream{
					testUpstream,
					{
						Name: "ext_auth_default_oauth2-proxy",
						UpstreamServers: []UpstreamServer{
							{Address: "10.0.0.40:4180"},
						},
					},
				},
			}
			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			got := buf.String()

			for _, wantHeader := range []string{
				`proxy_set_header Content-Length "0";`,
				`proxy_set_header X-Scheme "$scheme";`,
				`proxy_set_header X-Forwarded-Prefix "";`,
				`proxy_set_header X-Forwarded-URI "$request_uri";`,
				`proxy_set_header X-Forwarded-Method "$request_method";`,
				`proxy_set_header X-Original-URI "$request_uri";`,
			} {
				if !strings.Contains(got, wantHeader) {
					t.Errorf("want %q in rendered config\n---\n%s", wantHeader, got)
				}
			}

			snaps.MatchSnapshot(t, got)
		})
	}
}

func TestExecuteTemplate_QuotesIngressLocationPath(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := newIngressConfigWithExternalAuth("location", "")
			cfg.Servers[0].Locations[0].Path = "/#literal"
			cfg.Servers[0].Locations[0].RewriteTarget = "/new"
			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(buf.String(), `location "/#literal" {`) {
				t.Errorf("location path was not safely quoted:\n%s", buf.String())
			}
			if !strings.Contains(buf.String(), `rewrite "/#literal" /new break;`) {
				t.Errorf("rewrite pattern was not safely quoted:\n%s", buf.String())
			}
		})
	}
}

// TestExecuteTemplate_ForIngressForNGINXPlusRendersPreEscapedRealmVerbatim
// guards the pre-escaped half of the escaping contract documented in
// internal/validation/nginx.go.
//
// The nginx.com/jwt-realm annotation is admitted by validAnnotationValueRegex,
// which rejects an unescaped '"' but accepts '\"'. The value is therefore
// already escaped for NGINX and is quoted plainly so that NGINX unescapes it.
// Rendering it with printf "%q" would escape the backslashes a second time and
// change the realm NGINX serves. The token must stay unquoted, because NGINX
// only strips quotes from the start of a token, so token="$http_token" would
// leave the quotes in the compiled value.
func TestExecuteTemplate_ForIngressForNGINXPlusRendersPreEscapedRealmVerbatim(t *testing.T) {
	t.Parallel()

	cfg := IngressNginxConfig{
		Servers: []Server{
			{
				Name:       "test.example.com",
				StatusZone: "test.example.com",
				JWTAuth: &JWTAuth{
					Key:   "/etc/nginx/secrets/default-jwk",
					Realm: `My \"API\"`,
					Token: "$http_token",
				},
				Locations: []Location{
					{Path: "/tea", Upstream: testUpstream, ProxyPass: "http://test"},
				},
			},
		},
		Upstreams: []Upstream{testUpstream},
		Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
	}

	buf := &bytes.Buffer{}
	if err := newNGINXPlusIngressTmpl(t).Execute(buf, cfg); err != nil {
		t.Fatal(err)
	}

	want := `auth_jwt "My \"API\"" token=$http_token;`
	if got := buf.String(); !strings.Contains(got, want) {
		t.Errorf("pre-escaped realm was not rendered verbatim; want %q in:\n%s", want, got)
	}
}

// TestExecuteTemplate_ForIngressWithPercentEncodedPath renders a path holding
// two percent-encoded characters through both ingress templates. The location
// directive used to be written as
//
//	location {{ makeLocationPath $location $.Ingress.Annotations | printf }}
//
// and `printf` with a single argument is fmt.Sprintf with that argument as the
// format string, so "/tea%20cup%2Fsaucer" was emitted as
// "/tea%!c(MISSING)up%!F(MISSING)saucer". Nothing in the fixtures had a '%' in a
// path, so the corruption went unnoticed. Ingress path validation permits '%',
// so this asserts the path survives rendering intact.
func TestExecuteTemplate_ForIngressWithPercentEncodedPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	const path = "/tea%20cup%2Fsaucer"

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{
					{
						Name:       "test.example.com",
						StatusZone: "test.example.com",
						Locations: []Location{
							{
								Path:          path,
								Upstream:      testUpstream,
								ProxyPass:     "http://test",
								RewriteTarget: "/brew%20fast",
							},
						},
					},
				},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			got := buf.String()
			for _, want := range []string{
				`location "/tea%20cup%2Fsaucer" {`,
				`rewrite "/tea%20cup%2Fsaucer" /brew%20fast break;`,
			} {
				if !strings.Contains(got, want) {
					t.Errorf("want %q in generated config:\n%s", want, got)
				}
			}
			if strings.Contains(got, "MISSING") || strings.Contains(got, "%!") {
				t.Errorf("percent-encoded path was consumed as a printf verb:\n%s", got)
			}
		})
	}
}

// TestExecuteTemplate_ForIngressWithBackslashPath renders a path ending in a
// backslash through both ingress templates. Ingress path validation permits '\',
// and the location directive used to wrap the path in bare quotes, so the
// backslash escaped the generated closing quote:
//
//	location "/foo\" {
//
// NGINX then reads past the brace looking for the closing quote and the
// configuration fails to load. The path must arrive as one quoted argument.
func TestExecuteTemplate_ForIngressWithBackslashPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := IngressNginxConfig{
				Servers: []Server{
					{
						Name:       "test.example.com",
						StatusZone: "test.example.com",
						Locations: []Location{
							{Path: `/foo\`, Upstream: testUpstream, ProxyPass: "http://test"},
						},
					},
				},
				Upstreams: []Upstream{testUpstream},
				Ingress:   Ingress{Name: "cafe-ingress", Namespace: "default"},
			}

			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, cfg); err != nil {
				t.Fatal(err)
			}

			got := buf.String()
			if want := `location "/foo\\" {`; !strings.Contains(got, want) {
				t.Errorf("want %q in generated config:\n%s", want, got)
			}
			if strings.Contains(got, `location "/foo\" {`) {
				t.Error("the backslash escaped the closing quote of the location argument")
			}
		})
	}
}

// ingressCfgProxyHTTPVersion exercises every rendering branch of proxy_http_version in one
// server: unset (directive omitted), 1.0 ("Connection: close"), 1.1, 2 (hop-by-hop headers
// suppressed), a websocket location on HTTP/1.0 ("Connection: close" only), a websocket
// location on HTTP/1.1 (Upgrade/Connection emitted) and a websocket location on HTTP/2
// (suppressed). Keepalive is set so that the 1.0 locations would otherwise render the
// keep-alive `Connection ""` header.
var ingressCfgProxyHTTPVersion = IngressNginxConfig{
	Servers: []Server{
		{
			Name:         "cafe.example.com",
			ServerTokens: "off",
			StatusZone:   "cafe.example.com",
			Locations: []Location{
				{
					Path:                "/unset",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
				},
				{
					Path:                "/http-1-0",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
					ProxyHTTPVersion:    "1.0",
				},
				{
					Path:                "/http-1-1",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
					ProxyHTTPVersion:    "1.1",
				},
				{
					Path:                "/http-2",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
					ProxyHTTPVersion:    "2",
				},
				{
					Path:                "/websocket-http-1-0",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
					ProxyHTTPVersion:    "1.0",
					Websocket:           true,
				},
				{
					Path:                "/websocket-http-1-1",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
					ProxyHTTPVersion:    "1.1",
					Websocket:           true,
				},
				{
					Path:                "/websocket-http-2",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					ProxyPass:           "http://test",
					ProxyHTTPVersion:    "2",
					Websocket:           true,
				},
				{
					Path:                "/grpc",
					Upstream:            testUpstreamWithKeepalive,
					ProxyConnectTimeout: "10s",
					ProxyReadTimeout:    "10s",
					ProxySendTimeout:    "10s",
					ClientMaxBodySize:   "2m",
					GRPC:                true,
				},
			},
			HasGRPCLocations: true,
		},
	},
	Upstreams: []Upstream{testUpstreamWithKeepalive},
	Ingress: Ingress{
		Name:      "cafe-ingress",
		Namespace: "default",
	},
}

func TestExecuteTemplate_ForIngressForNGINXWithProxyHTTPVersion(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXIngressTmpl(t)
	buf := &bytes.Buffer{}

	if err := tmpl.Execute(buf, ingressCfgProxyHTTPVersion); err != nil {
		t.Fatal(err)
	}
	t.Log(buf.String())

	assertProxyHTTPVersionRendering(t, buf.String())
	snaps.MatchSnapshot(t, buf.String())
}

func TestExecuteTemplate_ForIngressForNGINXPlusWithProxyHTTPVersion(t *testing.T) {
	t.Parallel()

	tmpl := newNGINXPlusIngressTmpl(t)
	buf := &bytes.Buffer{}

	if err := tmpl.Execute(buf, ingressCfgProxyHTTPVersion); err != nil {
		t.Fatal(err)
	}
	t.Log(buf.String())

	assertProxyHTTPVersionRendering(t, buf.String())
	snaps.MatchSnapshot(t, buf.String())
}

// assertProxyHTTPVersionRendering checks the invariants that the snapshot alone would not make
// obvious: the directive is never emitted with an empty argument, an unset version omits it
// entirely, and HTTP/2 locations carry no hop-by-hop headers (RFC 9113 8.2.2).
func assertProxyHTTPVersionRendering(t *testing.T, conf string) {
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

	unsetLocation := locationBlock(t, conf, `location "/unset"`)
	if strings.Contains(unsetLocation, "proxy_http_version") {
		t.Errorf("an unset version must omit the directive, got:\n%s", unsetLocation)
	}

	// grpc_pass locations never render proxy_http_version at all.
	grpcLocation := locationBlock(t, conf, `location "/grpc"`)
	if strings.Contains(grpcLocation, "proxy_http_version") {
		t.Errorf("gRPC locations must not render proxy_http_version, got:\n%s", grpcLocation)
	}

	for _, path := range []string{`location "/http-2"`, `location "/websocket-http-2"`} {
		block := locationBlock(t, conf, path)
		for _, unwanted := range []string{"proxy_set_header Connection", "proxy_set_header Upgrade"} {
			if strings.Contains(block, unwanted) {
				t.Errorf("%s must not contain %q over HTTP/2, got:\n%s", path, unwanted, block)
			}
		}
	}

	// HTTP/1.0 has no keep-alive or Upgrade, so the connection is closed explicitly and nothing
	// else is sent, even for keepalive upstreams and websocket services.
	for _, path := range []string{`location "/http-1-0"`, `location "/websocket-http-1-0"`} {
		block := locationBlock(t, conf, path)
		if !strings.Contains(block, "proxy_set_header Connection close;") {
			t.Errorf("%s must contain %q over HTTP/1.0, got:\n%s", path, "proxy_set_header Connection close;", block)
		}
		for _, unwanted := range []string{`proxy_set_header Connection "";`, "proxy_set_header Upgrade", "$connection_upgrade"} {
			if strings.Contains(block, unwanted) {
				t.Errorf("%s must not contain %q over HTTP/1.0, got:\n%s", path, unwanted, block)
			}
		}
	}

	wsLocation := locationBlock(t, conf, `location "/websocket-http-1-1"`)
	for _, want := range []string{"proxy_set_header Upgrade $http_upgrade;", "proxy_set_header Connection $connection_upgrade;"} {
		if !strings.Contains(wsLocation, want) {
			t.Errorf("want %q in the HTTP/1.1 websocket location, got:\n%s", want, wsLocation)
		}
	}
}

// locationBlock returns the text of the location block starting at header, up to the start of
// the next location block. It is a crude but sufficient way of scoping directive assertions.
func locationBlock(t *testing.T, conf string, header string) string {
	t.Helper()

	start := strings.Index(conf, header)
	if start == -1 {
		t.Fatalf("no %s in generated config", header)
	}

	rest := conf[start+len(header):]
	if end := strings.Index(rest, "\tlocation "); end != -1 {
		return rest[:end]
	}
	return rest
}

const (
	acmeChallengeTestPath     = "/.well-known/acme-challenge/tok"
	acmeChallengeTestHeader   = `location = "/.well-known/acme-challenge/tok" {`
	acmeChallengeRedirectExpr = `if ($uri ~ "^/\.well-known/acme-challenge/")`
)

// acmeChallengeIngressLocation returns a fresh Exact-path ACME HTTP-01 challenge location.
func acmeChallengeIngressLocation() Location {
	return Location{
		Path:                "= " + acmeChallengeTestPath,
		ServiceName:         "cm-acme-http-solver-abcde",
		Upstream:            testUpstream,
		ProxyConnectTimeout: "10s",
		ProxyReadTimeout:    "10s",
		ProxySendTimeout:    "10s",
		ClientMaxBodySize:   "1m",
		ProxyPass:           "http://test",
		ACMEChallenge:       true,
	}
}

// acmeChallengeIngressCfg returns a copy of ingressCfg whose single server has an active challenge
// and serves loc followed by a plain "/tea" location. The server and its locations are built
// fresh so the shared package-level fixture is never mutated by tests running in parallel.
func acmeChallengeIngressCfg(loc Location) IngressNginxConfig {
	cfg := ingressCfg
	server := ingressCfg.Servers[0]
	server.ACMEChallengeActive = true
	server.Locations = []Location{
		loc,
		{
			Path:                "/tea",
			ServiceName:         "tea-svc",
			Upstream:            testUpstreamWithKeepalive,
			ProxyConnectTimeout: "10s",
			ProxyReadTimeout:    "10s",
			ProxySendTimeout:    "10s",
			ClientMaxBodySize:   "2m",
			ProxyPass:           "http://test",
		},
	}
	cfg.Servers = []Server{server}
	return cfg
}

func executeIngressTmpl(t *testing.T, tmpl *template.Template, cfg IngressNginxConfig) string {
	t.Helper()
	buf := &bytes.Buffer{}
	if err := tmpl.Execute(buf, cfg); err != nil {
		t.Fatalf("Failed to execute template: %v", err)
	}
	return buf.String()
}

func assertCount(t *testing.T, text, substr string, want int) {
	t.Helper()
	if got := strings.Count(text, substr); got != want {
		t.Errorf("want %d occurrences of %q, got %d in:\n%s", want, substr, got, text)
	}
}

var ingressTemplates = []struct {
	name    string
	newTmpl func(t *testing.T) *template.Template
	plus    bool
}{
	{name: "nginx", newTmpl: newNGINXIngressTmpl},
	{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl, plus: true},
}

func TestExecuteTemplatesForACMEChallengeSSLRedirect(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := acmeChallengeIngressCfg(acmeChallengeIngressLocation())
			conf := executeIngressTmpl(t, tt.newTmpl(t), cfg)

			assertCount(t, conf, acmeChallengeRedirectExpr, 1)
			assertCount(t, conf, `^/\\.well-known`, 0)
			assertCount(t, conf, "set $redirect 0;", 2)
			assertCount(t, conf, "set $redirect 1;", 1)
			assertCount(t, conf, "if ($redirect = 1) {", 1)
			assertCount(t, conf, "return 301 https://$host:443$request_uri;", 1)
			assertCount(t, conf, "if ($request_uri = ", 0)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

func TestExecuteTemplatesForACMEChallengeSSLRedirectWithHealthStatus(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := acmeChallengeIngressCfg(acmeChallengeIngressLocation())
			cfg.Servers[0].HealthStatus = true
			cfg.Servers[0].HealthStatusURI = "/nginx-health"
			conf := executeIngressTmpl(t, tt.newTmpl(t), cfg)

			assertCount(t, conf, acmeChallengeRedirectExpr, 1)
			assertCount(t, conf, `if ($request_uri = "/nginx-health") {`, 1)
			assertCount(t, conf, "set $redirect 0;", 3)
			assertCount(t, conf, "set $redirect 1;", 1)
			assertCount(t, conf, "if ($redirect = 1) {", 1)
			assertCount(t, conf, "return 301 https://$host:443$request_uri;", 1)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

func TestExecuteTemplatesForACMEChallengeRedirectToHTTPS(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := acmeChallengeIngressCfg(acmeChallengeIngressLocation())
			cfg.Servers[0].SSLRedirect = false
			cfg.Servers[0].RedirectToHTTPS = true
			conf := executeIngressTmpl(t, tt.newTmpl(t), cfg)

			assertCount(t, conf, acmeChallengeRedirectExpr, 1)
			assertCount(t, conf, "set $redirect_to_https 0;", 2)
			assertCount(t, conf, "if ($http_x_forwarded_proto = 'http') {\n\t\tset $redirect_to_https 1;\n\t}", 1)
			assertCount(t, conf, "if ($redirect_to_https = 1) {\n\t\treturn 301 https://$host$request_uri;\n\t}", 1)
			assertCount(t, conf, "return 301 https://$host$request_uri;", 1)
			assertCount(t, conf, "$redirect ", 0)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

// TestExecuteTemplatesForACMEChallengeWithBasicAuth sets server and location basic auth plus a
// location snippet that would re-add auth_basic, and checks the challenge location replaces all of
// it with a single "auth_basic off;" in both the HTTP and gRPC branches.
func TestExecuteTemplatesForACMEChallengeWithBasicAuth(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		for _, grpc := range []bool{false, true} {
			name := tt.name + "/http"
			if grpc {
				name = tt.name + "/grpc"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				loc := acmeChallengeIngressLocation()
				loc.GRPC = grpc
				loc.BasicAuth = &BasicAuth{Realm: "location realm", Secret: "/etc/nginx/secrets/location-htpasswd"}
				loc.LocationSnippets = []string{`auth_basic "x";`}
				loc.ExternalAuth = &version2.ExternalAuth{URI: &version2.AuthURI{InternalPath: "/_external_auth/loc"}}
				cfg := acmeChallengeIngressCfg(loc)
				cfg.Servers[0].BasicAuth = &BasicAuth{Realm: "server realm", Secret: "/etc/nginx/secrets/server-htpasswd"}
				cfg.Servers[0].ExternalAuth = &version2.ExternalAuth{URI: &version2.AuthURI{InternalPath: "/_external_auth/server"}}
				conf := executeIngressTmpl(t, tt.newTmpl(t), cfg)

				block := locationBlock(t, conf, acmeChallengeTestHeader)
				assertCount(t, block, "auth_basic off;", 1)
				assertCount(t, block, "auth_request off;", 1)
				assertCount(t, block, `auth_basic "`, 0)
				assertCount(t, block, "auth_basic_user_file", 0)
				assertCount(t, block, `auth_request "/`, 0)
				assertCount(t, block, "error_page 401 = @external_auth", 0)
				if tt.plus {
					assertCount(t, block, "auth_jwt off;", 1)
					assertCount(t, block, "auth_oidc off;", 1)
				} else {
					assertCount(t, conf, "auth_jwt", 0)
					assertCount(t, conf, "auth_oidc", 0)
				}

				// Server-level auth is kept so the rest of the host stays protected.
				assertCount(t, conf, `auth_basic "server realm";`, 1)
				assertCount(t, conf, `auth_request "/_external_auth/server";`, 1)
				tea := locationBlock(t, conf, `location "/tea" {`)
				assertCount(t, tea, "auth_basic off;", 0)
				assertCount(t, tea, "auth_request off;", 0)
				snaps.MatchSnapshot(t, conf)
			})
		}
	}
}

func TestExecuteTemplatesForACMEChallengeWithJWT(t *testing.T) {
	t.Parallel()
	for _, grpc := range []bool{false, true} {
		name := "http"
		if grpc {
			name = "grpc"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			loc := acmeChallengeIngressLocation()
			loc.GRPC = grpc
			loc.JWTAuth = &JWTAuth{
				Key:                  "/etc/nginx/secrets/location-key.jwk",
				Realm:                "location realm",
				Token:                "$cookie_auth_token",
				RedirectLocationName: "@login_url-default-cafe-ingress",
			}
			loc.OIDCProviderName = "oidc_default_provider"
			cfg := acmeChallengeIngressCfg(loc)
			cfg.Servers[0].OIDCProviderName = "oidc_default_provider"
			conf := executeIngressTmpl(t, newNGINXPlusIngressTmpl(t), cfg)

			block := locationBlock(t, conf, acmeChallengeTestHeader)
			assertCount(t, block, "auth_jwt off;", 1)
			assertCount(t, block, "auth_oidc off;", 1)
			assertCount(t, block, "auth_basic off;", 1)
			assertCount(t, block, "auth_request off;", 1)
			for _, unwanted := range []string{`auth_jwt "`, "auth_jwt_key_file", "error_page 401 @login_url", "auth_oidc oidc_default_provider;"} {
				assertCount(t, block, unwanted, 0)
			}

			// Server-level JWT and OIDC stay in place.
			assertCount(t, conf, `auth_jwt "closed site" token=$cookie_auth_token;`, 1)
			assertCount(t, conf, "auth_oidc oidc_default_provider;", 1)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

// TestExecuteTemplatesForACMEChallengeMergeable renders a master server with minion locations,
// one of which is the challenge, and checks only the flagged minion location is exempted.
func TestExecuteTemplatesForACMEChallengeMergeable(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			challenge := acmeChallengeIngressLocation()
			challenge.MinionIngress = &Ingress{
				Name:        "cm-acme-http-solver-abcde",
				Namespace:   "default",
				Annotations: map[string]string{"nginx.org/mergeable-ingress-type": "minion"},
			}
			challenge.BasicAuth = &BasicAuth{Realm: "minion realm", Secret: "/etc/nginx/secrets/minion-htpasswd"}
			challenge.JWTAuth = &JWTAuth{Key: "/etc/nginx/secrets/minion-key.jwk", Realm: "minion realm"}

			cfg := acmeChallengeIngressCfg(challenge)
			cfg.Ingress.Annotations = map[string]string{"nginx.org/mergeable-ingress-type": "master"}
			cfg.Servers[0].BasicAuth = &BasicAuth{Realm: "master realm", Secret: "/etc/nginx/secrets/master-htpasswd"}
			tea := cfg.Servers[0].Locations[1]
			tea.MinionIngress = &Ingress{
				Name:        "tea-minion",
				Namespace:   "default",
				Annotations: map[string]string{"nginx.org/mergeable-ingress-type": "minion"},
			}
			tea.BasicAuth = &BasicAuth{Realm: "tea realm", Secret: "/etc/nginx/secrets/tea-htpasswd"}
			cfg.Servers[0].Locations = []Location{cfg.Servers[0].Locations[0], tea}
			conf := executeIngressTmpl(t, tt.newTmpl(t), cfg)

			assertCount(t, conf, acmeChallengeRedirectExpr, 1)
			block := locationBlock(t, conf, acmeChallengeTestHeader)
			assertCount(t, block, "# location for minion default/cm-acme-http-solver-abcde", 1)
			assertCount(t, block, "auth_basic off;", 1)
			assertCount(t, block, `auth_basic "`, 0)
			if tt.plus {
				assertCount(t, block, "auth_jwt off;", 1)
				assertCount(t, block, `auth_jwt "`, 0)
			}

			teaBlock := locationBlock(t, conf, `location "/tea" {`)
			assertCount(t, teaBlock, `auth_basic "tea realm";`, 1)
			assertCount(t, teaBlock, "auth_basic off;", 0)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

func TestExecuteTemplatesForIngressRedirectNoChallengeUnchanged(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := acmeChallengeIngressCfg(Location{
				Path:                "/coffee",
				ServiceName:         "coffee-svc",
				Upstream:            testUpstream,
				ProxyConnectTimeout: "10s",
				ProxyReadTimeout:    "10s",
				ProxySendTimeout:    "10s",
				ClientMaxBodySize:   "1m",
				ProxyPass:           "http://test",
			})
			cfg.Servers[0].ACMEChallengeActive = false
			cfg.Servers[0].RedirectToHTTPS = true
			conf := executeIngressTmpl(t, tt.newTmpl(t), cfg)

			assertCount(t, conf, "acme-challenge", 0)
			assertCount(t, conf, "redirect_to_https", 0)
			assertCount(t, conf, "$redirect", 0)
			assertCount(t, conf, "auth_basic off;", 0)
			assertCount(t, conf, "if ($scheme = http) {\n\t\treturn 301 https://$host:443$request_uri;\n\t}", 1)
			assertCount(t, conf, "if ($http_x_forwarded_proto = 'http') {\n\t\treturn 301 https://$host$request_uri;\n\t}", 1)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

const (
	clZoneCafePerClient = "pol_cl_default_per-client_ing_default_cafe-ingress_666c983e93f9457d8016308ec730332d1bb1d990f59522a4e5a63f264620399a"
	clZoneCafeTotal     = "pol_cl_default_downloads-total_ing_default_cafe-ingress_11239872d178729acc9e5aeaf7fc001a0ffd878c922330be43712b9b3be043a7"
	clZoneCafeMaster    = "pol_cl_default_per-client_ing_default_cafe-master_666c983e93f9457d8016308ec730332d1bb1d990f59522a4e5a63f264620399a"
	clZoneCoffeeMinion  = "pol_cl_coffee_coffee-strict_ing_default_cafe-master_ing_coffee_coffee-minion_666c983e93f9457d8016308ec730332d1bb1d990f59522a4e5a63f264620399a"
)

func connectionLimitIngressLocation(path string) Location {
	return Location{
		Path:                path,
		ServiceName:         strings.TrimPrefix(path, "/") + "-svc",
		Upstream:            testUpstream,
		ProxyConnectTimeout: "10s",
		ProxyReadTimeout:    "10s",
		ProxySendTimeout:    "10s",
		ClientMaxBodySize:   "1m",
		ProxyPass:           "http://test",
	}
}

var ingressCfgWithConnectionLimit = IngressNginxConfig{
	Ingress: Ingress{Name: "cafe-ingress", Namespace: "default"},
	Servers: []Server{
		{
			Name:             "cafe.example.com",
			ServerTokens:     "off",
			StatusZone:       "cafe.example.com",
			LimitConnOptions: version2.LimitConnOptions{LogLevel: "error", RejectCode: 503},
			LimitConns: []version2.LimitConn{
				{ZoneName: clZoneCafePerClient, Connections: 10},
				{ZoneName: clZoneCafeTotal, Connections: 200},
			},
			Locations: []Location{connectionLimitIngressLocation("/tea")},
		},
	},
	LimitConnZones: []version2.LimitConnZone{
		{Key: "${binary_remote_addr}", ZoneName: clZoneCafePerClient, ZoneSize: "10m"},
		{Key: "total", ZoneName: clZoneCafeTotal, ZoneSize: "10m"},
	},
}

// ingressCfgWithConnectionLimitMinions is the merged configuration of a master with a limit, a minion
// with its own limit, a minion without one, and an ACME challenge location.
var ingressCfgWithConnectionLimitMinions = func() IngressNginxConfig {
	coffee := connectionLimitIngressLocation("/coffee")
	coffee.MinionIngress = &Ingress{Name: "coffee-minion", Namespace: "coffee"}
	coffee.LimitConnOptions = version2.LimitConnOptions{DryRun: true, LogLevel: "warn", RejectCode: 429}
	coffee.LimitConns = []version2.LimitConn{{ZoneName: clZoneCoffeeMinion, Connections: 2}}

	tea := connectionLimitIngressLocation("/tea")
	tea.MinionIngress = &Ingress{Name: "tea-minion", Namespace: "tea"}
	tea.LimitConnOptions = version2.LimitConnOptions{DryRun: true, LogLevel: "warn", RejectCode: 429}

	return IngressNginxConfig{
		Ingress: Ingress{Name: "cafe-master", Namespace: "default", Annotations: map[string]string{"nginx.org/mergeable-ingress-type": "master"}},
		Servers: []Server{
			{
				Name:                "cafe.example.com",
				ServerTokens:        "off",
				StatusZone:          "cafe.example.com",
				ACMEChallengeActive: true,
				LimitConnOptions:    version2.LimitConnOptions{LogLevel: "error", RejectCode: 503},
				LimitConns:          []version2.LimitConn{{ZoneName: clZoneCafeMaster, Connections: 10}},
				Locations:           []Location{coffee, tea, acmeChallengeIngressLocation()},
			},
		},
		LimitConnZones: []version2.LimitConnZone{
			{Key: "${binary_remote_addr}", ZoneName: clZoneCafeMaster, ZoneSize: "10m"},
			{Key: "${binary_remote_addr}", ZoneName: clZoneCoffeeMinion, ZoneSize: "1m"},
		},
	}
}()

// serverDirectives returns the text of the first server block up to its first location.
func serverDirectives(t *testing.T, conf string) string {
	t.Helper()

	start := strings.Index(conf, "server {")
	end := strings.Index(conf, "\tlocation ")
	if start == -1 || end < start {
		t.Fatalf("no server block with a location in generated config:\n%s", conf)
	}
	return conf[start:end]
}

// assertLimitConnLines checks that the limit_conn directives of block, other than limit_conn_zone, are exactly want.
func assertLimitConnLines(t *testing.T, name, block string, want []string) {
	t.Helper()

	var got []string
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "limit_conn") && !strings.HasPrefix(line, "limit_conn_zone") {
			got = append(got, line)
		}
	}
	if !slices.Equal(want, got) {
		t.Errorf("%s: want limit_conn directives %q, got %q", name, want, got)
	}
}

func TestExecuteTemplatesForIngressWithConnectionLimit(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conf := executeIngressTmpl(t, tt.newTmpl(t), ingressCfgWithConnectionLimit)

			assertCount(t, conf, "limit_conn_zone ${binary_remote_addr} zone="+clZoneCafePerClient+":10m;", 1)
			assertCount(t, conf, "limit_conn_zone total zone="+clZoneCafeTotal+":10m;", 1)
			assertLimitConnLines(t, "server", serverDirectives(t, conf), []string{
				"limit_conn_dry_run off;",
				"limit_conn_log_level error;",
				"limit_conn_status 503;",
				"limit_conn " + clZoneCafePerClient + " 10;",
				"limit_conn " + clZoneCafeTotal + " 200;",
			})
			assertLimitConnLines(t, "/tea", locationBlock(t, conf, `location "/tea" {`), nil)
			snaps.MatchSnapshot(t, conf)
		})
	}
}

func TestExecuteTemplatesForIngressWithConnectionLimitMinions(t *testing.T) {
	t.Parallel()
	for _, tt := range ingressTemplates {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conf := executeIngressTmpl(t, tt.newTmpl(t), ingressCfgWithConnectionLimitMinions)

			assertCount(t, conf, "limit_conn_zone ${binary_remote_addr} zone="+clZoneCafeMaster+":10m;", 1)
			assertCount(t, conf, "limit_conn_zone ${binary_remote_addr} zone="+clZoneCoffeeMinion+":1m;", 1)
			assertLimitConnLines(t, "server", serverDirectives(t, conf), []string{
				"limit_conn_dry_run off;",
				"limit_conn_log_level error;",
				"limit_conn_status 503;",
				"limit_conn " + clZoneCafeMaster + " 10;",
			})
			assertLimitConnLines(t, "/coffee", locationBlock(t, conf, `location "/coffee" {`), []string{
				"limit_conn_dry_run on;",
				"limit_conn_log_level warn;",
				"limit_conn_status 429;",
				"limit_conn " + clZoneCoffeeMinion + " 2;",
			})
			assertLimitConnLines(t, "/tea", locationBlock(t, conf, `location "/tea" {`), nil)
			assertLimitConnLines(t, "challenge", locationBlock(t, conf, acmeChallengeTestHeader), []string{"limit_conn_dry_run on;"})
			snaps.MatchSnapshot(t, conf)
		})
	}
}

// TestExecuteTemplate_ForIngressWithAuthResponseHeaders covers the Ingress rendering of the ExternalAuth response
// headers design: a pair of directives per listed name, grpc_set_header for gRPC backends, nothing for locations
// without a list, unchanged auth_request handling, and a @custom_default_backend that removes the names and never
// reads the captured values.
func TestExecuteTemplate_ForIngressWithAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	tenantUUID := version2.AuthResponseHeader{Name: "Tenant-UUID", Variable: "$auth_resp_tenant_uuid", Source: "$upstream_http_tenant_uuid"}
	sessionID := version2.AuthResponseHeader{Name: "X-Session-ID", Variable: "$auth_resp_x_session_id", Source: "$upstream_http_x_session_id"}
	newCfg := func() IngressNginxConfig {
		cfg := newIngressConfigWithExternalAuth("location", "")
		server := &cfg.Servers[0]
		tea := server.Locations[0]
		tea.AuthResponseHeaders = &version2.AuthResponseHeaders{Policy: "default/p", Headers: []version2.AuthResponseHeader{tenantUUID, sessionID}}

		grpc := Location{
			Path:                "/helloworld.Greeter",
			Upstream:            testUpstream,
			GRPC:                true,
			ExternalAuth:        tea.ExternalAuth,
			AuthResponseHeaders: &version2.AuthResponseHeaders{Policy: "default/p", Headers: []version2.AuthResponseHeader{tenantUUID}},
		}
		coffee := Location{Path: "/coffee", Upstream: testUpstream, ProxyPass: "http://test", ExternalAuth: tea.ExternalAuth}

		server.Locations = []Location{tea, grpc, coffee}
		server.HTTP2 = true
		server.CustomHTTPErrorCodes = []int{403}
		server.CustomHTTPErrorBackend = "ing_default_cafe-ingress_default-svc_80"
		server.AuthResponseHeaderNames = []string{"Tenant-UUID", "X-Session-ID"}
		return cfg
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
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, newCfg()); err != nil {
				t.Fatal(err)
			}
			conf := buf.String()

			tea := locationBlock(t, conf, `location "/tea" {`)
			assertCount(t, tea, "auth_request_set $auth_resp_tenant_uuid $upstream_http_tenant_uuid;", 1)
			assertCount(t, tea, "proxy_set_header Tenant-UUID $auth_resp_tenant_uuid;", 1)
			assertCount(t, tea, "auth_request_set $auth_resp_x_session_id $upstream_http_x_session_id;", 1)
			assertCount(t, tea, "proxy_set_header X-Session-ID $auth_resp_x_session_id;", 1)

			grpc := locationBlock(t, conf, `location "/helloworld.Greeter" {`)
			assertCount(t, grpc, "auth_request_set $auth_resp_tenant_uuid $upstream_http_tenant_uuid;", 1)
			assertCount(t, grpc, "grpc_set_header Tenant-UUID $auth_resp_tenant_uuid;", 1)
			assertCount(t, grpc, "proxy_set_header Tenant-UUID", 0)

			// Unlisted headers stay behind: only listed names render, and only where a list applies.
			coffee := locationBlock(t, conf, `location "/coffee" {`)
			assertCount(t, coffee, "auth_request_set", 0)
			assertCount(t, conf, "auth_request_set", 3)

			// Rejections are unchanged: a list does not change the auth_request and 401 handling.
			if want, got := authLines(coffee), authLines(tea); len(want) == 0 || !slices.Equal(want, got) {
				t.Errorf("auth_request lines with a list %q, want %q", got, want)
			}

			// Shared default backend location: names removed, captured values never read.
			fallback := locationBlock(t, conf, "location @custom_default_backend {")
			assertCount(t, fallback, `proxy_set_header Tenant-UUID "";`, 1)
			assertCount(t, fallback, `proxy_set_header X-Session-ID "";`, 1)
			assertCount(t, fallback, "$auth_resp_", 0)

			snaps.MatchSnapshot(t, conf)
		})
	}
}

// TestExecuteTemplate_ForIngressWithStrippedAuthResponseHeaders covers the scenario "Client copies are removed": a
// location renders an empty header for each listed name that it does not forward, for proxy and gRPC backends.
func TestExecuteTemplate_ForIngressWithStrippedAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	sessionID := version2.AuthResponseHeader{Name: "X-Session-ID", Variable: "$auth_resp_x_session_id", Source: "$upstream_http_x_session_id"}
	newCfg := func() IngressNginxConfig {
		cfg := newIngressConfigWithExternalAuth("location", "")
		server := &cfg.Servers[0]
		tea := server.Locations[0]
		tea.StrippedAuthResponseHeaders = []string{"Tenant-UUID", "X-Session-ID"}

		grpc := Location{
			Path:                        "/helloworld.Greeter",
			Upstream:                    testUpstream,
			GRPC:                        true,
			StrippedAuthResponseHeaders: []string{"Tenant-UUID"},
		}
		coffee := Location{
			Path:                        "/coffee",
			Upstream:                    testUpstream,
			ProxyPass:                   "http://test",
			ExternalAuth:                tea.ExternalAuth,
			AuthResponseHeaders:         &version2.AuthResponseHeaders{Policy: "default/q", Headers: []version2.AuthResponseHeader{sessionID}},
			StrippedAuthResponseHeaders: []string{"Tenant-UUID"},
		}

		server.Locations = []Location{tea, grpc, coffee}
		server.HTTP2 = true
		return cfg
	}

	for _, test := range []struct {
		name    string
		newTmpl func(*testing.T) *template.Template
	}{
		{name: "nginx", newTmpl: newNGINXIngressTmpl},
		{name: "nginx-plus", newTmpl: newNGINXPlusIngressTmpl},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			buf := &bytes.Buffer{}
			if err := test.newTmpl(t).Execute(buf, newCfg()); err != nil {
				t.Fatal(err)
			}
			conf := buf.String()

			tea := locationBlock(t, conf, `location "/tea" {`)
			assertCount(t, tea, `proxy_set_header Tenant-UUID "";`, 1)
			assertCount(t, tea, `proxy_set_header X-Session-ID "";`, 1)

			grpc := locationBlock(t, conf, `location "/helloworld.Greeter" {`)
			assertCount(t, grpc, `grpc_set_header Tenant-UUID "";`, 1)
			assertCount(t, grpc, "proxy_set_header Tenant-UUID", 0)

			coffee := locationBlock(t, conf, `location "/coffee" {`)
			assertCount(t, coffee, "proxy_set_header X-Session-ID $auth_resp_x_session_id;", 1)
			assertCount(t, coffee, `proxy_set_header Tenant-UUID "";`, 1)

			// Stripped names read no captured value.
			assertCount(t, conf, "auth_request_set", 1)

			snaps.MatchSnapshot(t, conf)
		})
	}
}
