package configs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/nginx/kubernetes-ingress/internal/configs/version1"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	v1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestGenerateNginxCfg(t *testing.T) {
	t.Parallel()
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                new(createCafeIngressEx()),
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func acmeChallengeIngressPath(pathType networking.PathType, serviceName string) networking.HTTPIngressPath {
	return networking.HTTPIngressPath{
		Path:     "/.well-known/acme-challenge/tok",
		PathType: &pathType,
		Backend: networking.IngressBackend{
			Service: &networking.IngressServiceBackend{
				Name: serviceName,
				Port: networking.ServiceBackendPort{
					Number: 8089,
				},
			},
		},
	}
}

func TestGenerateNginxCfgACMEChallengeLocation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		extraPath    *networking.HTTPIngressPath
		wantPath     string
		wantFlagged  bool
		wantSrvFlag  bool
		wantNumFlags int
	}{
		{
			name:         "exact path to solver service",
			extraPath:    new(acmeChallengeIngressPath(networking.PathTypeExact, "cm-acme-http-solver-abcde")),
			wantPath:     "= /.well-known/acme-challenge/tok",
			wantFlagged:  true,
			wantSrvFlag:  true,
			wantNumFlags: 1,
		},
		{
			name:         "implementation specific path to solver service",
			extraPath:    new(acmeChallengeIngressPath(networking.PathTypeImplementationSpecific, "cm-acme-http-solver-abcde")),
			wantPath:     "/.well-known/acme-challenge/tok",
			wantFlagged:  true,
			wantSrvFlag:  true,
			wantNumFlags: 1,
		},
		{
			name:         "challenge path to non-solver service",
			extraPath:    new(acmeChallengeIngressPath(networking.PathTypeExact, "coffee-svc")),
			wantPath:     "= /.well-known/acme-challenge/tok",
			wantFlagged:  false,
			wantSrvFlag:  false,
			wantNumFlags: 0,
		},
		{
			name:         "no challenge path",
			wantSrvFlag:  false,
			wantNumFlags: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			isPlus := false
			ingEx := createCafeIngressEx()
			ingEx.Endpoints["cm-acme-http-solver-abcde8089"] = []string{"10.0.0.3:8089"}
			ingEx.Endpoints["coffee-svc8089"] = []string{"10.0.0.1:8089"}
			if tc.extraPath != nil {
				rule := &ingEx.Ingress.Spec.Rules[0]
				rule.HTTP.Paths = append(rule.HTTP.Paths, *tc.extraPath)
			}

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:  &StaticConfigParams{},
				ingEx:         &ingEx,
				isPlus:        isPlus,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), isPlus),
			})
			if len(warnings) != 0 {
				t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
			}
			if len(result.Servers) != 1 {
				t.Fatalf("generateNginxCfg() returned %d servers, want 1", len(result.Servers))
			}

			server := result.Servers[0]
			if server.ACMEChallengeActive != tc.wantSrvFlag {
				t.Errorf("Server.ACMEChallengeActive = %v, want %v", server.ACMEChallengeActive, tc.wantSrvFlag)
			}

			numFlags := 0
			found := false
			for _, loc := range server.Locations {
				if loc.ACMEChallenge {
					numFlags++
				}
				if tc.extraPath != nil && loc.Path == tc.wantPath {
					found = true
					if loc.ACMEChallenge != tc.wantFlagged {
						t.Errorf("Location %q ACMEChallenge = %v, want %v", loc.Path, loc.ACMEChallenge, tc.wantFlagged)
					}
				}
			}
			if tc.extraPath != nil && !found {
				t.Errorf("no location with path %q generated", tc.wantPath)
			}
			if numFlags != tc.wantNumFlags {
				t.Errorf("got %d flagged locations, want %d", numFlags, tc.wantNumFlags)
			}
		})
	}
}

func TestGenerateNginxCfgForMergeableIngressesACMEChallengeOnMinion(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	minion := mergeableIngresses.Minions[0]
	rule := &minion.Ingress.Spec.Rules[0]
	rule.HTTP.Paths = append(rule.HTTP.Paths, acmeChallengeIngressPath(networking.PathTypeExact, "cm-acme-http-solver-abcde"))
	minion.Endpoints["cm-acme-http-solver-abcde8089"] = []string{"10.0.0.3:8089"}
	minion.ValidMinionPaths["/.well-known/acme-challenge/tok"] = true

	isPlus := false
	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), isPlus),
		isPlus:        isPlus,
		staticParams:  &StaticConfigParams{},
	})
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
	if len(result.Servers) != 1 {
		t.Fatalf("generateNginxCfgForMergeableIngresses() returned %d servers, want 1", len(result.Servers))
	}

	if !result.Servers[0].ACMEChallengeActive {
		t.Error("Server.ACMEChallengeActive = false, want true")
	}

	var flagged []string
	for _, loc := range result.Servers[0].Locations {
		if loc.ACMEChallenge {
			flagged = append(flagged, loc.Path)
		}
	}
	if len(flagged) != 1 || flagged[0] != "= /.well-known/acme-challenge/tok" {
		t.Errorf("flagged locations = %v, want [= /.well-known/acme-challenge/tok]", flagged)
	}
}

func TestGenerateNginxCfgForAddHeaderInherit(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[AddHeaderInheritAnnotation] = addHeaderInheritMerge

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].AddHeaderInherit = addHeaderInheritMerge
	expected.Ingress.Annotations[AddHeaderInheritAnnotation] = addHeaderInheritMerge

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGetNameForUpstreamUsesTokenForEmptyHost(t *testing.T) {
	t.Parallel()

	ing := &networking.Ingress{ObjectMeta: meta_v1.ObjectMeta{Name: "cafe-ingress", Namespace: "default"}}
	backend := &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "tea-svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}

	got := getNameForUpstream(ing, emptyHostName, backend)
	want := "default-cafe-ingress-_-tea-svc-80"

	if got != want {
		t.Fatalf("getNameForUpstream() = %q, want %q", got, want)
	}
}

func TestGenerateNginxCfgForJWT(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[JWTKeyAnnotation] = "cafe-jwk"
	cafeIngressEx.Ingress.Annotations[JWTRealmAnnotation] = "Cafe App"
	cafeIngressEx.Ingress.Annotations[JWTTokenAnnotation] = "$cookie_auth_token"
	cafeIngressEx.Ingress.Annotations[JWTLoginURLAnnotation] = "https://login.example.com"
	cafeIngressEx.SecretRefs[secrets.RefKey("default/cafe-jwk", secrets.RoleJWK)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-cafe-jwk",
	}

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].JWTAuth = &version1.JWTAuth{
		Key:                  "/etc/nginx/secrets/default-cafe-jwk",
		Realm:                "Cafe App",
		Token:                "$cookie_auth_token",
		RedirectLocationName: "@login_url_default-cafe-ingress",
	}
	expected.Servers[0].JWTRedirectLocations = []version1.JWTRedirectLocation{
		{
			Name:     "@login_url_default-cafe-ingress",
			LoginURL: "https://login.example.com",
		},
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               true,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if !reflect.DeepEqual(result.Servers[0].JWTAuth, expected.Servers[0].JWTAuth) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.Servers[0].JWTAuth, expected.Servers[0].JWTAuth)
	}
	if !reflect.DeepEqual(result.Servers[0].JWTRedirectLocations, expected.Servers[0].JWTRedirectLocations) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.Servers[0].JWTRedirectLocations, expected.Servers[0].JWTRedirectLocations)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForBasicAuth(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/basic-auth-secret"] = "cafe-htpasswd"
	cafeIngressEx.Ingress.Annotations["nginx.org/basic-auth-realm"] = "Cafe App"
	cafeIngressEx.SecretRefs[secrets.RefKey("default/cafe-htpasswd", secrets.RoleHtpasswd)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-cafe-htpasswd",
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].BasicAuth = &version1.BasicAuth{
		Secret: "/etc/nginx/secrets/default-cafe-htpasswd",
		Realm:  "Cafe App",
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               true,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if !reflect.DeepEqual(result.Servers[0].BasicAuth, expected.Servers[0].BasicAuth) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.Servers[0].BasicAuth, expected.Servers[0].BasicAuth)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForAppRoot(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/app-root"] = "/coffee"

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].AppRoot = "/coffee"

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if result.Servers[0].AppRoot != expected.Servers[0].AppRoot {
		t.Errorf("generateNginxCfg returned AppRoot %v, but expected %v", result.Servers[0].AppRoot, expected.Servers[0].AppRoot)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForCORSPolicy(t *testing.T) {
	t.Parallel()

	allowCredentials := true
	maxAge := 3600

	tests := []struct {
		name           string
		allowOrigin    []string
		wantMap        bool
		wantOrigin     string
		wantVaryHeader bool
	}{
		{
			// Single exact origin should produce direct header value (no map).
			name:           "single origin without map",
			allowOrigin:    []string{"https://example.com"},
			wantMap:        false,
			wantOrigin:     "https://example.com",
			wantVaryHeader: true,
		},
		{
			// Multiple/wildcard origins should be validated through a generated map variable.
			name:           "multiple origins with map",
			allowOrigin:    []string{"https://example.com", "https://*.example.com"},
			wantMap:        true,
			wantVaryHeader: true,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cafeIngressEx := createCafeIngressEx()
			cafeIngressEx.Ingress.Annotations["nginx.org/policies"] = "cors-policy"
			cafeIngressEx.Policies = map[string]*conf_v1.Policy{
				"default/cors-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "cors-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{
							AllowOrigin:      test.allowOrigin,
							AllowMethods:     []string{"GET", "POST", "OPTIONS"},
							AllowHeaders:     []string{"Authorization", "Content-Type"},
							AllowCredentials: &allowCredentials,
							MaxAge:           &maxAge,
						},
					},
				},
			}

			isPlus := false
			configParams := NewDefaultConfigParams(context.Background(), isPlus)
			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:         &StaticConfigParams{},
				ingEx:                &cafeIngressEx,
				isPlus:               isPlus,
				BaseCfgParams:        configParams,
				isResolverConfigured: false,
				isWildcardEnabled:    false,
			})

			if len(warnings) != 0 {
				t.Fatalf("generateNginxCfg() returned warnings: %v", warnings)
			}

			if test.wantMap && len(result.Maps) != 1 {
				t.Fatalf("expected 1 CORS map, got %d", len(result.Maps))
			}
			if !test.wantMap && len(result.Maps) != 0 {
				t.Fatalf("expected no CORS map, got %d", len(result.Maps))
			}

			originValue := test.wantOrigin
			if test.wantMap {
				if result.Maps[0].Source != "$http_origin" {
					t.Fatalf("unexpected map source: %s", result.Maps[0].Source)
				}
				originValue = result.Maps[0].Variable
			}

			for _, server := range result.Servers {
				for _, loc := range server.Locations {
					if !loc.CORSEnabled {
						t.Fatalf("location %s should have CORS enabled", loc.Path)
					}

					originHeader, ok := getHeaderValue(loc.AddHeaders, "Access-Control-Allow-Origin")
					if !ok {
						t.Fatalf("location %s missing Access-Control-Allow-Origin header", loc.Path)
					}
					if originHeader != originValue {
						t.Fatalf("location %s origin header = %q, want %q", loc.Path, originHeader, originValue)
					}

					_, hasVary := getHeaderValue(loc.AddHeaders, "Vary")
					if hasVary != test.wantVaryHeader {
						t.Fatalf("location %s vary header present = %v, want %v", loc.Path, hasVary, test.wantVaryHeader)
					}
				}
			}
		})
	}
}

func TestGenerateNginxCfgForMergeableIngressesCORSPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                 string
		masterOrigin         string
		coffeeMinionOrigin   string
		expectCoffeeFromMin  bool
		expectedTeaOriginVal string
	}{
		{
			// Master policy should flow to minion locations when minion has no CORS policy.
			name:                 "inherits master cors in all minions",
			masterOrigin:         "https://master.example.com",
			expectCoffeeFromMin:  false,
			expectedTeaOriginVal: "https://master.example.com",
		},
		{
			// Minion policy should override master fallback for that minion only.
			name:                 "keeps minion cors when configured",
			masterOrigin:         "https://master.example.com",
			coffeeMinionOrigin:   "https://coffee.example.com",
			expectCoffeeFromMin:  true,
			expectedTeaOriginVal: "https://master.example.com",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			mergeableIngresses.Master.Ingress.Annotations["nginx.org/policies"] = "master-cors"
			mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{
				"default/master-cors": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "master-cors", Namespace: "default"},
					Spec: conf_v1.PolicySpec{
						CORS: &conf_v1.CORS{AllowOrigin: []string{test.masterOrigin}},
					},
				},
			}

			if test.coffeeMinionOrigin != "" {
				mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/policies"] = "coffee-cors"
				mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
					"default/coffee-cors": {
						ObjectMeta: meta_v1.ObjectMeta{Name: "coffee-cors", Namespace: "default"},
						Spec: conf_v1.PolicySpec{
							CORS: &conf_v1.CORS{AllowOrigin: []string{test.coffeeMinionOrigin}},
						},
					},
				}
			}

			isPlus := false
			configParams := NewDefaultConfigParams(context.Background(), isPlus)
			result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs:        mergeableIngresses,
				BaseCfgParams:        configParams,
				isPlus:               isPlus,
				isResolverConfigured: false,
				staticParams:         &StaticConfigParams{},
				isWildcardEnabled:    false,
			})

			if len(warnings) != 0 {
				t.Fatalf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
			}

			if len(result.Maps) != 0 {
				t.Fatalf("expected no CORS maps for single-origin policies, got %d", len(result.Maps))
			}

			for _, loc := range result.Servers[0].Locations {
				if !loc.CORSEnabled {
					t.Fatalf("location %s should have CORS enabled", loc.Path)
				}

				originHeader, ok := getHeaderValue(loc.AddHeaders, "Access-Control-Allow-Origin")
				if !ok {
					t.Fatalf("location %s missing Access-Control-Allow-Origin header", loc.Path)
				}

				switch loc.MinionIngress.Name {
				case "cafe-ingress-coffee-minion":
					expectedCoffeeOrigin := test.masterOrigin
					if test.expectCoffeeFromMin {
						expectedCoffeeOrigin = test.coffeeMinionOrigin
					}
					if originHeader != expectedCoffeeOrigin {
						t.Fatalf("coffee minion origin = %q, want %q", originHeader, expectedCoffeeOrigin)
					}
				case "cafe-ingress-tea-minion":
					if originHeader != test.expectedTeaOriginVal {
						t.Fatalf("tea minion origin = %q, want %q", originHeader, test.expectedTeaOriginVal)
					}
				default:
					t.Fatalf("unexpected minion %s", loc.MinionIngress.Name)
				}
			}
		})
	}
}

func getHeaderValue(headers []version2.AddHeader, headerName string) (string, bool) {
	for _, header := range headers {
		if header.Name == headerName {
			return header.Value, true
		}
	}

	return "", false
}

func limitConnZoneNames(zones []version2.LimitConnZone) []string {
	var names []string
	for _, z := range zones {
		names = append(names, z.ZoneName)
	}
	return names
}

func TestGenerateNginxCfgForConnectionLimitPolicy(t *testing.T) {
	t.Parallel()

	perClient := conf_v1.ConnectionLimit{Connections: 10, Key: "${binary_remote_addr}", ZoneSize: "10m", RejectCode: new(503), LogLevel: "error"}
	dryRun := perClient
	dryRun.DryRun = true
	scaled := perClient
	scaled.Connections = 5
	scaled.Scale = true

	perClientZone := "pol_cl_default_per-client_ing_default_cafe-ingress_" + clKeyHashBinaryRemoteAddr
	dryRunZone := "pol_cl_default_dry-run_ing_default_cafe-ingress_" + clKeyHashBinaryRemoteAddr
	wantOptions := version2.LimitConnOptions{LogLevel: "error", RejectCode: 503}

	tests := []struct {
		name         string
		policies     []*conf_v1.Policy
		replicas     int
		wantZones    []string
		wantConns    []version2.LimitConn
		wantWarnings int
	}{
		{
			name:      "one Policy on two hosts",
			policies:  []*conf_v1.Policy{connectionLimitPolicy("per-client", perClient)},
			wantZones: []string{perClientZone},
			wantConns: []version2.LimitConn{{ZoneName: perClientZone, Connections: 10}},
		},
		{
			name:         "different block options warn once",
			policies:     []*conf_v1.Policy{connectionLimitPolicy("per-client", perClient), connectionLimitPolicy("dry-run", dryRun)},
			wantZones:    []string{perClientZone, dryRunZone},
			wantConns:    []version2.LimitConn{{ZoneName: perClientZone, Connections: 10}, {ZoneName: dryRunZone, Connections: 10}},
			wantWarnings: 1,
		},
		{
			name:      "scaled",
			policies:  []*conf_v1.Policy{connectionLimitPolicy("per-client", scaled)},
			replicas:  2,
			wantZones: []string{perClientZone},
			wantConns: []version2.LimitConn{{ZoneName: perClientZone, Connections: 2}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ingEx := createCafeIngressEx()
			secondHost := *ingEx.Ingress.Spec.Rules[0].DeepCopy()
			secondHost.Host = "cafe-2.example.com"
			ingEx.Ingress.Spec.Rules = append(ingEx.Ingress.Spec.Rules, secondHost)
			ingEx.ValidHosts["cafe-2.example.com"] = true
			ingEx.Policies = make(map[string]*conf_v1.Policy)
			var names []string
			for _, p := range tc.policies {
				ingEx.Policies["default/"+p.Name] = p
				names = append(names, p.Name)
			}
			ingEx.Ingress.Annotations["nginx.org/policies"] = strings.Join(names, ",")

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:              &StaticConfigParams{},
				ingEx:                     &ingEx,
				BaseCfgParams:             NewDefaultConfigParams(context.Background(), false),
				ingressControllerReplicas: tc.replicas,
			})

			if diff := cmp.Diff(tc.wantZones, limitConnZoneNames(result.LimitConnZones)); diff != "" {
				t.Errorf("zones mismatch (-want +got):\n%s", diff)
			}
			if len(result.Servers) != 2 {
				t.Fatalf("got %d servers, want 2", len(result.Servers))
			}
			for _, server := range result.Servers {
				if diff := cmp.Diff(tc.wantConns, server.LimitConns); diff != "" {
					t.Errorf("server %s limits mismatch (-want +got):\n%s", server.Name, diff)
				}
				if server.LimitConnOptions != wantOptions {
					t.Errorf("server %s options = %+v, want %+v", server.Name, server.LimitConnOptions, wantOptions)
				}
				for _, loc := range server.Locations {
					if loc.LimitConns != nil {
						t.Errorf("server %s location %s has limits %v, want none", server.Name, loc.Path, loc.LimitConns)
					}
				}
			}
			if got := warnings[ingEx.Ingress]; len(got) != tc.wantWarnings {
				t.Errorf("got warnings %v, want %d", got, tc.wantWarnings)
			}
		})
	}
}

func TestGenerateNginxCfgForMergeableIngressesConnectionLimitPolicy(t *testing.T) {
	t.Parallel()

	perClient := conf_v1.ConnectionLimit{Connections: 10, Key: "${binary_remote_addr}", ZoneSize: "10m", RejectCode: new(503), LogLevel: "error"}
	strict := conf_v1.ConnectionLimit{Connections: 2, Key: "${binary_remote_addr}", ZoneSize: "1m", RejectCode: new(429), LogLevel: "warn", DryRun: true}

	masterZone := "pol_cl_default_per-client_ing_default_cafe-ingress-master_" + clKeyHashBinaryRemoteAddr
	coffeeOwner := "_ing_default_cafe-ingress-master_ing_default_cafe-ingress-coffee-minion_" + clKeyHashBinaryRemoteAddr
	const challengePath = "/.well-known/acme-challenge/tok"

	tests := []struct {
		name            string
		coffeePolicy    *conf_v1.Policy
		wantCoffeeZone  string
		wantCoffeeConns int
		wantCoffeeOpts  version2.LimitConnOptions
	}{
		{
			name:            "minion Policy replaces the master limit",
			coffeePolicy:    connectionLimitPolicy("coffee-strict", strict),
			wantCoffeeZone:  "pol_cl_default_coffee-strict" + coffeeOwner,
			wantCoffeeConns: 2,
			wantCoffeeOpts:  version2.LimitConnOptions{DryRun: true, LogLevel: "warn", RejectCode: 429},
		},
		{
			name:            "same Policy on master and minion counts apart",
			coffeePolicy:    connectionLimitPolicy("per-client", perClient),
			wantCoffeeZone:  "pol_cl_default_per-client" + coffeeOwner,
			wantCoffeeConns: 10,
			wantCoffeeOpts:  version2.LimitConnOptions{LogLevel: "error", RejectCode: 503},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			mergeableIngresses.Master.Ingress.Annotations["nginx.org/policies"] = "per-client"
			mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{"default/per-client": connectionLimitPolicy("per-client", perClient)}

			coffee := mergeableIngresses.Minions[0]
			coffee.Ingress.Annotations["nginx.org/policies"] = tc.coffeePolicy.Name
			coffee.Policies = map[string]*conf_v1.Policy{"default/" + tc.coffeePolicy.Name: tc.coffeePolicy}
			coffee.Ingress.Spec.Rules[0].HTTP.Paths = append(coffee.Ingress.Spec.Rules[0].HTTP.Paths, networking.HTTPIngressPath{
				Path: challengePath,
				Backend: networking.IngressBackend{
					Service: &networking.IngressServiceBackend{Name: "cm-acme-http-solver-abcde", Port: networking.ServiceBackendPort{Number: 8089}},
				},
			})
			coffee.ValidMinionPaths[challengePath] = true

			result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs: mergeableIngresses,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
				staticParams:  &StaticConfigParams{},
			})
			if len(warnings) != 0 {
				t.Fatalf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
			}

			if diff := cmp.Diff([]string{masterZone, tc.wantCoffeeZone}, limitConnZoneNames(result.LimitConnZones)); diff != "" {
				t.Errorf("zones mismatch (-want +got):\n%s", diff)
			}
			server := result.Servers[0]
			if diff := cmp.Diff([]version2.LimitConn{{ZoneName: masterZone, Connections: 10}}, server.LimitConns); diff != "" {
				t.Errorf("master server limits mismatch (-want +got):\n%s", diff)
			}

			challenges := 0
			for _, loc := range server.Locations {
				switch {
				case loc.ACMEChallenge:
					challenges++
					if loc.LimitConns != nil {
						t.Errorf("challenge location %s has limits %v, want none", loc.Path, loc.LimitConns)
					}
				case loc.MinionIngress.Name == "cafe-ingress-tea-minion":
					if loc.LimitConns != nil {
						t.Errorf("tea location %s has limits %v, want none", loc.Path, loc.LimitConns)
					}
				case loc.MinionIngress.Name == "cafe-ingress-coffee-minion":
					want := []version2.LimitConn{{ZoneName: tc.wantCoffeeZone, Connections: tc.wantCoffeeConns}}
					if diff := cmp.Diff(want, loc.LimitConns); diff != "" {
						t.Errorf("coffee limits mismatch (-want +got):\n%s", diff)
					}
					if loc.LimitConnOptions != tc.wantCoffeeOpts {
						t.Errorf("coffee options = %+v, want %+v", loc.LimitConnOptions, tc.wantCoffeeOpts)
					}
				default:
					t.Errorf("unexpected location %s", loc.Path)
				}
			}
			if challenges != 1 {
				t.Errorf("got %d challenge locations, want 1", challenges)
			}
		})
	}
}

func TestFilterIngressPolicyRefs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		annotationValue string
		policies        map[string]*conf_v1.Policy
		policyRefs      []conf_v1.PolicyReference
		expectedRefs    []conf_v1.PolicyReference
		expectError     bool
		warningSubstr   string
	}{
		{
			name:            "filters waf policy from nginx org policies",
			annotationValue: "waf-policy",
			policies: map[string]*conf_v1.Policy{
				"default/waf-policy": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "waf-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{WAF: &conf_v1.WAF{Enable: true, ApPolicy: "dataguard-alarm"}},
				},
			},
			policyRefs:    []conf_v1.PolicyReference{{Name: "waf-policy"}},
			expectedRefs:  nil,
			expectError:   true,
			warningSubstr: "WAF policy default/waf-policy is not supported in annotation nginx.org/policies",
		},
		{
			name:            "filters oidc_native policy from nginx org policies",
			annotationValue: "oidc-native-policy",
			policies: map[string]*conf_v1.Policy{
				"default/oidc-native-policy": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "oidc-native-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{OIDCNative: &conf_v1.OIDCNative{ClientID: "test"}},
				},
			},
			policyRefs:    []conf_v1.PolicyReference{{Name: "oidc-native-policy"}},
			expectedRefs:  nil,
			expectError:   true,
			warningSubstr: "OIDCNative policy default/oidc-native-policy is not supported in annotation nginx.org/policies",
		},
		{
			name:            "keeps non plus policy from nginx org policies",
			annotationValue: "cors-policy",
			policies: map[string]*conf_v1.Policy{
				"default/cors-policy": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "cors-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{CORS: &conf_v1.CORS{AllowOrigin: []string{"https://example.com"}}},
				},
			},
			policyRefs:   []conf_v1.PolicyReference{{Name: "cors-policy"}},
			expectedRefs: []conf_v1.PolicyReference{{Name: "cors-policy"}},
			expectError:  false,
		},
		{
			name:            "keeps plus annotation ref when same policy is referenced there",
			annotationValue: "other-policy",
			policies: map[string]*conf_v1.Policy{
				"default/waf-policy": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "waf-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{WAF: &conf_v1.WAF{Enable: true, ApPolicy: "dataguard-alarm"}},
				},
			},
			policyRefs:   []conf_v1.PolicyReference{{Name: "waf-policy"}},
			expectedRefs: []conf_v1.PolicyReference{{Name: "waf-policy"}},
			expectError:  false,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ingEx := createCafeIngressEx()
			ingEx.Ingress.Annotations[PoliciesAnnotation] = test.annotationValue
			ingEx.Policies = test.policies

			result, warnings, isError := filterIngressPolicyRefs(test.policyRefs, &ingEx)
			if diff := cmp.Diff(test.expectedRefs, result); diff != "" {
				t.Fatalf("filterIngressPolicyRefs() returned unexpected refs (-want +got):\n%s", diff)
			}
			if isError != test.expectError {
				t.Fatalf("filterIngressPolicyRefs() returned isError=%v, want %v", isError, test.expectError)
			}

			ingressWarnings := warnings[ingEx.Ingress]
			if test.warningSubstr == "" {
				if len(ingressWarnings) != 0 {
					t.Fatalf("expected no warnings, got %v", ingressWarnings)
				}
				return
			}

			if len(ingressWarnings) != 1 || !strings.Contains(ingressWarnings[0], test.warningSubstr) {
				t.Fatalf("expected warning containing %q, got %v", test.warningSubstr, ingressWarnings)
			}
		})
	}
}

func TestGetIngressPolicyRefs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		ingEx        *IngressEx
		expectedRefs []conf_v1.PolicyReference
	}{
		{
			name:         "nil ingress ex returns nil",
			ingEx:        nil,
			expectedRefs: nil,
		},
		{
			name: "merges annotations and de duplicates normalized refs",
			ingEx: func() *IngressEx {
				ingEx := createCafeIngressEx()
				ingEx.Ingress.Annotations[PoliciesAnnotation] = "cors-policy, other-ns/other-policy, dup-policy"
				ingEx.Ingress.Annotations[PoliciesAnnotationPlus] = "default/dup-policy, waf-ns/waf-policy, cors-policy"
				return &ingEx
			}(),
			expectedRefs: []conf_v1.PolicyReference{
				{Name: "cors-policy", Namespace: "default"},
				{Name: "other-policy", Namespace: "other-ns"},
				{Name: "dup-policy", Namespace: "default"},
				{Name: "waf-policy", Namespace: "waf-ns"},
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result := getIngressPolicyRefs(test.ingEx)
			if diff := cmp.Diff(test.expectedRefs, result); diff != "" {
				t.Fatalf("getIngressPolicyRefs() returned unexpected refs (-want +got):\n%s", diff)
			}
		})
	}
}

func TestResolveIngressAppProtectResources(t *testing.T) {
	t.Parallel()

	baseResources := &AppProtectResources{
		AppProtectPolicy:   "policy.json",
		AppProtectLogconfs: []string{"log.json stderr"},
	}

	tests := []struct {
		name              string
		ingEx             *IngressEx
		policyCfg         policiesCfg
		expectedResources *AppProtectResources
		warningSubstr     string
	}{
		{
			name:              "returns original resources when waf policy is absent",
			ingEx:             &IngressEx{Ingress: createCafeIngressEx().Ingress},
			policyCfg:         policiesCfg{},
			expectedResources: baseResources,
		},
		{
			name:              "returns original resources when ingress has no app protect annotations",
			ingEx:             &IngressEx{Ingress: createCafeIngressEx().Ingress},
			policyCfg:         policiesCfg{WAF: &version2.WAF{Enable: "on"}},
			expectedResources: baseResources,
		},
		{
			name: "policy waf takes precedence over app protect annotations",
			ingEx: func() *IngressEx {
				ingEx := createCafeIngressEx()
				ingEx.Ingress.Annotations[AppProtectPolicyAnnotation] = "default/ap-policy"
				return &ingEx
			}(),
			policyCfg:         policiesCfg{WAF: &version2.WAF{Enable: "on"}},
			expectedResources: &AppProtectResources{},
			warningSubstr:     "WAF cannot be configured through both Policy and App Protect annotations",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result, warnings := resolveIngressAppProtectResources(test.ingEx, baseResources, test.policyCfg)
			if diff := cmp.Diff(test.expectedResources, result); diff != "" {
				t.Fatalf("resolveIngressAppProtectResources() returned unexpected resources (-want +got):\n%s", diff)
			}

			ingressWarnings := warnings[test.ingEx.Ingress]
			if test.warningSubstr == "" {
				if len(ingressWarnings) != 0 {
					t.Fatalf("expected no warnings, got %v", ingressWarnings)
				}
				return
			}

			if len(ingressWarnings) != 1 || !strings.Contains(ingressWarnings[0], test.warningSubstr) {
				t.Fatalf("expected warning containing %q, got %v", test.warningSubstr, ingressWarnings)
			}
		})
	}
}

func TestGenerateNginxCfgForAccessControl(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/policies"] = "my-test-policy"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/my-test-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-test-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				AccessControl: &conf_v1.AccessControl{
					Allow: []string{"10.1.0.0/24"},
				},
			},
		},
	}
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].Allow = []string{"10.1.0.0/24"}
	expected.Ingress.Annotations["nginx.org/policies"] = "my-test-policy"

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &cafeIngressEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForEgressMTLSPolicy(t *testing.T) {
	t.Parallel()

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[PoliciesAnnotation] = "egress-mtls-policy"
	cafeIngressEx.Ingress.Annotations["nginx.org/ssl-services"] = "coffee-svc,tea-svc"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/egress-mtls-policy": newEgressMTLSPolicy(
			"egress-mtls-policy",
			"egress-mtls-secret",
			"egress-trusted-ca-secret",
			"secure-app.example.com",
			true,
			2,
		),
	}
	addEgressMTLSSecretRefs(cafeIngressEx.SecretRefs)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		isPlus:               false,
		BaseCfgParams:        NewDefaultConfigParams(context.Background(), false),
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if len(warnings) != 0 {
		t.Fatalf("generateNginxCfg() returned warnings: %v", warnings)
	}

	expectedEgressMTLS := expectedEgressMTLSConfig(
		"/etc/nginx/secrets/default-egress-mtls-secret",
		"/etc/nginx/secrets/default-egress-trusted-ca-secret",
		"secure-app.example.com",
		true,
		2,
	)

	for _, server := range result.Servers {
		if diff := cmp.Diff(expectedEgressMTLS, server.EgressMTLS); diff != "" {
			t.Fatalf("server %s egress mTLS mismatch (-want +got):\n%s", server.Name, diff)
		}

		for _, loc := range server.Locations {
			if loc.EgressMTLS != nil {
				t.Fatalf("location %s should inherit egress mTLS from server context", loc.Path)
			}
			if !loc.SSL {
				t.Fatalf("location %s should proxy to a TLS upstream", loc.Path)
			}
			if !strings.HasPrefix(loc.ProxyPass, "https://") {
				t.Fatalf("location %s proxy pass = %q, want https upstream", loc.Path, loc.ProxyPass)
			}
		}
	}
}

func TestGenerateNginxCfgForWAFPolicyApPolicy(t *testing.T) {
	t.Parallel()

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[PoliciesAnnotationPlus] = "waf-policy"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/waf-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "waf-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				WAF: &conf_v1.WAF{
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
			},
		},
	}
	cafeIngressEx.ApPolRefs = map[string]*unstructured.Unstructured{
		"default/dataguard-alarm": {
			Object: map[string]interface{}{},
		},
	}
	cafeIngressEx.ApPolRefs["default/dataguard-alarm"].SetNamespace("default")
	cafeIngressEx.ApPolRefs["default/dataguard-alarm"].SetName("dataguard-alarm")
	cafeIngressEx.LogConfRefs = map[string]*unstructured.Unstructured{
		"default/logconf": {
			Object: map[string]interface{}{},
		},
	}
	cafeIngressEx.LogConfRefs["default/logconf"].SetNamespace("default")
	cafeIngressEx.LogConfRefs["default/logconf"].SetName("logconf")

	configParams := NewDefaultConfigParams(context.Background(), true)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		isPlus:               true,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	expectedWAF := &version2.WAF{
		Enable:              "on",
		ApPolicy:            "/etc/nginx/waf/nac-policies/default_dataguard-alarm",
		ApSecurityLogEnable: true,
		ApLogConf:           []string{"/etc/nginx/waf/nac-logconfs/default_logconf syslog:server=127.0.0.1:514"},
	}

	if diff := cmp.Diff(expectedWAF, result.Servers[0].WAF); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected WAF config (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgRejectsPoliciesRequiringPlusAnnotationFromNginxOrgPolicies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		annotations      map[string]string
		expectWarning    bool
		expectWAFApplied bool
		expect500        bool
	}{
		{
			name: "waf policy via nginx.org/policies is rejected",
			annotations: map[string]string{
				PoliciesAnnotation: "waf-policy",
			},
			expectWarning:    true,
			expectWAFApplied: false,
			expect500:        true,
		},
		{
			name: "waf policy via both annotations is rejected",
			annotations: map[string]string{
				PoliciesAnnotation:     "waf-policy",
				PoliciesAnnotationPlus: "waf-policy",
			},
			expectWarning:    true,
			expectWAFApplied: false,
			expect500:        true,
		},
		{
			name: "waf policy via nginx.com/policies is accepted",
			annotations: map[string]string{
				PoliciesAnnotationPlus: "waf-policy",
			},
			expectWarning:    false,
			expectWAFApplied: true,
			expect500:        false,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			cafeIngressEx := createCafeIngressEx()
			for key, value := range test.annotations {
				cafeIngressEx.Ingress.Annotations[key] = value
			}
			cafeIngressEx.Policies = map[string]*conf_v1.Policy{
				"default/waf-policy": {
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "waf-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						WAF: &conf_v1.WAF{
							Enable:   true,
							ApPolicy: "dataguard-alarm",
						},
					},
				},
			}
			cafeIngressEx.ApPolRefs = map[string]*unstructured.Unstructured{
				"default/dataguard-alarm": {
					Object: map[string]interface{}{},
				},
			}
			cafeIngressEx.ApPolRefs["default/dataguard-alarm"].SetNamespace("default")
			cafeIngressEx.ApPolRefs["default/dataguard-alarm"].SetName("dataguard-alarm")

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:         &StaticConfigParams{},
				ingEx:                &cafeIngressEx,
				isPlus:               true,
				BaseCfgParams:        NewDefaultConfigParams(context.Background(), true),
				isResolverConfigured: false,
				isWildcardEnabled:    false,
			})

			ingressWarnings := warnings[cafeIngressEx.Ingress]
			if test.expectWarning {
				if len(ingressWarnings) != 1 {
					t.Fatalf("expected 1 ingress warning, got %d: %v", len(ingressWarnings), ingressWarnings)
				}
				if !strings.Contains(ingressWarnings[0], "WAF policy default/waf-policy is not supported in annotation nginx.org/policies") {
					t.Fatalf("expected nginx.org/policies warning, got: %v", ingressWarnings[0])
				}
			} else if len(ingressWarnings) != 0 {
				t.Fatalf("expected no ingress warnings, got: %v", ingressWarnings)
			}

			hasWAF := result.Servers[0].WAF != nil
			if hasWAF != test.expectWAFApplied {
				t.Fatalf("expected WAF applied=%v, got %v", test.expectWAFApplied, hasWAF)
			}

			hasPolicyErrorReturn := result.Servers[0].PoliciesErrorReturn != nil
			if hasPolicyErrorReturn != test.expect500 {
				t.Fatalf("expected policy 500=%v, got %v", test.expect500, hasPolicyErrorReturn)
			}
			if test.expect500 && result.Servers[0].PoliciesErrorReturn.Code != 500 {
				t.Fatalf("expected policy error return code 500, got %d", result.Servers[0].PoliciesErrorReturn.Code)
			}
		})
	}
}

func TestGenerateNginxCfgAppliesWAFAndCORSFromDifferentPolicyAnnotations(t *testing.T) {
	t.Parallel()

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[PoliciesAnnotation] = "cors-policy"
	cafeIngressEx.Ingress.Annotations[PoliciesAnnotationPlus] = "waf-policy"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/cors-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "cors-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				CORS: &conf_v1.CORS{
					AllowOrigin: []string{"https://example.com"},
				},
			},
		},
		"default/waf-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "waf-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				WAF: &conf_v1.WAF{
					Enable:   true,
					ApPolicy: "dataguard-alarm",
				},
			},
		},
	}
	cafeIngressEx.ApPolRefs = map[string]*unstructured.Unstructured{
		"default/dataguard-alarm": {
			Object: map[string]interface{}{},
		},
	}
	cafeIngressEx.ApPolRefs["default/dataguard-alarm"].SetNamespace("default")
	cafeIngressEx.ApPolRefs["default/dataguard-alarm"].SetName("dataguard-alarm")

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		isPlus:               true,
		BaseCfgParams:        NewDefaultConfigParams(context.Background(), true),
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if len(warnings) != 0 {
		t.Fatalf("generateNginxCfg() returned warnings: %v", warnings)
	}

	if result.Servers[0].WAF == nil {
		t.Fatal("expected WAF config to be generated")
	}
	if result.Servers[0].WAF.ApPolicy != "/etc/nginx/waf/nac-policies/default_dataguard-alarm" {
		t.Fatalf("expected WAF policy file path to be set, got %q", result.Servers[0].WAF.ApPolicy)
	}

	for _, loc := range result.Servers[0].Locations {
		if !loc.CORSEnabled {
			t.Fatalf("location %s should have CORS enabled", loc.Path)
		}
		originHeader, ok := getHeaderValue(loc.AddHeaders, "Access-Control-Allow-Origin")
		if !ok {
			t.Fatalf("location %s missing Access-Control-Allow-Origin header", loc.Path)
		}
		if originHeader != "https://example.com" {
			t.Fatalf("location %s origin header = %q, want %q", loc.Path, originHeader, "https://example.com")
		}
	}
}

func TestGenerateNginxCfgForWAFPolicyApBundle(t *testing.T) {
	t.Parallel()

	bundleDir := t.TempDir()
	bundleName := "wafv5.tgz"
	bundlePath := filepath.Join(bundleDir, bundleName)

	if err := os.WriteFile(bundlePath, []byte("bundle"), 0o600); err != nil {
		t.Fatalf("failed to create test bundle file: %v", err)
	}

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[PoliciesAnnotationPlus] = "waf-policy"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/waf-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "waf-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				WAF: &conf_v1.WAF{
					Enable:   true,
					ApBundle: bundleName,
				},
			},
		},
	}

	configParams := NewDefaultConfigParams(context.Background(), true)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams: &StaticConfigParams{
			AppProtectBundlePath: bundleDir,
		},
		ingEx:                &cafeIngressEx,
		isPlus:               true,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if result.Servers[0].WAF == nil {
		t.Fatal("expected WAF config to be generated")
	}
	if result.Servers[0].WAF.ApBundle != bundlePath {
		t.Errorf("expected ApBundle %q, got %q", bundlePath, result.Servers[0].WAF.ApBundle)
	}
	if result.Servers[0].WAF.Enable != "on" {
		t.Errorf("expected WAF enable to be \"on\", got %q", result.Servers[0].WAF.Enable)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForIngressMTLS(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/policies"] = "my-test-policy"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/my-test-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-test-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				IngressMTLS: &conf_v1.IngressMTLS{
					ClientCertSecret: "ingress-mtls-secret",
					VerifyClient:     "on",
					VerifyDepth:      new(2),
				},
			},
		},
	}
	cafeIngressEx.SecretRefs[secrets.RefKey("default/ingress-mtls-secret", secrets.RoleCA)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-ingress-mtls-secret",
	}
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].IngressMTLS = &version2.IngressMTLS{
		ClientCert:   "/etc/nginx/secrets/default-ingress-mtls-secret",
		VerifyClient: "on",
		VerifyDepth:  2,
	}
	expected.Ingress.Annotations["nginx.org/policies"] = "my-test-policy"

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &cafeIngressEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesMinionWithIngressMTLSPolicy(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[0].Ingress.Annotations[PoliciesAnnotation] = "ingress-mtls-policy"
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/ingress-mtls-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "ingress-mtls-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				IngressMTLS: &conf_v1.IngressMTLS{
					ClientCertSecret: "ingress-mtls-secret",
					VerifyClient:     "on",
				},
			},
		},
	}

	result, resultWarnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	expectedPoliciesErrorReturn := &version2.Return{Code: 500}
	var found bool
	for _, loc := range result.Servers[0].Locations {
		if loc.MinionIngress != nil && loc.MinionIngress.Name == "cafe-ingress-coffee-minion" {
			found = true
			if diff := cmp.Diff(expectedPoliciesErrorReturn, loc.PoliciesErrorReturn); diff != "" {
				t.Errorf("Location.PoliciesErrorReturn mismatch for coffee minion (-want +got):\n%s", diff)
			}
		}
	}
	if !found {
		t.Fatal("coffee minion location not found in result")
	}

	const expectedWarning = "IngressMTLS policy default/ingress-mtls-policy is not allowed in the minion context"
	if !warningsContain(resultWarnings, expectedWarning) {
		t.Fatalf("expected warning containing %q, got %v", expectedWarning, resultWarnings)
	}
}

// TestGenerateNginxCfgWithMissingOrInvalidPolicy verifies that a standard Ingress referencing a
// policy that is absent from the Policies map (either deleted or excluded by validation) sets
// Server.PoliciesErrorReturn to 500. Both missing and invalid policies converge to the same
// code path in generatePolicies because getPolicies excludes invalid policies from the map.
// This branch extends the same logic to nginx.com/policies without changing its current behavior.
func TestGenerateNginxCfgWithMissingOrInvalidPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		annotation string
	}{
		{
			name:       "missing policy via nginx.org/policies",
			annotation: PoliciesAnnotation,
		},
		{
			name:       "missing policy via nginx.com/policies",
			annotation: PoliciesAnnotationPlus,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cafeIngressEx := createCafeIngressEx()
			cafeIngressEx.Ingress.Annotations[test.annotation] = "missing-policy"
			// Policies map is intentionally empty: the referenced policy is not present.
			cafeIngressEx.Policies = map[string]*conf_v1.Policy{}

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:  &StaticConfigParams{},
				ingEx:         &cafeIngressEx,
				isPlus:        true,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), true),
			})

			expectedPoliciesErrorReturn := &version2.Return{Code: 500}
			if diff := cmp.Diff(expectedPoliciesErrorReturn, result.Servers[0].PoliciesErrorReturn); diff != "" {
				t.Errorf("Server.PoliciesErrorReturn mismatch (-want +got):\n%s", diff)
			}

			const expectedWarning = "Policy default/missing-policy is missing or invalid"
			if !warningsContain(warnings, expectedWarning) {
				t.Fatalf("expected warning containing %q, got %v", expectedWarning, warnings)
			}
		})
	}
}

func TestGenerateNginxCfgWithMissingTLSSecret(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.SecretRefs[secrets.RefKey("default/cafe-secret", secrets.RoleTLS)].Error = errors.New("secret doesn't exist")
	configParams := NewDefaultConfigParams(context.Background(), false)

	result, resultWarnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               false,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	expectedSSLRejectHandshake := true
	expectedWarnings := Warnings{
		cafeIngressEx.Ingress: {
			"TLS secret cafe-secret is invalid: secret doesn't exist",
		},
	}

	resultSSLRejectHandshake := result.Servers[0].SSLRejectHandshake
	if !reflect.DeepEqual(resultSSLRejectHandshake, expectedSSLRejectHandshake) {
		t.Errorf("generateNginxCfg returned SSLRejectHandshake %v,  but expected %v", resultSSLRejectHandshake, expectedSSLRejectHandshake)
	}
	if diff := cmp.Diff(expectedWarnings, resultWarnings); diff != "" {
		t.Errorf("generateNginxCfg returned unexpected result (-want +got):\n%s", diff)
	}
}

func TestGenerateNginxCfgWithWildcardTLSSecret(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Spec.TLS[0].SecretName = ""
	configParams := NewDefaultConfigParams(context.Background(), false)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               false,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    true,
	})

	resultServer := result.Servers[0]
	if !reflect.DeepEqual(resultServer.SSLCertificate, pemFileNameForWildcardTLSSecret) {
		t.Errorf("generateNginxCfg returned SSLCertificate %v,  but expected %v", resultServer.SSLCertificate, pemFileNameForWildcardTLSSecret)
	}
	if !reflect.DeepEqual(resultServer.SSLCertificateKey, pemFileNameForWildcardTLSSecret) {
		t.Errorf("generateNginxCfg returned SSLCertificateKey %v,  but expected %v", resultServer.SSLCertificateKey, pemFileNameForWildcardTLSSecret)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForOIDCNative(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.com/policies"] = "oidc-native-policy"
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/oidc-native-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "oidc-native-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				OIDCNative: &conf_v1.OIDCNative{
					Issuer:   "https://keycloak.example.com/realms/master",
					ClientID: "client-id",
				},
			},
		},
	}

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	expected := createExpectedConfigForCafeIngressEx(isPlus)

	providerName := "oidc_default_oidc_native_policy_default_cafe_ingress_ing"
	expected.OIDCProviders = []version2.OIDCProvider{
		{
			Name:            providerName,
			PolicyKey:       "default/oidc-native-policy",
			Issuer:          "https://keycloak.example.com/realms/master",
			ClientID:        "client-id",
			RedirectURI:     "/oidc_callback_" + providerName,
			LogoutURI:       "",
			CookieName:      "NGX_OIDC_" + providerName,
			SessionStore:    "oidc_sessions_" + providerName,
			SSLVerify:       true,
			SSLName:         "",
			SSLVerifyDepth:  1,
			ProxyLocation:   "/_oidc_idp_" + providerName,
			ProxyBufferSize: "32k",
		},
	}
	expected.KeyValZones = []version2.KeyValZone{
		{
			Name: "oidc_sessions_" + providerName,
			Size: "10m",
		},
	}
	expected.Ingress.Annotations["nginx.com/policies"] = "oidc-native-policy"

	for i := range expected.Servers {
		expected.Servers[i].OIDCProviderName = providerName
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &cafeIngressEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgWithIPV6Disabled(t *testing.T) {
	t.Parallel()
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].DisableIPV6 = true

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{DisableIPV6: true},
		ingEx:                new(createCafeIngressEx()),
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if !cmp.Equal(expected, result) {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", cmp.Diff(expected, result))
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgSetsHasGRPCLocationsFalseWithoutGRPCServices(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	cafeIngressEx := createCafeIngressEx()
	expected := createExpectedConfigForCafeIngressEx(isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgSetsHasGRPCLocationsForMixedIngress(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc"
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].HasGRPCLocations = true
	expected.Servers[0].Locations[0].GRPC = true
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgSetsHasGRPCLocationsForGRPCOnlyIngress(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc,tea-svc"
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].GRPCOnly = true
	expected.Servers[0].HasGRPCLocations = true
	expected.Servers[0].Locations[0].GRPC = true
	expected.Servers[0].Locations[1].GRPC = true
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgSetsHasGRPCLocationsFalseForNonGRPCDefaultBackend(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Spec.Rules[0].HTTP.Paths = nil
	cafeIngressEx.Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc"
	cafeIngressEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "tea-svc",
			Port: networking.ServiceBackendPort{
				Number: 80,
			},
		},
	}
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	defaultBackendUpstream := expected.Upstreams[1]
	defaultBackendUpstream.Name = getNameForUpstream(cafeIngressEx.Ingress, emptyHostName, cafeIngressEx.Ingress.Spec.DefaultBackend)
	defaultBackendLocation := expected.Servers[0].Locations[1]
	defaultBackendLocation.Path = "/"
	defaultBackendLocation.Upstream = defaultBackendUpstream
	defaultBackendLocation.ProxyPass = "http://" + defaultBackendUpstream.Name
	expected.Upstreams = []version1.Upstream{defaultBackendUpstream}
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].Locations = []version1.Location{defaultBackendLocation}
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgSetsHasGRPCLocationsForGRPCDefaultBackend(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Spec.Rules[0].HTTP.Paths = nil
	cafeIngressEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "tea-svc",
			Port: networking.ServiceBackendPort{
				Number: 80,
			},
		},
	}
	cafeIngressEx.Ingress.Annotations["nginx.org/grpc-services"] = "tea-svc"
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	defaultBackendUpstream := expected.Upstreams[1]
	defaultBackendUpstream.Name = getNameForUpstream(cafeIngressEx.Ingress, emptyHostName, cafeIngressEx.Ingress.Spec.DefaultBackend)
	defaultBackendLocation := expected.Servers[0].Locations[1]
	defaultBackendLocation.Path = "/"
	defaultBackendLocation.Upstream = defaultBackendUpstream
	defaultBackendLocation.ProxyPass = "http://" + defaultBackendUpstream.Name
	defaultBackendLocation.GRPC = true
	expected.Upstreams = []version1.Upstream{defaultBackendUpstream}
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].GRPCOnly = true
	expected.Servers[0].HasGRPCLocations = true
	expected.Servers[0].Locations = []version1.Location{defaultBackendLocation}
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgSetsHasGRPCLocationsForMixedIngressWithGRPCDefaultBackend(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "tea-svc",
			Port: networking.ServiceBackendPort{
				Number: 80,
			},
		},
	}
	cafeIngressEx.Ingress.Annotations["nginx.org/grpc-services"] = "tea-svc"
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	defaultBackendUpstream := expected.Upstreams[1]
	defaultBackendUpstream.Name = getNameForUpstream(cafeIngressEx.Ingress, emptyHostName, cafeIngressEx.Ingress.Spec.DefaultBackend)
	defaultBackendLocation := expected.Servers[0].Locations[1]
	defaultBackendLocation.Path = "/"
	defaultBackendLocation.Upstream = defaultBackendUpstream
	defaultBackendLocation.ProxyPass = "http://" + defaultBackendUpstream.Name
	defaultBackendLocation.GRPC = true
	expected.Upstreams = []version1.Upstream{defaultBackendUpstream, expected.Upstreams[0], expected.Upstreams[1]}
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].HasGRPCLocations = true
	expected.Servers[0].Locations[1].GRPC = true
	expected.Servers[0].Locations = append(expected.Servers[0].Locations, defaultBackendLocation)
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestPathOrDefaultReturnDefault(t *testing.T) {
	t.Parallel()
	path := ""
	expected := "/"
	if pathOrDefault(path) != expected {
		t.Errorf("pathOrDefault(%q) should return %q", path, expected)
	}
}

func TestPathOrDefaultReturnActual(t *testing.T) {
	t.Parallel()
	path := "/path/to/resource"
	if pathOrDefault(path) != path {
		t.Errorf("pathOrDefault(%q) should return %q", path, path)
	}
}

func TestGenerateIngressPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pathType *networking.PathType
		path     string
		expected string
	}{
		{
			pathType: new(networking.PathTypeExact),
			path:     "/path/to/resource",
			expected: "= /path/to/resource",
		},
		{
			pathType: new(networking.PathTypePrefix),
			path:     "/path/to/resource",
			expected: "/path/to/resource",
		},
		{
			pathType: new(networking.PathTypeImplementationSpecific),
			path:     "/path/to/resource",
			expected: "/path/to/resource",
		},
		{
			pathType: nil,
			path:     "/path/to/resource",
			expected: "/path/to/resource",
		},
	}
	for _, test := range tests {
		result := generateIngressPath(test.path, test.pathType)
		if result != test.expected {
			t.Errorf("generateIngressPath(%v, %v) returned %v, but expected %v", test.path, test.pathType, result, test.expected)
		}
	}
}

// warningsContain checks whether any warning message across all objects in the
// Warnings map contains the given substring. This avoids pointer-identity issues
// with runtime.Object keys when comparing mergeable ingress warnings.
func warningsContain(w Warnings, substr string) bool {
	for _, msgs := range w {
		for _, msg := range msgs {
			if strings.Contains(msg, substr) {
				return true
			}
		}
	}
	return false
}

func createExpectedConfigForCafeIngressEx(isPlus bool) version1.IngressNginxConfig {
	upstreamZoneSize := "256k"
	if isPlus {
		upstreamZoneSize = "512k"
	}

	coffeeUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-cafe.example.com-coffee-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.1:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	if isPlus {
		coffeeUpstream.UpstreamLabels = version1.UpstreamLabels{
			Service:           "coffee-svc",
			ResourceType:      "ingress",
			ResourceName:      "cafe-ingress",
			ResourceNamespace: "default",
		}
	}

	teaUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.2:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	if isPlus {
		teaUpstream.UpstreamLabels = version1.UpstreamLabels{
			Service:           "tea-svc",
			ResourceType:      "ingress",
			ResourceName:      "cafe-ingress",
			ResourceNamespace: "default",
		}
	}

	expected := version1.IngressNginxConfig{
		Upstreams: []version1.Upstream{
			coffeeUpstream,
			teaUpstream,
		},
		Servers: []version1.Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []version1.Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						ProxySSLName:        "coffee-svc.default.svc",
						ProxyPass:           "http://default-cafe-ingress-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						ProxySSLName:        "tea-svc.default.svc",
						ProxyPass:           "http://default-cafe-ingress-cafe.example.com-tea-svc-80",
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
				HealthChecks:      make(map[string]version1.HealthCheck),
			},
		},
		Ingress: version1.Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
			},
		},
	}
	return expected
}

func TestGenerateNginxCfgCustomHTTPErrors_WithDefaultBackend(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "404, 500"
	cafeIngressEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "error-pages-svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}
	cafeIngressEx.Endpoints["error-pages-svc80"] = []string{"10.0.0.3:80"}

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(result.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(result.Servers))
	}
	srv := result.Servers[0]
	wantBackend := getNameForUpstream(cafeIngressEx.Ingress, emptyHostName, cafeIngressEx.Ingress.Spec.DefaultBackend)
	wantCodes := []int{404, 500}
	if !reflect.DeepEqual(srv.CustomHTTPErrorCodes, wantCodes) {
		t.Errorf("Server.CustomHTTPErrorCodes = %v, want %v", srv.CustomHTTPErrorCodes, wantCodes)
	}
	if srv.CustomHTTPErrorBackend != wantBackend {
		t.Errorf("Server.CustomHTTPErrorBackend = %q, want %q", srv.CustomHTTPErrorBackend, wantBackend)
	}
	// User-path locations must NOT carry codes for a standard Ingress —
	// server-level directives are inherited via NGINX's error_page inheritance.
	for _, loc := range srv.Locations {
		if len(loc.CustomHTTPErrorCodes) != 0 {
			t.Errorf("Location %q must not carry CustomHTTPErrorCodes on a standard Ingress (server-level covers all), got %v",
				loc.Path, loc.CustomHTTPErrorCodes)
		}
	}
}

func TestGenerateNginxCfgCustomHTTPErrors_WithoutDefaultBackend(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "404, 5xx"

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if len(warnings) == 0 {
		t.Errorf("expected a warning about missing spec.defaultBackend, got none")
	}
	srv := result.Servers[0]
	// Codes are still populated so the template can render proxy_intercept_errors on;
	// but without a matching error_page the annotation is functionally a no-op
	if len(srv.CustomHTTPErrorCodes) == 0 {
		t.Errorf("Server.CustomHTTPErrorCodes should be populated even without defaultBackend, got empty")
	}
	if srv.CustomHTTPErrorBackend != "" {
		t.Errorf("Server.CustomHTTPErrorBackend = %q, want empty", srv.CustomHTTPErrorBackend)
	}
}

func TestGenerateNginxCfgCustomHTTPErrors_MarksSyntheticDefaultBackendLocation(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "404"
	cafeIngressEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "error-pages-svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}
	cafeIngressEx.Endpoints["error-pages-svc80"] = []string{"10.0.0.3:80"}

	// Remove the /coffee and /tea paths so a synthesized "/" default-backend
	// location is the only content location on the server.
	cafeIngressEx.Ingress.Spec.Rules[0].HTTP.Paths = nil

	result, _ := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	srv := result.Servers[0]
	if len(srv.Locations) != 1 || srv.Locations[0].Path != "/" {
		t.Fatalf("expected a single synthesized '/' location, got %+v", srv.Locations)
	}
	// SkipCustomHTTPErrors must be set on the synthesized location so the
	// template emits proxy_intercept_errors off; and breaks the intercept
	// loop that would otherwise call the default backend twice per error.
	if !srv.Locations[0].SkipCustomHTTPErrors {
		t.Errorf("synthesized default-backend location must have SkipCustomHTTPErrors = true")
	}
}

// TestGenerateNginxCfgCustomHTTPErrors_StandardIgnoresGRPC verifies that a
// standard Ingress with a mix of gRPC and HTTP paths still renders
// server-level custom-http-errors. gRPC locations opt out naturally via their
// own error_page directives that override the server-level one; no per-path
// warning is emitted because there is no per-path decision to make.
func TestGenerateNginxCfgCustomHTTPErrors_StandardIgnoresGRPC(t *testing.T) {
	t.Parallel()

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true

	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "404, 500"
	cafeIngressEx.Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc"
	cafeIngressEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "error-pages-svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}
	cafeIngressEx.Endpoints["error-pages-svc80"] = []string{"10.0.0.3:80"}

	result, _ := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	srv := result.Servers[0]
	if srv.CustomHTTPErrorBackend == "" {
		t.Errorf("Server.CustomHTTPErrorBackend = empty, want the error-pages upstream (handler must be enabled)")
	}
	if !reflect.DeepEqual(srv.CustomHTTPErrorCodes, []int{404, 500}) {
		t.Errorf("Server.CustomHTTPErrorCodes = %v, want [404 500]", srv.CustomHTTPErrorCodes)
	}
	// No location-level codes for a standard Ingress even on the gRPC path;
	// interception is handled at server level and gRPC's own error_page block
	// (rendered by the template) overrides the server-level directive.
	for _, loc := range srv.Locations {
		if len(loc.CustomHTTPErrorCodes) != 0 {
			t.Errorf("Location %q must not carry CustomHTTPErrorCodes on a standard Ingress, got %v",
				loc.Path, loc.CustomHTTPErrorCodes)
		}
	}
}

// TestGenerateNginxCfgForMergeableIngressesCustomHTTPErrors_MasterAnnotation
// covers the mergeable-ingress path where the master carries the annotation
// and has spec.defaultBackend. The server-level directives render on the
// master server; no minion location gets per-location codes (they inherit via
// NGINX's error_page inheritance).
func TestGenerateNginxCfgForMergeableIngressesCustomHTTPErrors_MasterAnnotation(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "404, 500"
	mergeableIngresses.Master.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "error-pages-svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(result.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(result.Servers))
	}
	srv := result.Servers[0]

	wantBackend := getNameForUpstream(mergeableIngresses.Master.Ingress, emptyHostName, mergeableIngresses.Master.Ingress.Spec.DefaultBackend)
	if !reflect.DeepEqual(srv.CustomHTTPErrorCodes, []int{404, 500}) {
		t.Errorf("Server.CustomHTTPErrorCodes = %v, want [404 500]", srv.CustomHTTPErrorCodes)
	}
	if srv.CustomHTTPErrorBackend != wantBackend {
		t.Errorf("Server.CustomHTTPErrorBackend = %q, want %q", srv.CustomHTTPErrorBackend, wantBackend)
	}
	for _, loc := range srv.Locations {
		if len(loc.CustomHTTPErrorCodes) != 0 {
			t.Errorf("Location %q must not carry CustomHTTPErrorCodes when only the master has the annotation, got %v",
				loc.Path, loc.CustomHTTPErrorCodes)
		}
	}
}

// TestGenerateNginxCfgForMergeableIngressesCustomHTTPErrors_MinionOverride
// covers the case where a minion carries the annotation. Only that minion's
// location gets per-location codes; the shared handler is still enabled from
// the master's spec.defaultBackend via the enable-loop in
// generateNginxCfgForMergeableIngresses.
func TestGenerateNginxCfgForMergeableIngressesCustomHTTPErrors_MinionOverride(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "error-pages-svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}

	var coffee *IngressEx
	for _, m := range mergeableIngresses.Minions {
		if strings.Contains(m.Ingress.Name, "coffee") {
			coffee = m
			break
		}
	}
	if coffee == nil {
		t.Fatal("coffee minion not found in test fixture")
	}
	coffee.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "502, 503"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	srv := result.Servers[0]

	wantBackend := getNameForUpstream(mergeableIngresses.Master.Ingress, emptyHostName, mergeableIngresses.Master.Ingress.Spec.DefaultBackend)
	if len(srv.CustomHTTPErrorCodes) != 0 {
		t.Errorf("Server.CustomHTTPErrorCodes = %v, want empty (master has no annotation)", srv.CustomHTTPErrorCodes)
	}
	if srv.CustomHTTPErrorBackend != wantBackend {
		t.Errorf("Server.CustomHTTPErrorBackend = %q, want %q (handler must be enabled by minion annotation)",
			srv.CustomHTTPErrorBackend, wantBackend)
	}

	sawCoffee, sawTea := false, false
	for _, loc := range srv.Locations {
		switch loc.Path {
		case "/coffee":
			sawCoffee = true
			if !reflect.DeepEqual(loc.CustomHTTPErrorCodes, []int{502, 503}) {
				t.Errorf("coffee Location.CustomHTTPErrorCodes = %v, want [502 503]", loc.CustomHTTPErrorCodes)
			}
		case "/tea":
			sawTea = true
			if len(loc.CustomHTTPErrorCodes) != 0 {
				t.Errorf("tea Location.CustomHTTPErrorCodes = %v, want empty (only coffee minion has the annotation)", loc.CustomHTTPErrorCodes)
			}
		}
	}
	if !sawCoffee || !sawTea {
		t.Fatalf("expected /coffee and /tea locations, saw coffee=%v tea=%v", sawCoffee, sawTea)
	}
}

// TestGenerateNginxCfgForMergeableIngressesCustomHTTPErrors_MinionWithoutMasterDefaultBackend
// covers the warning path: a minion sets the annotation but the master has no
// spec.defaultBackend. A Kubernetes warning event must be added, and the
// shared handler location must not render (CustomHTTPErrorBackend stays empty).
func TestGenerateNginxCfgForMergeableIngressesCustomHTTPErrors_MinionWithoutMasterDefaultBackend(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	// Master intentionally has no spec.defaultBackend.

	var coffee *IngressEx
	for _, m := range mergeableIngresses.Minions {
		if strings.Contains(m.Ingress.Name, "coffee") {
			coffee = m
			break
		}
	}
	if coffee == nil {
		t.Fatal("coffee minion not found in test fixture")
	}
	coffee.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "404"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	var foundWarning bool
	for _, msgs := range warnings {
		for _, m := range msgs {
			if strings.Contains(m, CustomHTTPErrorsAnnotation) && strings.Contains(m, "spec.defaultBackend") {
				foundWarning = true
			}
		}
	}
	if !foundWarning {
		t.Errorf("expected a warning about missing master spec.defaultBackend, got warnings=%v", warnings)
	}

	srv := result.Servers[0]
	if srv.CustomHTTPErrorBackend != "" {
		t.Errorf("Server.CustomHTTPErrorBackend = %q, want empty (no master spec.defaultBackend)", srv.CustomHTTPErrorBackend)
	}
	// The minion's location still carries codes; the template renders
	// proxy_intercept_errors on; without a matching error_page (functional no-op
	// at request time, but faithfully reflects what the annotation asked for).
	var coffeeCodes []int
	for _, loc := range srv.Locations {
		if loc.Path == "/coffee" {
			coffeeCodes = loc.CustomHTTPErrorCodes
			break
		}
	}
	if !reflect.DeepEqual(coffeeCodes, []int{404}) {
		t.Errorf("coffee Location.CustomHTTPErrorCodes = %v, want [404]", coffeeCodes)
	}
}

func TestGenerateNginxCfgForMergeableIngressesUpstreamVhost_MasterAnnotation(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations[UpstreamVhostAnnotation] = "master.example.com"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(result.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(result.Servers))
	}

	sawCoffee, sawTea := false, false
	for _, loc := range result.Servers[0].Locations {
		switch loc.Path {
		case "/coffee":
			sawCoffee = true
			if loc.UpstreamVhost != "master.example.com" {
				t.Errorf("coffee Location.UpstreamVhost = %q, want inherited %q", loc.UpstreamVhost, "master.example.com")
			}
		case "/tea":
			sawTea = true
			if loc.UpstreamVhost != "master.example.com" {
				t.Errorf("tea Location.UpstreamVhost = %q, want inherited %q", loc.UpstreamVhost, "master.example.com")
			}
		}
	}
	if !sawCoffee || !sawTea {
		t.Fatalf("expected /coffee and /tea locations, saw coffee=%v tea=%v", sawCoffee, sawTea)
	}
}

func TestGenerateNginxCfgForMergeableIngressesUpstreamVhost_MinionOverride(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations[UpstreamVhostAnnotation] = "master.example.com"

	var coffee *IngressEx
	for _, m := range mergeableIngresses.Minions {
		if strings.Contains(m.Ingress.Name, "coffee") {
			coffee = m
			break
		}
	}
	if coffee == nil {
		t.Fatal("coffee minion not found in test fixture")
	}
	coffee.Ingress.Annotations[UpstreamVhostAnnotation] = "coffee.example.com"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}

	sawCoffee, sawTea := false, false
	for _, loc := range result.Servers[0].Locations {
		switch loc.Path {
		case "/coffee":
			sawCoffee = true
			if loc.UpstreamVhost != "coffee.example.com" {
				t.Errorf("coffee Location.UpstreamVhost = %q, want minion override %q", loc.UpstreamVhost, "coffee.example.com")
			}
		case "/tea":
			sawTea = true
			if loc.UpstreamVhost != "master.example.com" {
				t.Errorf("tea Location.UpstreamVhost = %q, want inherited %q", loc.UpstreamVhost, "master.example.com")
			}
		}
	}
	if !sawCoffee || !sawTea {
		t.Fatalf("expected /coffee and /tea locations, saw coffee=%v tea=%v", sawCoffee, sawTea)
	}
}

func TestGenerateNginxCfgForMergeableIngressesUpstreamVhost_MinionOnly(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()

	var coffee *IngressEx
	for _, m := range mergeableIngresses.Minions {
		if strings.Contains(m.Ingress.Name, "coffee") {
			coffee = m
			break
		}
	}
	if coffee == nil {
		t.Fatal("coffee minion not found in test fixture")
	}
	coffee.Ingress.Annotations[UpstreamVhostAnnotation] = "coffee.example.com"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		isPlus:        false,
		staticParams:  &StaticConfigParams{},
	})

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}

	sawCoffee, sawTea := false, false
	for _, loc := range result.Servers[0].Locations {
		switch loc.Path {
		case "/coffee":
			sawCoffee = true
			if loc.UpstreamVhost != "coffee.example.com" {
				t.Errorf("coffee Location.UpstreamVhost = %q, want %q", loc.UpstreamVhost, "coffee.example.com")
			}
		case "/tea":
			sawTea = true
			if loc.UpstreamVhost != "" {
				t.Errorf("tea Location.UpstreamVhost = %q, want empty (no annotation on master or tea minion)", loc.UpstreamVhost)
			}
		}
	}
	if !sawCoffee || !sawTea {
		t.Fatalf("expected /coffee and /tea locations, saw coffee=%v tea=%v", sawCoffee, sawTea)
	}
}

func TestGenerateNginxCfgForHostInProxySetHeadersWarning(t *testing.T) {
	t.Parallel()

	cafeIngressEx := createCafeIngressEx()
	expectedWarning := fmt.Sprintf("Host in '%s' creates a duplicate 'proxy_set_header Host' directive; remove it and use '%s' to set the upstream Host.", ProxySetHeadersAnnotation, UpstreamVhostAnnotation)

	tests := []struct {
		annotations      map[string]string
		expectedWarnings Warnings
		msg              string
	}{
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "Host: example.internal",
			},
			expectedWarnings: Warnings{cafeIngressEx.Ingress: {expectedWarning}},
			msg:              "Host with value generates warning",
		},
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "Host",
			},
			expectedWarnings: Warnings{cafeIngressEx.Ingress: {expectedWarning}},
			msg:              "bare Host generates warning",
		},
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "host: example.internal",
			},
			expectedWarnings: Warnings{cafeIngressEx.Ingress: {expectedWarning}},
			msg:              "lowercase host generates warning",
		},
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "HOST: example.internal",
			},
			expectedWarnings: Warnings{cafeIngressEx.Ingress: {expectedWarning}},
			msg:              "uppercase HOST generates warning",
		},
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "X-Forwarded-ABC,Host: example.internal",
			},
			expectedWarnings: Warnings{cafeIngressEx.Ingress: {expectedWarning}},
			msg:              "Host mixed with other headers generates warning",
		},
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "Host: a.internal,Host: b.internal",
			},
			expectedWarnings: Warnings{cafeIngressEx.Ingress: {expectedWarning}},
			msg:              "multiple Host entries generate a single warning",
		},
		{
			annotations: map[string]string{
				ProxySetHeadersAnnotation: "X-Forwarded-ABC",
			},
			expectedWarnings: Warnings{},
			msg:              "no Host header does not generate warning",
		},
		{
			annotations:      map[string]string{},
			expectedWarnings: Warnings{},
			msg:              "no proxy-set-headers annotation",
		},
	}

	for _, test := range tests {
		cafeIngressEx.Ingress.Annotations = test.annotations
		configParams := NewDefaultConfigParams(context.Background(), false)

		_, warnings := generateNginxCfg(NginxCfgParams{
			staticParams:  &StaticConfigParams{},
			ingEx:         &cafeIngressEx,
			BaseCfgParams: configParams,
			isPlus:        false,
		})

		if !reflect.DeepEqual(test.expectedWarnings, warnings) {
			t.Errorf("generateNginxCfg() returned %v but expected %v for the case of %s", warnings, test.expectedWarnings, test.msg)
		}
	}
}

func createCafeIngressEx() IngressEx {
	cafeIngress := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
			},
		},
		Spec: networking.IngressSpec{
			TLS: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			Rules: []networking.IngressRule{
				{
					Host: "cafe.example.com",
					IngressRuleValue: networking.IngressRuleValue{
						HTTP: &networking.HTTPIngressRuleValue{
							Paths: []networking.HTTPIngressPath{
								{
									Path: "/coffee",
									Backend: networking.IngressBackend{
										Service: &networking.IngressServiceBackend{
											Name: "coffee-svc",
											Port: networking.ServiceBackendPort{
												Number: 80,
											},
										},
									},
								},
								{
									Path: "/tea",
									Backend: networking.IngressBackend{
										Service: &networking.IngressServiceBackend{
											Name: "tea-svc",
											Port: networking.ServiceBackendPort{
												Number: 80,
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	cafeIngressEx := IngressEx{
		Ingress: &cafeIngress,
		Endpoints: map[string][]string{
			"coffee-svc80": {"10.0.0.1:80"},
			"tea-svc80":    {"10.0.0.2:80"},
		},
		ExternalNameSvcs: map[string]bool{},
		ValidHosts: map[string]bool{
			"cafe.example.com": true,
		},
		SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
				Secret: &v1.Secret{},
				Path:   "/etc/nginx/secrets/default-cafe-secret",
			},
		},
	}
	return cafeIngressEx
}

func TestGenerateNginxCfgForMergeableIngresses(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	isPlus := false
	expected := createExpectedConfigForMergeableCafeIngress(isPlus)

	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               false,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesAddHeaderInherit(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations[AddHeaderInheritAnnotation] = addHeaderInheritMerge
	for i, minion := range mergeableIngresses.Minions {
		if strings.Contains(minion.Ingress.Name, "coffee") {
			mergeableIngresses.Minions[i].Ingress.Annotations[AddHeaderInheritAnnotation] = addHeaderInheritOff
		}
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].AddHeaderInherit = addHeaderInheritMerge
	expected.Ingress.Annotations[AddHeaderInheritAnnotation] = addHeaderInheritMerge
	for i, location := range expected.Servers[0].Locations {
		if location.MinionIngress.Name == "cafe-ingress-coffee-minion" {
			expected.Servers[0].Locations[i].AddHeaderInherit = addHeaderInheritOff
			expected.Servers[0].Locations[i].MinionIngress.Annotations[AddHeaderInheritAnnotation] = addHeaderInheritOff
		}
	}

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesSetsHasGRPCLocationsForMixedMinions(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/grpc-services"] = mergeableIngresses.Minions[1].Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].HasGRPCLocations = true
	expected.Servers[0].Locations[1].GRPC = true
	expected.Servers[0].Locations[1].MinionIngress.Annotations["nginx.org/grpc-services"] = "tea-svc"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesSetsGRPCOnlyForGRPCOnlyMinions(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/grpc-services"] = mergeableIngresses.Minions[0].Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/grpc-services"] = mergeableIngresses.Minions[1].Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	configParams.HTTP2 = true

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].HTTP2 = true
	expected.HTTP2 = true
	expected.Servers[0].GRPCOnly = true
	expected.Servers[0].HasGRPCLocations = true
	expected.Servers[0].Locations[0].GRPC = true
	expected.Servers[0].Locations[0].MinionIngress.Annotations["nginx.org/grpc-services"] = "coffee-svc"
	expected.Servers[0].Locations[1].GRPC = true
	expected.Servers[0].Locations[1].MinionIngress.Annotations["nginx.org/grpc-services"] = "tea-svc"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxConfigForCrossNamespaceMergeableIngresses(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	// change the namespaces of the minions to be coffee and tea
	for i, m := range mergeableIngresses.Minions {
		if strings.Contains(m.Ingress.Name, "coffee") {
			mergeableIngresses.Minions[i].Ingress.Namespace = "coffee"
		} else {
			mergeableIngresses.Minions[i].Ingress.Namespace = "tea"
		}
	}

	expected := createExpectedConfigForCrossNamespaceMergeableCafeIngress()
	configParams := NewDefaultConfigParams(context.Background(), false)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               false,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForJWT(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations[JWTKeyAnnotation] = "cafe-jwk"
	mergeableIngresses.Master.Ingress.Annotations[JWTRealmAnnotation] = "Cafe"
	mergeableIngresses.Master.Ingress.Annotations[JWTTokenAnnotation] = "$cookie_auth_token"
	mergeableIngresses.Master.Ingress.Annotations[JWTLoginURLAnnotation] = "https://login.example.com"
	mergeableIngresses.Master.SecretRefs[secrets.RefKey("default/cafe-jwk", secrets.RoleJWK)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-cafe-jwk",
	}

	mergeableIngresses.Minions[0].Ingress.Annotations[JWTKeyAnnotation] = "coffee-jwk"
	mergeableIngresses.Minions[0].Ingress.Annotations[JWTRealmAnnotation] = "Coffee"
	mergeableIngresses.Minions[0].Ingress.Annotations[JWTTokenAnnotation] = "$cookie_auth_token_coffee"
	mergeableIngresses.Minions[0].Ingress.Annotations[JWTLoginURLAnnotation] = "https://login.coffee.example.com"
	mergeableIngresses.Minions[0].SecretRefs[secrets.RefKey("default/coffee-jwk", secrets.RoleJWK)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-coffee-jwk",
	}

	isPlus := true

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].JWTAuth = &version1.JWTAuth{
		Key:                  "/etc/nginx/secrets/default-cafe-jwk",
		Realm:                "Cafe",
		Token:                "$cookie_auth_token",
		RedirectLocationName: "@login_url_default-cafe-ingress-master",
	}
	expected.Servers[0].Locations[0].JWTAuth = &version1.JWTAuth{
		Key:                  "/etc/nginx/secrets/default-coffee-jwk",
		Realm:                "Coffee",
		Token:                "$cookie_auth_token_coffee",
		RedirectLocationName: "@login_url_default-cafe-ingress-coffee-minion",
	}
	expected.Servers[0].JWTRedirectLocations = []version1.JWTRedirectLocation{
		{
			Name:     "@login_url_default-cafe-ingress-master",
			LoginURL: "https://login.example.com",
		},
		{
			Name:     "@login_url_default-cafe-ingress-coffee-minion",
			LoginURL: "https://login.coffee.example.com",
		},
	}

	minionJwtKeyFileNames := make(map[string]string)
	minionJwtKeyFileNames[objectMetaToFileName(&mergeableIngresses.Minions[0].Ingress.ObjectMeta)] = "/etc/nginx/secrets/default-coffee-jwk"
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if !reflect.DeepEqual(result.Servers[0].JWTAuth, expected.Servers[0].JWTAuth) {
		t.Errorf("generateNginxCfgForMergeableIngresses returned \n%v,  but expected \n%v", result.Servers[0].JWTAuth, expected.Servers[0].JWTAuth)
	}
	if !reflect.DeepEqual(result.Servers[0].Locations[0].JWTAuth, expected.Servers[0].Locations[0].JWTAuth) {
		t.Errorf("generateNginxCfgForMergeableIngresses returned \n%v,  but expected \n%v", result.Servers[0].Locations[0].JWTAuth, expected.Servers[0].Locations[0].JWTAuth)
	}
	if !reflect.DeepEqual(result.Servers[0].JWTRedirectLocations, expected.Servers[0].JWTRedirectLocations) {
		t.Errorf("generateNginxCfgForMergeableIngresses returned \n%v,  but expected \n%v", result.Servers[0].JWTRedirectLocations, expected.Servers[0].JWTRedirectLocations)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForBasicAuth(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/basic-auth-secret"] = "cafe-htpasswd"
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/basic-auth-realm"] = "Cafe"
	mergeableIngresses.Master.SecretRefs[secrets.RefKey("default/cafe-htpasswd", secrets.RoleHtpasswd)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-cafe-htpasswd",
	}

	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/basic-auth-secret"] = "coffee-htpasswd"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/basic-auth-realm"] = "Coffee"
	mergeableIngresses.Minions[0].SecretRefs[secrets.RefKey("default/coffee-htpasswd", secrets.RoleHtpasswd)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-coffee-htpasswd",
	}

	isPlus := false

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].BasicAuth = &version1.BasicAuth{
		Secret: "/etc/nginx/secrets/default-cafe-htpasswd",
		Realm:  "Cafe",
	}
	expected.Servers[0].Locations[0].BasicAuth = &version1.BasicAuth{
		Secret: "/etc/nginx/secrets/default-coffee-htpasswd",
		Realm:  "Coffee",
	}

	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if !reflect.DeepEqual(result.Servers[0].BasicAuth, expected.Servers[0].BasicAuth) {
		t.Errorf("generateNginxCfgForMergeableIngresses returned \n%v,  but expected \n%v", result.Servers[0].BasicAuth, expected.Servers[0].BasicAuth)
	}
	if !reflect.DeepEqual(result.Servers[0].Locations[0].BasicAuth, expected.Servers[0].Locations[0].BasicAuth) {
		t.Errorf("generateNginxCfgForMergeableIngresses returned \n%v,  but expected \n%v", result.Servers[0].Locations[0].BasicAuth, expected.Servers[0].Locations[0].BasicAuth)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesMasterWithAccessControl(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/policies"] = "my-test-policy"
	mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{
		"default/my-test-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-test-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				AccessControl: &conf_v1.AccessControl{
					Allow: []string{"10.0.0.1/24"},
				},
			},
		},
	}
	isPlus := false

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Ingress.Annotations["nginx.org/policies"] = "my-test-policy"
	expected.Servers[0].Allow = []string{"10.0.0.1/24"}

	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesMinionWithAccessControl(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	for i, m := range mergeableIngresses.Minions {
		if strings.Contains(m.Ingress.Name, "coffee") {
			mergeableIngresses.Minions[i].Ingress.Annotations["nginx.org/policies"] = "my-test-policy"
		}
	}

	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/my-test-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-test-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				AccessControl: &conf_v1.AccessControl{
					Allow: []string{"10.0.0.1/24"},
				},
			},
		},
	}
	isPlus := false

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)

	for i := range expected.Servers[0].Locations {
		if expected.Servers[0].Locations[i].MinionIngress.Name == "cafe-ingress-coffee-minion" {
			expected.Servers[0].Locations[i].MinionIngress.Annotations["nginx.org/policies"] = "my-test-policy"
			expected.Servers[0].Locations[i].Allow = []string{"10.0.0.1/24"}
		}
	}

	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesEgressMTLSPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                    string
		configureMinionOverride bool
	}{
		{name: "inherits master policy"},
		{name: "minion policy overrides master", configureMinionOverride: true},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			mergeableIngresses.Master.Ingress.Annotations[PoliciesAnnotation] = "master-egress-mtls-policy"
			mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{
				"default/master-egress-mtls-policy": newEgressMTLSPolicy(
					"master-egress-mtls-policy",
					"egress-mtls-secret",
					"egress-trusted-ca-secret",
					"secure-app.example.com",
					true,
					2,
				),
			}
			addEgressMTLSSecretRefs(mergeableIngresses.Master.SecretRefs)

			for _, minion := range mergeableIngresses.Minions {
				minion.Ingress.Annotations["nginx.org/ssl-services"] = minion.Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name
				addEgressMTLSSecretRefs(minion.SecretRefs)
			}

			if test.configureMinionOverride {
				mergeableIngresses.Minions[0].Ingress.Annotations[PoliciesAnnotation] = "coffee-egress-mtls-policy"
				mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
					"default/coffee-egress-mtls-policy": newEgressMTLSPolicy(
						"coffee-egress-mtls-policy",
						"egress-mtls-secret-alt",
						"egress-trusted-ca-secret-alt",
						"coffee.example.com",
						false,
						4,
					),
				}
			}

			result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs:        mergeableIngresses,
				BaseCfgParams:        NewDefaultConfigParams(context.Background(), false),
				isPlus:               false,
				isResolverConfigured: false,
				staticParams:         &StaticConfigParams{},
				isWildcardEnabled:    false,
			})

			if len(warnings) != 0 {
				t.Fatalf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
			}

			masterEgressMTLS := expectedEgressMTLSConfig(
				"/etc/nginx/secrets/default-egress-mtls-secret",
				"/etc/nginx/secrets/default-egress-trusted-ca-secret",
				"secure-app.example.com",
				true,
				2,
			)
			coffeeOverrideEgressMTLS := expectedEgressMTLSConfig(
				"/etc/nginx/secrets/default-egress-mtls-secret-alt",
				"/etc/nginx/secrets/default-egress-trusted-ca-secret-alt",
				"coffee.example.com",
				false,
				4,
			)

			if diff := cmp.Diff(masterEgressMTLS, result.Servers[0].EgressMTLS); diff != "" {
				t.Fatalf("mergeable server egress mTLS mismatch (-want +got):\n%s", diff)
			}

			for _, loc := range result.Servers[0].Locations {
				if !loc.SSL {
					t.Fatalf("location %s should proxy to a TLS upstream", loc.Path)
				}

				var want *version2.EgressMTLS
				if test.configureMinionOverride && loc.MinionIngress.Name == "cafe-ingress-coffee-minion" {
					want = coffeeOverrideEgressMTLS
				}

				if diff := cmp.Diff(want, loc.EgressMTLS); diff != "" {
					t.Fatalf("location %s egress mTLS mismatch (-want +got):\n%s", loc.Path, diff)
				}
			}
		})
	}
}

func TestGenerateNginxCfgForMergeableIngressesGRPCEgressMTLSPolicyOnMinion(t *testing.T) {
	t.Parallel()

	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[0].Ingress.Annotations[PoliciesAnnotation] = "coffee-egress-mtls-policy"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/grpc-services"] = mergeableIngresses.Minions[0].Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/coffee-egress-mtls-policy": newEgressMTLSPolicy(
			"coffee-egress-mtls-policy",
			"egress-mtls-secret-alt",
			"egress-trusted-ca-secret-alt",
			"coffee.example.com",
			false,
			4,
		),
	}
	addEgressMTLSSecretRefs(mergeableIngresses.Minions[0].SecretRefs)
	configParams := NewDefaultConfigParams(context.Background(), false)
	configParams.HTTP2 = true

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		BaseCfgParams:        configParams,
		isPlus:               false,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if len(warnings) != 0 {
		t.Fatalf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}

	want := expectedEgressMTLSConfig(
		"/etc/nginx/secrets/default-egress-mtls-secret-alt",
		"/etc/nginx/secrets/default-egress-trusted-ca-secret-alt",
		"coffee.example.com",
		false,
		4,
	)

	found := false
	for _, loc := range result.Servers[0].Locations {
		if loc.MinionIngress == nil || loc.MinionIngress.Name != "cafe-ingress-coffee-minion" {
			continue
		}

		found = true
		if !loc.GRPC {
			t.Fatalf("location %s should be marked as gRPC", loc.Path)
		}
		if loc.SSL {
			t.Fatalf("location %s should not require ssl-services for this regression case", loc.Path)
		}
		if diff := cmp.Diff(want, loc.EgressMTLS); diff != "" {
			t.Fatalf("location %s egress mTLS mismatch (-want +got):\n%s", loc.Path, diff)
		}
	}

	if !found {
		t.Fatal("expected to find coffee minion location")
	}
}

// TestGenerateNginxCfgForMergeableIngressesMasterWithMissingOrInvalidPolicy verifies that a
// master Ingress referencing a policy absent from the Policies map sets Server.PoliciesErrorReturn
// to 500. Both missing and invalid policies converge to the same code path.
// This branch extends the same logic to nginx.com/policies without changing its current behavior.
func TestGenerateNginxCfgForMergeableIngressesMasterWithMissingOrInvalidPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		annotation string
	}{
		{
			name:       "master missing policy via nginx.org/policies",
			annotation: PoliciesAnnotation,
		},
		{
			name:       "master missing policy via nginx.com/policies",
			annotation: PoliciesAnnotationPlus,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			mergeableIngresses.Master.Ingress.Annotations[test.annotation] = "missing-policy"
			mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{}

			result, resultWarnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs: mergeableIngresses,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), true),
				isPlus:        true,
				staticParams:  &StaticConfigParams{},
			})

			expectedPoliciesErrorReturn := &version2.Return{Code: 500}
			if diff := cmp.Diff(expectedPoliciesErrorReturn, result.Servers[0].PoliciesErrorReturn); diff != "" {
				t.Errorf("Server.PoliciesErrorReturn mismatch (-want +got):\n%s", diff)
			}

			const expectedWarning = "Policy default/missing-policy is missing or invalid"
			if !warningsContain(resultWarnings, expectedWarning) {
				t.Fatalf("expected warning containing %q, got %v", expectedWarning, resultWarnings)
			}
		})
	}
}

// TestGenerateNginxCfgForMergeableIngressesMinionWithMissingOrInvalidPolicy verifies that a
// minion Ingress referencing a policy absent from the Policies map sets
// Location.PoliciesErrorReturn to 500 on the corresponding location.
// This branch extends the same logic to nginx.com/policies without changing its current behavior.
func TestGenerateNginxCfgForMergeableIngressesMinionWithMissingOrInvalidPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		annotation string
	}{
		{
			name:       "minion missing policy via nginx.org/policies",
			annotation: PoliciesAnnotation,
		},
		{
			name:       "minion missing policy via nginx.com/policies",
			annotation: PoliciesAnnotationPlus,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			mergeableIngresses.Minions[0].Ingress.Annotations[test.annotation] = "missing-policy"
			mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{}

			result, resultWarnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs: mergeableIngresses,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), true),
				isPlus:        true,
				staticParams:  &StaticConfigParams{},
			})

			expectedPoliciesErrorReturn := &version2.Return{Code: 500}
			var found bool
			for _, loc := range result.Servers[0].Locations {
				if loc.MinionIngress != nil && loc.MinionIngress.Name == "cafe-ingress-coffee-minion" {
					found = true
					if diff := cmp.Diff(expectedPoliciesErrorReturn, loc.PoliciesErrorReturn); diff != "" {
						t.Errorf("Location.PoliciesErrorReturn mismatch for coffee minion (-want +got):\n%s", diff)
					}
				}
			}
			if !found {
				t.Fatal("coffee minion location not found in result")
			}

			const expectedWarning = "Policy default/missing-policy is missing or invalid"
			if !warningsContain(resultWarnings, expectedWarning) {
				t.Fatalf("expected warning containing %q, got %v", expectedWarning, resultWarnings)
			}
		})
	}
}

func TestGenerateNginxCfgForMergeableIngressesMinionWithOIDCNative(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.com/policies"] = "oidc-native-policy"
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/oidc-native-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "oidc-native-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				OIDCNative: &conf_v1.OIDCNative{
					Issuer:   "https://keycloak.example.com/realms/master",
					ClientID: "client-id",
				},
			},
		},
	}

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	expected := createExpectedConfigForMergeableCafeIngress(isPlus)

	providerName := "oidc_default_oidc_native_policy_default_cafe_ingress_master_ing"
	expected.OIDCProviders = []version2.OIDCProvider{
		{
			Name:            providerName,
			PolicyKey:       "default/oidc-native-policy",
			Issuer:          "https://keycloak.example.com/realms/master",
			ClientID:        "client-id",
			RedirectURI:     "/oidc_callback_" + providerName,
			LogoutURI:       "",
			CookieName:      "NGX_OIDC_" + providerName,
			SessionStore:    "oidc_sessions_" + providerName,
			SSLVerify:       true,
			SSLName:         "",
			SSLVerifyDepth:  1,
			ProxyLocation:   "/_oidc_idp_" + providerName,
			ProxyBufferSize: "32k",
		},
	}
	expected.KeyValZones = []version2.KeyValZone{
		{
			Name: "oidc_sessions_" + providerName,
			Size: "10m",
		},
	}

	for i, loc := range expected.Servers[0].Locations {
		if loc.Path == "/coffee" {
			expected.Servers[0].Locations[i].OIDCProviderName = providerName
			expected.Servers[0].Locations[i].MinionIngress.Annotations["nginx.com/policies"] = "oidc-native-policy"
		}
	}

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		mergeableIngs: mergeableIngresses,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesDuplicateRedirectURIConflict(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.com/policies"] = "oidc-native-policy-1"
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/oidc-native-policy-1": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "oidc-native-policy-1",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				OIDCNative: &conf_v1.OIDCNative{
					Issuer:      "https://keycloak.example.com/realms/master",
					ClientID:    "client-id-1",
					RedirectURI: "/oidc_callback",
				},
			},
		},
	}
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.com/policies"] = "oidc-native-policy-2"
	mergeableIngresses.Minions[1].Policies = map[string]*conf_v1.Policy{
		"default/oidc-native-policy-2": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "oidc-native-policy-2",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				OIDCNative: &conf_v1.OIDCNative{
					Issuer:      "https://keycloak.example.com/realms/master",
					ClientID:    "client-id-2",
					RedirectURI: "/oidc_callback",
				},
			},
		},
	}

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	_, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		mergeableIngs: mergeableIngresses,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if len(warnings) == 0 {
		t.Fatal("expected warning about conflicting redirectURI across minions, got none")
	}
}

func TestGenerateNginxCfgForMergeableIngressesWithUseClusterIP(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/use-cluster-ip"] = "true"

	isPlus := false

	expected := createExpectedConfigForMergeableCafeIngressWithUseClusterIP()
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func createExpectedConfigForMergeableCafeIngressWithUseClusterIP() version1.IngressNginxConfig {
	upstreamZoneSize := "256k"
	coffeeUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.1:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	teaUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.2:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	expected := version1.IngressNginxConfig{
		Upstreams: []version1.Upstream{
			coffeeUpstream,
			teaUpstream,
		},
		Servers: []version1.Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []version1.Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &version1.Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"kubernetes.io/ingress.class":      "nginx",
								"nginx.org/mergeable-ingress-type": "minion",
								"nginx.org/use-cluster-ip":         "true",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &version1.Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"kubernetes.io/ingress.class":      "nginx",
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
				HealthChecks:      make(map[string]version1.HealthCheck),
			},
		},
		Ingress: version1.Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class":      "nginx",
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	return expected
}

func createExpectedConfigForCafeIngressWithUseClusterIPNamedPorts() version1.IngressNginxConfig {
	upstreamZoneSize := "256k"

	coffeeUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-cafe.example.com-coffee-svc-custom-port-name",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.109.204.250:3000",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}

	teaUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.109.204.250:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}

	expected := version1.IngressNginxConfig{
		Upstreams: []version1.Upstream{
			coffeeUpstream,
			teaUpstream,
		},
		Servers: []version1.Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []version1.Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",

						ProxyBuffering: true,
						ProxySSLName:   "coffee-svc.default.svc",
						ProxyPass:      "http://default-cafe-ingress-cafe.example.com-coffee-svc-custom-port-name",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						ProxySSLName:        "tea-svc.default.svc",
						ProxyPass:           "http://default-cafe-ingress-cafe.example.com-tea-svc-80",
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
				HealthChecks:      make(map[string]version1.HealthCheck),
			},
		},
		Ingress: version1.Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
				"nginx.org/use-cluster-ip":    "true",
			},
		},
	}
	return expected
}

func createExpectedConfigForCafeIngressWithUseClusterIP() version1.IngressNginxConfig {
	upstreamZoneSize := "256k"

	coffeeUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-cafe.example.com-coffee-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.1:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}

	teaUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.2:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}

	expected := version1.IngressNginxConfig{
		Upstreams: []version1.Upstream{
			coffeeUpstream,
			teaUpstream,
		},
		Servers: []version1.Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []version1.Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						ProxySSLName:        "coffee-svc.default.svc",
						ProxyPass:           "http://default-cafe-ingress-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						ProxySSLName:        "tea-svc.default.svc",
						ProxyPass:           "http://default-cafe-ingress-cafe.example.com-tea-svc-80",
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
				HealthChecks:      make(map[string]version1.HealthCheck),
			},
		},
		Ingress: version1.Ingress{
			Name:      "cafe-ingress",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
				"nginx.org/use-cluster-ip":    "true",
			},
		},
	}
	return expected
}

func TestGenerateNginxCfgWithUseClusterIP(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/use-cluster-ip"] = "true"
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressWithUseClusterIP()

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               false,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgWithUseClusterIPWithNamedPorts(t *testing.T) {
	t.Parallel()
	customPort := 3000
	customPortName := "custom-port-name"
	clusterIP := "10.109.204.250"
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/use-cluster-ip"] = "true"
	cafeIngressEx.Endpoints["coffee-svccustom-port-name"] = make([]string, 1)

	// coffee will use a named port
	cafeIngressEx.Endpoints["coffee-svccustom-port-name"][0] = fmt.Sprintf("%s:%d", clusterIP, customPort)

	// tea will not use a named port
	cafeIngressEx.Endpoints["tea-svc80"][0] = fmt.Sprintf("%s:%d", clusterIP, 80)

	// unset the port number and set the port name for the /coffee path
	cafeIngressEx.Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port.Number = 0
	cafeIngressEx.Ingress.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port.Name = customPortName

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressWithUseClusterIPNamedPorts()

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               false,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForLimitReq(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-rate"] = "200r/s"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-key"] = "${request_uri}"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-burst"] = "100"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-no-delay"] = "true"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-delay"] = "80"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-reject-code"] = "503"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-dry-run"] = "true"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-log-level"] = "info"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-zone-size"] = "11m"

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expectedZones := []version1.LimitReqZone{
		{
			Name: "default/cafe-ingress",
			Key:  "${request_uri}",
			Size: "11m",
			Rate: "200r/s",
		},
	}

	expectedReqs := &version1.LimitReq{
		Zone:       "default/cafe-ingress",
		Burst:      100,
		Delay:      80,
		NoDelay:    true,
		DryRun:     true,
		LogLevel:   "info",
		RejectCode: 503,
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		ingEx:         &cafeIngressEx,
		BaseCfgParams: configParams,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
	})

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}

	for _, server := range result.Servers {
		for _, location := range server.Locations {
			if !reflect.DeepEqual(location.LimitReq, expectedReqs) {
				t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
			}
		}
	}

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForLimitReqDefaults(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-rate"] = "200r/s"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-burst"] = "100"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-delay"] = "80"

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expectedZones := []version1.LimitReqZone{
		{
			Name: "default/cafe-ingress",
			Key:  "${binary_remote_addr}",
			Size: "10m",
			Rate: "200r/s",
		},
	}

	expectedReqs := &version1.LimitReq{
		Zone:       "default/cafe-ingress",
		Burst:      100,
		Delay:      80,
		LogLevel:   "error",
		RejectCode: 429,
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		ingEx:         &cafeIngressEx,
		BaseCfgParams: configParams,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
	})

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}

	for _, server := range result.Servers {
		for _, location := range server.Locations {
			if !reflect.DeepEqual(location.LimitReq, expectedReqs) {
				t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
			}
		}
	}

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForLimitReqZoneSync(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-rate"] = "200r/s"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-key"] = "${request_uri}"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-zone-size"] = "11m"

	cafeIngressEx.ZoneSync = true
	isPlus := true

	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expectedZones := []version1.LimitReqZone{
		{
			Name: "default/cafe-ingress_sync",
			Key:  "${request_uri}",
			Size: "11m",
			Rate: "200r/s",
			Sync: true,
		},
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		ingEx:         &cafeIngressEx,
		BaseCfgParams: configParams,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
	})

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForLimitReq(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-rate"] = "200r/s"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-key"] = "${request_uri}"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-burst"] = "100"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-delay"] = "80"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-no-delay"] = "true"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-reject-code"] = "429"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-zone-size"] = "11m"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-dry-run"] = "true"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-log-level"] = "info"

	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-rate"] = "400r/s"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-burst"] = "200"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-delay"] = "160"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-reject-code"] = "503"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-zone-size"] = "12m"

	expectedZones := []version1.LimitReqZone{
		{
			Name: "default/cafe-ingress-coffee-minion",
			Key:  "${request_uri}",
			Size: "11m",
			Rate: "200r/s",
		},
		{
			Name: "default/cafe-ingress-tea-minion",
			Key:  "${binary_remote_addr}",
			Size: "12m",
			Rate: "400r/s",
		},
	}

	expectedReqs := map[string]*version1.LimitReq{
		"cafe-ingress-coffee-minion": {
			Zone:       "default/cafe-ingress-coffee-minion",
			Burst:      100,
			Delay:      80,
			LogLevel:   "info",
			RejectCode: 429,
			NoDelay:    true,
			DryRun:     true,
		},
		"cafe-ingress-tea-minion": {
			Zone:       "default/cafe-ingress-tea-minion",
			Burst:      200,
			Delay:      160,
			LogLevel:   "error",
			RejectCode: 503,
		},
	}

	isPlus := false

	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: configParams,
		isPlus:        isPlus,
		staticParams:  &StaticConfigParams{},
	})

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}

	for _, server := range result.Servers {
		for _, location := range server.Locations {
			expectedLimitReq := expectedReqs[location.MinionIngress.Name]
			if !reflect.DeepEqual(location.LimitReq, expectedLimitReq) {
				t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", location.LimitReq, expectedLimitReq)
			}
		}
	}

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForLimitReqWithScaling(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-rate"] = "200r/s"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-key"] = "${request_uri}"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-burst"] = "100"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-no-delay"] = "true"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-delay"] = "80"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-reject-code"] = "503"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-dry-run"] = "true"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-log-level"] = "info"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-zone-size"] = "11m"
	cafeIngressEx.Ingress.Annotations["nginx.org/limit-req-scale"] = "true"

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expectedZones := []version1.LimitReqZone{
		{
			Name: "default/cafe-ingress",
			Key:  "${request_uri}",
			Size: "11m",
			Rate: "50r/s",
		},
	}

	expectedReqs := &version1.LimitReq{
		Zone:       "default/cafe-ingress",
		Burst:      100,
		Delay:      80,
		NoDelay:    true,
		DryRun:     true,
		LogLevel:   "info",
		RejectCode: 503,
	}

	result, warnings := generateNginxCfg(NginxCfgParams{
		ingEx:                     &cafeIngressEx,
		BaseCfgParams:             configParams,
		staticParams:              &StaticConfigParams{},
		isPlus:                    isPlus,
		ingressControllerReplicas: 4,
	})

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}

	for _, server := range result.Servers {
		for _, location := range server.Locations {
			if !reflect.DeepEqual(location.LimitReq, expectedReqs) {
				t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", location.LimitReq, expectedReqs)
			}
		}
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForLimitReqWithScaling(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-rate"] = "200r/s"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-key"] = "${request_uri}"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-burst"] = "100"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-delay"] = "80"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-no-delay"] = "true"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-reject-code"] = "429"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-zone-size"] = "11m"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-dry-run"] = "true"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-log-level"] = "info"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/limit-req-scale"] = "true"

	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-rate"] = "400r/s"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-burst"] = "200"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-delay"] = "160"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-reject-code"] = "503"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-zone-size"] = "12m"
	mergeableIngresses.Minions[1].Ingress.Annotations["nginx.org/limit-req-scale"] = "true"

	expectedZones := []version1.LimitReqZone{
		{
			Name: "default/cafe-ingress-coffee-minion",
			Key:  "${request_uri}",
			Size: "11m",
			Rate: "100r/s",
		},
		{
			Name: "default/cafe-ingress-tea-minion",
			Key:  "${binary_remote_addr}",
			Size: "12m",
			Rate: "200r/s",
		},
	}

	expectedReqs := map[string]*version1.LimitReq{
		"cafe-ingress-coffee-minion": {
			Zone:       "default/cafe-ingress-coffee-minion",
			Burst:      100,
			Delay:      80,
			LogLevel:   "info",
			RejectCode: 429,
			NoDelay:    true,
			DryRun:     true,
		},
		"cafe-ingress-tea-minion": {
			Zone:       "default/cafe-ingress-tea-minion",
			Burst:      200,
			Delay:      160,
			LogLevel:   "error",
			RejectCode: 503,
		},
	}

	isPlus := false

	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:             mergeableIngresses,
		BaseCfgParams:             configParams,
		isPlus:                    isPlus,
		staticParams:              &StaticConfigParams{},
		ingressControllerReplicas: 2,
	})

	if !reflect.DeepEqual(result.LimitReqZones, expectedZones) {
		t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", result.LimitReqZones, expectedZones)
	}

	for _, server := range result.Servers {
		for _, location := range server.Locations {
			expectedLimitReq := expectedReqs[location.MinionIngress.Name]
			if !reflect.DeepEqual(location.LimitReq, expectedLimitReq) {
				t.Errorf("generateNginxCfg returned \n%v,  but expected \n%v", location.LimitReq, expectedLimitReq)
			}
		}
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg returned warnings: %v", warnings)
	}
}

func createMergeableCafeIngress() *MergeableIngresses {
	master := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class":      "nginx",
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
		Spec: networking.IngressSpec{
			TLS: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			Rules: []networking.IngressRule{
				{
					Host: "cafe.example.com",
					IngressRuleValue: networking.IngressRuleValue{
						HTTP: &networking.HTTPIngressRuleValue{ // HTTP must not be nil for Master
							Paths: []networking.HTTPIngressPath{},
						},
					},
				},
			},
		},
	}

	coffeeMinion := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "cafe-ingress-coffee-minion",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class":      "nginx",
				"nginx.org/mergeable-ingress-type": "minion",
			},
		},
		Spec: networking.IngressSpec{
			Rules: []networking.IngressRule{
				{
					Host: "cafe.example.com",
					IngressRuleValue: networking.IngressRuleValue{
						HTTP: &networking.HTTPIngressRuleValue{
							Paths: []networking.HTTPIngressPath{
								{
									Path: "/coffee",
									Backend: networking.IngressBackend{
										Service: &networking.IngressServiceBackend{
											Name: "coffee-svc",
											Port: networking.ServiceBackendPort{
												Number: 80,
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	teaMinion := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "cafe-ingress-tea-minion",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class":      "nginx",
				"nginx.org/mergeable-ingress-type": "minion",
			},
		},
		Spec: networking.IngressSpec{
			Rules: []networking.IngressRule{
				{
					Host: "cafe.example.com",
					IngressRuleValue: networking.IngressRuleValue{
						HTTP: &networking.HTTPIngressRuleValue{
							Paths: []networking.HTTPIngressPath{
								{
									Path: "/tea",
									Backend: networking.IngressBackend{
										Service: &networking.IngressServiceBackend{
											Name: "tea-svc",
											Port: networking.ServiceBackendPort{
												Number: 80,
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	mergeableIngresses := &MergeableIngresses{
		Master: &IngressEx{
			Ingress: &master,
			Endpoints: map[string][]string{
				"coffee-svc80": {"10.0.0.1:80"},
				"tea-svc80":    {"10.0.0.2:80"},
			},
			ValidHosts: map[string]bool{
				"cafe.example.com": true,
			},
			SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-secret",
					Error:  nil,
				},
			},
		},
		Minions: []*IngressEx{
			{
				Ingress: &coffeeMinion,
				Endpoints: map[string][]string{
					"coffee-svc80": {"10.0.0.1:80"},
				},
				ValidHosts: map[string]bool{
					"cafe.example.com": true,
				},
				ValidMinionPaths: map[string]bool{
					"/coffee": true,
				},
				SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			},
			{
				Ingress: &teaMinion,
				Endpoints: map[string][]string{
					"tea-svc80": {"10.0.0.2:80"},
				},
				ValidHosts: map[string]bool{
					"cafe.example.com": true,
				},
				ValidMinionPaths: map[string]bool{
					"/tea": true,
				},
				SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			},
		},
	}

	return mergeableIngresses
}

func createExpectedConfigForMergeableCafeIngress(isPlus bool) version1.IngressNginxConfig {
	upstreamZoneSize := "256k"
	if isPlus {
		upstreamZoneSize = "512k"
	}

	coffeeUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.1:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	if isPlus {
		coffeeUpstream.UpstreamLabels = version1.UpstreamLabels{
			Service:           "coffee-svc",
			ResourceType:      "ingress",
			ResourceName:      "cafe-ingress-coffee-minion",
			ResourceNamespace: "default",
		}
	}

	teaUpstream := version1.Upstream{
		Name:             "default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: upstreamZoneSize,
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.2:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	if isPlus {
		teaUpstream.UpstreamLabels = version1.UpstreamLabels{
			Service:           "tea-svc",
			ResourceType:      "ingress",
			ResourceName:      "cafe-ingress-tea-minion",
			ResourceNamespace: "default",
		}
	}

	expected := version1.IngressNginxConfig{
		Upstreams: []version1.Upstream{
			coffeeUpstream,
			teaUpstream,
		},
		Servers: []version1.Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []version1.Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &version1.Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"kubernetes.io/ingress.class":      "nginx",
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "coffee-svc.default.svc",
						ProxyPass:    "http://default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &version1.Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "default",
							Annotations: map[string]string{
								"kubernetes.io/ingress.class":      "nginx",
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
				HealthChecks:      make(map[string]version1.HealthCheck),
			},
		},
		Ingress: version1.Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class":      "nginx",
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	return expected
}

func createExpectedConfigForCrossNamespaceMergeableCafeIngress() version1.IngressNginxConfig {
	coffeeUpstream := version1.Upstream{
		Name:             "coffee-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: "256k",
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.1:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	teaUpstream := version1.Upstream{
		Name:             "tea-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
		LBMethod:         "random two least_conn",
		UpstreamZoneSize: "256k",
		UpstreamServers: []version1.UpstreamServer{
			{
				Address:     "10.0.0.2:80",
				MaxFails:    1,
				MaxConns:    0,
				FailTimeout: "10s",
			},
		},
	}
	expected := version1.IngressNginxConfig{
		Upstreams: []version1.Upstream{
			coffeeUpstream,
			teaUpstream,
		},
		Servers: []version1.Server{
			{
				Name:         "cafe.example.com",
				ServerTokens: "on",
				Locations: []version1.Location{
					{
						Path:                "/coffee",
						ServiceName:         "coffee-svc",
						Upstream:            coffeeUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &version1.Ingress{
							Name:      "cafe-ingress-coffee-minion",
							Namespace: "coffee",
							Annotations: map[string]string{
								"kubernetes.io/ingress.class":      "nginx",
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "coffee-svc.coffee.svc",
						ProxyPass:    "http://coffee-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80",
					},
					{
						Path:                "/tea",
						ServiceName:         "tea-svc",
						Upstream:            teaUpstream,
						ProxyConnectTimeout: "60s",
						ProxyReadTimeout:    "60s",
						ProxySendTimeout:    "60s",
						ClientMaxBodySize:   "1m",
						ProxyBuffering:      true,
						MinionIngress: &version1.Ingress{
							Name:      "cafe-ingress-tea-minion",
							Namespace: "tea",
							Annotations: map[string]string{
								"kubernetes.io/ingress.class":      "nginx",
								"nginx.org/mergeable-ingress-type": "minion",
							},
						},
						ProxySSLName: "tea-svc.tea.svc",
						ProxyPass:    "http://tea-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80",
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
				HealthChecks:      make(map[string]version1.HealthCheck),
			},
		},
		Ingress: version1.Ingress{
			Name:      "cafe-ingress-master",
			Namespace: "default",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class":      "nginx",
				"nginx.org/mergeable-ingress-type": "master",
			},
		},
	}

	return expected
}

func TestGenerateNginxCfgForSSLCiphers(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/ssl-ciphers"] = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
	cafeIngressEx.Ingress.Annotations["nginx.org/ssl-prefer-server-ciphers"] = "true"
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].SSLCiphers = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
	expected.Servers[0].SSLPreferServerCiphers = true
	expected.Ingress.Annotations["nginx.org/ssl-ciphers"] = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
	expected.Ingress.Annotations["nginx.org/ssl-prefer-server-ciphers"] = "true"

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         &StaticConfigParams{},
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesSSLCiphers(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/ssl-ciphers"] = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/ssl-prefer-server-ciphers"] = "true"

	// Add SSL cipher annotations to minions - they should be ignored
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/ssl-ciphers"] = "INVALID_CIPHER"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/ssl-prefer-server-ciphers"] = "false"

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].SSLCiphers = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
	expected.Servers[0].SSLPreferServerCiphers = true
	expected.Ingress.Annotations["nginx.org/ssl-ciphers"] = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
	expected.Ingress.Annotations["nginx.org/ssl-prefer-server-ciphers"] = "true"

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         &StaticConfigParams{},
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgHTTP2Annotation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		msg        string
		noTLS      bool
		configMap  bool
		annotation string
		want       bool // Server.HTTP2, and whether the gRPC locations are kept
	}{
		{msg: "no annotation inherits ConfigMap off"},
		{msg: "no annotation inherits ConfigMap on", configMap: true, want: true},
		{msg: "annotation true overrides ConfigMap off", annotation: "true", want: true},
		{msg: "annotation true matches ConfigMap on", configMap: true, annotation: "true", want: true},
		{msg: "annotation false overrides ConfigMap on", configMap: true, annotation: "false"},
		{msg: "invalid annotation is ignored", configMap: true, annotation: "maybe", want: true},
		{msg: "no TLS inherits ConfigMap on", noTLS: true, configMap: true, want: true},
		{msg: "no TLS, annotation false overrides ConfigMap on", noTLS: true, configMap: true, annotation: "false"},
	}
	for _, tc := range tests {
		t.Run(tc.msg, func(t *testing.T) {
			t.Parallel()
			configParams := NewDefaultConfigParams(context.Background(), false)
			configParams.HTTP2 = tc.configMap
			ingEx := createCafeIngressEx()
			ingEx.Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc"
			if tc.annotation != "" {
				ingEx.Ingress.Annotations[HTTP2Annotation] = tc.annotation
			}
			if tc.noTLS {
				ingEx.Ingress.Spec.TLS = nil
			}

			result, _ := generateNginxCfg(NginxCfgParams{
				staticParams:  &StaticConfigParams{},
				ingEx:         &ingEx,
				BaseCfgParams: configParams,
			})

			if got := result.Servers[0].HTTP2; got != tc.want {
				t.Errorf("Server.HTTP2 = %v, want %v", got, tc.want)
			}
			if got := result.Servers[0].HasGRPCLocations; got != tc.want {
				t.Errorf("Server.HasGRPCLocations = %v, want %v", got, tc.want)
			}
			if result.HTTP2 != tc.configMap {
				t.Errorf("HTTP2 = %v, want the ConfigMap value %v", result.HTTP2, tc.configMap)
			}
		})
	}
}

func TestGenerateNginxCfgForMergeableIngressesHTTP2Annotation(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations[HTTP2Annotation] = "true"
	// the minion annotation is ignored; the minion's gRPC location follows the master
	mergeableIngresses.Minions[0].Ingress.Annotations[HTTP2Annotation] = "false"
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc"

	result, _ := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
		staticParams:  &StaticConfigParams{},
	})

	if !result.Servers[0].HTTP2 {
		t.Error("Server.HTTP2 = false, want true from master annotation")
	}
	if result.HTTP2 {
		t.Error("HTTP2 = true, want the ConfigMap value false, not the master annotation")
	}
	if !result.Servers[0].HasGRPCLocations {
		t.Error("Server.HasGRPCLocations = false, want true: minion gRPC should use the master's http2 value")
	}
}

func TestIsSSLEnabled(t *testing.T) {
	t.Parallel()
	type testCase struct {
		IsSSLService,
		Expected bool
	}
	testCases := []testCase{
		{
			IsSSLService: false,
			Expected:     false,
		},
		{
			IsSSLService: true,
			Expected:     true,
		},
	}
	for i, tc := range testCases {
		actual := isSSLEnabled(tc.IsSSLService)
		if actual != tc.Expected {
			t.Errorf("isSSLEnabled returned %v but expected %v for the case %v", actual, tc.Expected, i)
		}
	}
}

func TestAddSSLConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		host              string
		tls               []networking.IngressTLS
		secretRefs        map[secrets.SecretRefKey]*secrets.SecretReference
		isWildcardEnabled bool
		expectedServer    version1.Server
		expectedWarnings  Warnings
		msg               string
	}{
		{
			host: "some.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-secret",
				},
			},
			isWildcardEnabled: false,
			expectedServer:    version1.Server{},
			expectedWarnings:  Warnings{},
			msg:               "TLS termination for different host",
		},
		{
			host: "cafe.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-secret",
				},
			},
			isWildcardEnabled: false,
			expectedServer: version1.Server{
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
			},
			expectedWarnings: Warnings{},
			msg:              "TLS termination",
		},
		{
			host: "cafe.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
					Secret: &v1.Secret{},
					Error:  errors.New("invalid secret"),
				},
			},
			isWildcardEnabled: false,
			expectedServer: version1.Server{
				SSL:                true,
				SSLRejectHandshake: true,
			},
			expectedWarnings: Warnings{
				nil: {
					"TLS secret cafe-secret is invalid: invalid secret",
				},
			},
			msg: "invalid secret",
		},
		{
			host: "cafe.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-secret",
				},
			},
			isWildcardEnabled: false,
			expectedServer: version1.Server{
				SSL:               true,
				SSLCertificate:    "/etc/nginx/secrets/default-cafe-secret",
				SSLCertificateKey: "/etc/nginx/secrets/default-cafe-secret",
			},
			expectedWarnings: Warnings{},
			msg:              "secret with an unrecognized type is accepted",
		},
		{
			host: "cafe.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "cafe-secret",
				},
			},
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-secret", secrets.RoleTLS): {
					Secret: &v1.Secret{},
					Path:   "",
					Error:  errors.New(`secret is missing required key "tls.crt"`),
				},
			},
			isWildcardEnabled: false,
			expectedServer: version1.Server{
				SSL:                true,
				SSLRejectHandshake: true,
			},
			expectedWarnings: Warnings{
				nil: {
					`TLS secret cafe-secret is invalid: secret is missing required key "tls.crt"`,
				},
			},
			msg: "secret missing a required key",
		},
		{
			host: "cafe.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "",
				},
			},
			isWildcardEnabled: true,
			expectedServer: version1.Server{
				SSL:               true,
				SSLCertificate:    pemFileNameForWildcardTLSSecret,
				SSLCertificateKey: pemFileNameForWildcardTLSSecret,
			},
			expectedWarnings: Warnings{},
			msg:              "no secret name with wildcard enabled",
		},
		{
			host: "cafe.example.com",
			tls: []networking.IngressTLS{
				{
					Hosts:      []string{"cafe.example.com"},
					SecretName: "",
				},
			},
			isWildcardEnabled: false,
			expectedServer: version1.Server{
				SSL:                true,
				SSLRejectHandshake: true,
			},
			expectedWarnings: Warnings{
				nil: {
					"TLS termination for host 'cafe.example.com' requires specifying a TLS secret or configuring a global wildcard TLS secret",
				},
			},
			msg: "no secret name with wildcard disabled",
		},
	}

	for _, test := range tests {
		var server version1.Server

		// it is ok to use nil as the owner
		warnings := addSSLConfig(&server, nil, "default", test.host, test.tls, test.secretRefs, test.isWildcardEnabled)

		if diff := cmp.Diff(test.expectedServer, server); diff != "" {
			t.Errorf("addSSLConfig() '%s' mismatch (-want +got):\n%s", test.msg, diff)
		}
		if !reflect.DeepEqual(test.expectedWarnings, warnings) {
			t.Errorf("addSSLConfig() returned %v but expected %v for the case of %s", warnings, test.expectedWarnings, test.msg)
		}
	}
}

func newEgressMTLSPolicy(name string, tlsSecret string, trustedCertSecret string, sslName string, verifyServer bool, verifyDepth int) *conf_v1.Policy {
	return &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      name,
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			EgressMTLS: &conf_v1.EgressMTLS{
				TLSSecret:         tlsSecret,
				TrustedCertSecret: trustedCertSecret,
				VerifyServer:      verifyServer,
				VerifyDepth:       &verifyDepth,
				ServerName:        true,
				SSLName:           sslName,
			},
		},
	}
}

func addEgressMTLSSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference) {
	secretRefs[secrets.RefKey("default/egress-mtls-secret", secrets.RoleTLS)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-egress-mtls-secret",
	}
	secretRefs[secrets.RefKey("default/egress-trusted-ca-secret", secrets.RoleCA)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-egress-trusted-ca-secret",
	}
	secretRefs[secrets.RefKey("default/egress-mtls-secret-alt", secrets.RoleTLS)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-egress-mtls-secret-alt",
	}
	secretRefs[secrets.RefKey("default/egress-trusted-ca-secret-alt", secrets.RoleCA)] = &secrets.SecretReference{
		Secret: &v1.Secret{},
		Path:   "/etc/nginx/secrets/default-egress-trusted-ca-secret-alt",
	}
}

func expectedEgressMTLSConfig(certificate string, trustedCert string, sslName string, verifyServer bool, verifyDepth int) *version2.EgressMTLS {
	return &version2.EgressMTLS{
		Certificate:    certificate,
		CertificateKey: certificate,
		TrustedCert:    trustedCert,
		Ciphers:        "DEFAULT",
		Protocols:      "TLSv1 TLSv1.1 TLSv1.2",
		VerifyServer:   verifyServer,
		VerifyDepth:    verifyDepth,
		SessionReuse:   true,
		ServerName:     true,
		SSLName:        sslName,
	}
}

func TestGenerateJWTConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		secretRefs               map[secrets.SecretRefKey]*secrets.SecretReference
		cfgParams                *ConfigParams
		redirectLocationName     string
		expectedJWTAuth          *version1.JWTAuth
		expectedRedirectLocation *version1.JWTRedirectLocation
		expectedWarnings         Warnings
		msg                      string
	}{
		{
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-jwk", secrets.RoleJWK): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-jwk",
				},
			},
			cfgParams: &ConfigParams{
				JWTKey:   "cafe-jwk",
				JWTRealm: "cafe",
				JWTToken: "$http_token",
			},
			redirectLocationName: "@loc",
			expectedJWTAuth: &version1.JWTAuth{
				Key:   "/etc/nginx/secrets/default-cafe-jwk",
				Realm: "cafe",
				Token: "$http_token",
			},
			expectedRedirectLocation: nil,
			expectedWarnings:         Warnings{},
			msg:                      "normal case",
		},
		{
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-jwk", secrets.RoleJWK): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-jwk",
				},
			},
			cfgParams: &ConfigParams{
				JWTKey:      "cafe-jwk",
				JWTRealm:    "cafe",
				JWTToken:    "$http_token",
				JWTLoginURL: "http://cafe.example.com/login",
			},
			redirectLocationName: "@loc",
			expectedJWTAuth: &version1.JWTAuth{
				Key:                  "/etc/nginx/secrets/default-cafe-jwk",
				Realm:                "cafe",
				Token:                "$http_token",
				RedirectLocationName: "@loc",
			},
			expectedRedirectLocation: &version1.JWTRedirectLocation{
				Name:     "@loc",
				LoginURL: "http://cafe.example.com/login",
			},
			expectedWarnings: Warnings{},
			msg:              "normal case with login url",
		},
		{
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-jwk", secrets.RoleJWK): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-jwk",
					Error:  errors.New("invalid secret"),
				},
			},
			cfgParams: &ConfigParams{
				JWTKey:   "cafe-jwk",
				JWTRealm: "cafe",
				JWTToken: "$http_token",
			},
			redirectLocationName: "@loc",
			expectedJWTAuth: &version1.JWTAuth{
				Key:   "/etc/nginx/secrets/default-cafe-jwk",
				Realm: "cafe",
				Token: "$http_token",
			},
			expectedRedirectLocation: nil,
			expectedWarnings: Warnings{
				nil: {
					"JWK secret cafe-jwk is invalid: invalid secret",
				},
			},
			msg: "invalid secret",
		},
		{
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-jwk", secrets.RoleJWK): {
					Secret: &v1.Secret{},
					Path:   "/etc/nginx/secrets/default-cafe-jwk",
				},
			},
			cfgParams: &ConfigParams{
				JWTKey:   "cafe-jwk",
				JWTRealm: "cafe",
				JWTToken: "$http_token",
			},
			redirectLocationName: "@loc",
			expectedJWTAuth: &version1.JWTAuth{
				Key:   "/etc/nginx/secrets/default-cafe-jwk",
				Realm: "cafe",
				Token: "$http_token",
			},
			expectedRedirectLocation: nil,
			expectedWarnings:         Warnings{},
			msg:                      "secret with an unrecognized type is accepted",
		},
		{
			secretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/cafe-jwk", secrets.RoleJWK): {
					Secret: &v1.Secret{},
					Path:   "",
					Error:  errors.New(`secret is missing required key "jwk"`),
				},
			},
			cfgParams: &ConfigParams{
				JWTKey:   "cafe-jwk",
				JWTRealm: "cafe",
				JWTToken: "$http_token",
			},
			redirectLocationName: "@loc",
			expectedJWTAuth: &version1.JWTAuth{
				Key:   "",
				Realm: "cafe",
				Token: "$http_token",
			},
			expectedRedirectLocation: nil,
			expectedWarnings: Warnings{
				nil: {
					`JWK secret cafe-jwk is invalid: secret is missing required key "jwk"`,
				},
			},
			msg: "secret missing a required key",
		},
	}

	for _, test := range tests {
		jwtAuth, redirectLocation, warnings := generateJWTConfig(nil, "default", test.secretRefs, test.cfgParams, test.redirectLocationName)

		if diff := cmp.Diff(test.expectedJWTAuth, jwtAuth); diff != "" {
			t.Errorf("generateJWTConfig() '%s' mismatch for jwtAuth (-want +got):\n%s", test.msg, diff)
		}
		if diff := cmp.Diff(test.expectedRedirectLocation, redirectLocation); diff != "" {
			t.Errorf("generateJWTConfig() '%s' mismatch for redirectLocation (-want +got):\n%s", test.msg, diff)
		}
		if !reflect.DeepEqual(test.expectedWarnings, warnings) {
			t.Errorf("generateJWTConfig() returned %v but expected %v for the case of %s", warnings, test.expectedWarnings, test.msg)
		}
	}
}

func TestGenerateNginxCfgForAppProtect(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["appprotect.f5.com/app-protect-enable"] = "True"
	cafeIngressEx.Ingress.Annotations["appprotect.f5.com/app-protect-security-log-enable"] = "True"
	cafeIngressEx.AppProtectPolicy = &unstructured.Unstructured{
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"namespace": "default",
				"name":      "dataguard-alarm",
			},
		},
	}
	cafeIngressEx.AppProtectLogs = []AppProtectLog{
		{
			LogConf: &unstructured.Unstructured{
				Object: map[string]interface{}{
					"metadata": map[string]interface{}{
						"namespace": "default",
						"name":      "logconf",
					},
				},
			},
		},
	}

	isPlus := true

	configParams := NewDefaultConfigParams(context.Background(), isPlus)
	apResources := &AppProtectResources{
		AppProtectPolicy:   "/etc/nginx/waf/nac-policies/default_dataguard-alarm",
		AppProtectLogconfs: []string{"/etc/nginx/waf/nac-logconfs/default_logconf syslog:server=127.0.0.1:514"},
	}
	staticCfgParams := &StaticConfigParams{
		MainAppProtectLoadModule: true,
	}

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].AppProtectEnable = "on"
	expected.Servers[0].AppProtectPolicy = "/etc/nginx/waf/nac-policies/default_dataguard-alarm"
	expected.Servers[0].AppProtectLogConfs = []string{"/etc/nginx/waf/nac-logconfs/default_logconf syslog:server=127.0.0.1:514"}
	expected.Servers[0].AppProtectLogEnable = "on"
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations
	expected.AppProtectLoadModule = true

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         staticCfgParams,
		ingEx:                &cafeIngressEx,
		apResources:          apResources,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})
	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForAppProtect(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations["appprotect.f5.com/app-protect-enable"] = "True"
	mergeableIngresses.Master.Ingress.Annotations["appprotect.f5.com/app-protect-security-log-enable"] = "True"
	mergeableIngresses.Master.AppProtectPolicy = &unstructured.Unstructured{
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"namespace": "default",
				"name":      "dataguard-alarm",
			},
		},
	}
	mergeableIngresses.Master.AppProtectLogs = []AppProtectLog{
		{
			LogConf: &unstructured.Unstructured{
				Object: map[string]interface{}{
					"metadata": map[string]interface{}{
						"namespace": "default",
						"name":      "logconf",
					},
				},
			},
		},
	}

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	apResources := &AppProtectResources{
		AppProtectPolicy:   "/etc/nginx/waf/nac-policies/default_dataguard-alarm",
		AppProtectLogconfs: []string{"/etc/nginx/waf/nac-logconfs/default_logconf syslog:server=127.0.0.1:514"},
	}
	staticCfgParams := &StaticConfigParams{
		MainAppProtectLoadModule: true,
	}

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].AppProtectEnable = "on"
	expected.Servers[0].AppProtectPolicy = "/etc/nginx/waf/nac-policies/default_dataguard-alarm"
	expected.Servers[0].AppProtectLogConfs = []string{"/etc/nginx/waf/nac-logconfs/default_logconf syslog:server=127.0.0.1:514"}
	expected.Servers[0].AppProtectLogEnable = "on"
	expected.Ingress.Annotations = mergeableIngresses.Master.Ingress.Annotations
	expected.AppProtectLoadModule = true

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          apResources,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         staticCfgParams,
		isWildcardEnabled:    false,
	})
	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForAppProtectDos(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["appprotectdos.f5.com/app-protect-dos-resource"] = "dos-policy"

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	dosResource := &appProtectDosResource{
		AppProtectDosEnable:        "on",
		AppProtectDosName:          "dos.example.com",
		AppProtectDosMonitorURI:    "monitor-name",
		AppProtectDosAccessLogDst:  "access-log-dest",
		AppProtectDosPolicyFile:    "/etc/nginx/dos/policies/default_policy",
		AppProtectDosLogEnable:     true,
		AppProtectDosLogConfFile:   "/etc/nginx/dos/logconfs/default_logconf syslog:server=127.0.0.1:514",
		AppProtectDosAllowListPath: "/etc/nginx/dos/allowlist/default_dos",
	}
	staticCfgParams := &StaticConfigParams{
		MainAppProtectDosLoadModule: true,
	}

	expected := createExpectedConfigForCafeIngressEx(isPlus)
	expected.Servers[0].AppProtectDosEnable = "on"
	expected.Servers[0].AppProtectDosPolicyFile = "/etc/nginx/dos/policies/default_policy"
	expected.Servers[0].AppProtectDosLogConfFile = "/etc/nginx/dos/logconfs/default_logconf syslog:server=127.0.0.1:514"
	expected.Servers[0].AppProtectDosAllowListPath = "/etc/nginx/dos/allowlist/default_dos"
	expected.Servers[0].AppProtectDosLogEnable = true
	expected.Servers[0].AppProtectDosName = "dos.example.com"
	expected.Servers[0].AppProtectDosMonitorURI = "monitor-name"
	expected.Servers[0].AppProtectDosAccessLogDst = "access-log-dest"
	expected.Ingress.Annotations = cafeIngressEx.Ingress.Annotations

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         staticCfgParams,
		ingEx:                &cafeIngressEx,
		apResources:          nil,
		dosResource:          dosResource,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})
	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForAppProtectDos(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()
	mergeableIngresses.Master.Ingress.Annotations["appprotectdos.f5.com/app-protect-dos-enable"] = "True"
	mergeableIngresses.Master.DosEx = &DosEx{
		DosPolicy: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"metadata": map[string]interface{}{
					"namespace": "default",
					"name":      "policy",
				},
			},
		},
		DosLogConf: &unstructured.Unstructured{
			Object: map[string]interface{}{
				"metadata": map[string]interface{}{
					"namespace": "default",
					"name":      "logconf",
				},
			},
		},
	}

	isPlus := true
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	dosResource := &appProtectDosResource{
		AppProtectDosEnable:        "on",
		AppProtectDosName:          "dos.example.com",
		AppProtectDosMonitorURI:    "monitor-name",
		AppProtectDosAccessLogDst:  "access-log-dest",
		AppProtectDosPolicyFile:    "/etc/nginx/dos/policies/default_policy",
		AppProtectDosLogEnable:     true,
		AppProtectDosLogConfFile:   "/etc/nginx/dos/logconfs/default_logconf syslog:server=127.0.0.1:514",
		AppProtectDosAllowListPath: "/etc/nginx/dos/allowlist/default_dos",
	}
	staticCfgParams := &StaticConfigParams{
		MainAppProtectDosLoadModule: true,
	}

	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	expected.Servers[0].AppProtectDosEnable = "on"
	expected.Servers[0].AppProtectDosPolicyFile = "/etc/nginx/dos/policies/default_policy"
	expected.Servers[0].AppProtectDosLogConfFile = "/etc/nginx/dos/logconfs/default_logconf syslog:server=127.0.0.1:514"
	expected.Servers[0].AppProtectDosAllowListPath = "/etc/nginx/dos/allowlist/default_dos"
	expected.Servers[0].AppProtectDosLogEnable = true
	expected.Servers[0].AppProtectDosName = "dos.example.com"
	expected.Servers[0].AppProtectDosMonitorURI = "monitor-name"
	expected.Servers[0].AppProtectDosAccessLogDst = "access-log-dest"
	expected.Ingress.Annotations = mergeableIngresses.Master.Ingress.Annotations

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          dosResource,
		BaseCfgParams:        configParams,
		isPlus:               isPlus,
		isResolverConfigured: false,
		staticParams:         staticCfgParams,
		isWildcardEnabled:    false,
	})
	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGetBackendPortAsString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		port     networking.ServiceBackendPort
		expected string
	}{
		{
			port: networking.ServiceBackendPort{
				Name: "test",
			},
			expected: "test",
		},
		{
			port: networking.ServiceBackendPort{
				Number: 80,
			},
			expected: "80",
		},
	}

	for _, test := range tests {
		result := GetBackendPortAsString(test.port)
		if result != test.expected {
			t.Errorf("GetBackendPortAsString(%+v) returned %q but expected %q", test.port, result, test.expected)
		}
	}
}

func TestScaleRatelimit(t *testing.T) {
	tests := []struct {
		input    string
		pods     int
		expected string
	}{
		{
			input:    "10r/s",
			pods:     0,
			expected: "10r/s",
		},
		{
			input:    "10r/s",
			pods:     1,
			expected: "10r/s",
		},
		{
			input:    "10r/s",
			pods:     2,
			expected: "5r/s",
		},
		{
			input:    "10r/s",
			pods:     3,
			expected: "3r/s",
		},
		{
			input:    "10r/s",
			pods:     10,
			expected: "1r/s",
		},
		{
			input:    "10r/s",
			pods:     20,
			expected: "30r/m",
		},
		{
			input:    "10r/m",
			pods:     0,
			expected: "10r/m",
		},
		{
			input:    "10r/m",
			pods:     1,
			expected: "10r/m",
		},
	}

	for _, testcase := range tests {
		scaled := scaleRatelimit(testcase.input, testcase.pods)
		if scaled != testcase.expected {
			t.Errorf("scaleRatelimit(%s,%d) returned %s but expected %s", testcase.input, testcase.pods, scaled, testcase.expected)
		}
	}
}

func TestGenerateNginxCfgForSSLRedirectDeprecationWarnings(t *testing.T) {
	t.Parallel()

	cafeIngressEx := createCafeIngressEx()

	tests := []struct {
		annotations      map[string]string
		expectedWarnings Warnings
		msg              string
	}{
		{
			annotations: map[string]string{
				"ingress.kubernetes.io/ssl-redirect": "true",
			},
			expectedWarnings: Warnings{
				cafeIngressEx.Ingress: {"The annotation 'ingress.kubernetes.io/ssl-redirect' is deprecated and will be removed. Please use 'nginx.org/ssl-redirect' instead."},
			},
			msg: "deprecated annotation generates warning",
		},
		{
			annotations: map[string]string{
				"nginx.org/ssl-redirect": "true",
			},
			expectedWarnings: Warnings{},
			msg:              "new annotation does not generate warning",
		},
		{
			annotations: map[string]string{
				"ingress.kubernetes.io/ssl-redirect": "true",
				"nginx.org/ssl-redirect":             "false",
			},
			expectedWarnings: Warnings{
				cafeIngressEx.Ingress: {"The annotation 'ingress.kubernetes.io/ssl-redirect' is deprecated and will be removed. Please use 'nginx.org/ssl-redirect' instead."},
			},
			msg: "both annotations present generates warning",
		},
		{
			annotations:      map[string]string{},
			expectedWarnings: Warnings{},
			msg:              "no ssl-redirect annotations",
		},
	}

	for _, test := range tests {
		cafeIngressEx.Ingress.Annotations = test.annotations
		configParams := NewDefaultConfigParams(context.Background(), false)

		_, warnings := generateNginxCfg(NginxCfgParams{
			staticParams:         &StaticConfigParams{},
			ingEx:                &cafeIngressEx,
			apResources:          nil,
			dosResource:          nil,
			isMinion:             false,
			isPlus:               false,
			BaseCfgParams:        configParams,
			isResolverConfigured: false,
			isWildcardEnabled:    false,
		})

		if !reflect.DeepEqual(test.expectedWarnings, warnings) {
			t.Errorf("generateNginxCfg() returned %v but expected %v for the case of %s", warnings, test.expectedWarnings, test.msg)
		}
	}
}

func TestGetAppProtectAnnotations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		annotations map[string]string
		want        []string
	}{
		{
			name:        "empty annotations returns nil",
			annotations: map[string]string{},
			want:        nil,
		},
		{
			name: "unrelated annotations returns nil",
			annotations: map[string]string{
				PoliciesAnnotationPlus: "waf-policy",
			},
			want: nil,
		},
		{
			name: "single app-protect-enable annotation",
			annotations: map[string]string{
				AppProtectEnableAnnotation: "True",
			},
			want: []string{AppProtectEnableAnnotation},
		},
		{
			name: "all five annotations returned in deterministic order",
			annotations: map[string]string{
				AppProtectLogConfDstAnnotation: "syslog:server=127.0.0.1:514",
				AppProtectPolicyAnnotation:     "default/dataguard-alarm",
				AppProtectEnableAnnotation:     "True",
				AppProtectLogEnableAnnotation:  "True",
				AppProtectLogConfAnnotation:    "default/logconf",
			},
			want: []string{
				AppProtectEnableAnnotation,
				AppProtectPolicyAnnotation,
				AppProtectLogEnableAnnotation,
				AppProtectLogConfAnnotation,
				AppProtectLogConfDstAnnotation,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := GetAppProtectAnnotations(tc.annotations)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("GetAppProtectAnnotations() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCreateExternalAuthUpstream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		upsName   string
		endpoints []string
		cfgParams *ConfigParams
		expected  version1.Upstream
		warning   bool
	}{
		{
			name:      "no endpoints returns default server",
			upsName:   "ext_auth_default_my-auth",
			endpoints: nil,
			cfgParams: &ConfigParams{},
			expected:  version1.NewUpstreamWithDefaultServer("ext_auth_default_my-auth"),
			warning:   true,
		},
		{
			name:      "empty endpoints returns default server",
			upsName:   "ext_auth_default_my-auth",
			endpoints: []string{},
			cfgParams: &ConfigParams{},
			expected:  version1.NewUpstreamWithDefaultServer("ext_auth_default_my-auth"),
			warning:   true,
		},
		{
			name:      "single endpoint",
			upsName:   "ext_auth_default_my-auth",
			endpoints: []string{"10.0.0.1:8080"},
			cfgParams: &ConfigParams{},
			expected: version1.Upstream{
				Name:             "ext_auth_default_my-auth",
				UpstreamZoneSize: "256k",
				UpstreamServers: []version1.UpstreamServer{
					{Address: "10.0.0.1:8080", MaxFails: 1, MaxConns: 0, FailTimeout: "10s"},
				},
			},
			warning: false,
		},
		{
			name:      "multiple endpoints sorted",
			upsName:   "ext_auth_default_my-auth",
			endpoints: []string{"10.0.0.3:8080", "10.0.0.1:8080", "10.0.0.2:8080"},
			cfgParams: &ConfigParams{},
			expected: version1.Upstream{
				Name:             "ext_auth_default_my-auth",
				UpstreamZoneSize: "256k",
				UpstreamServers: []version1.UpstreamServer{
					{Address: "10.0.0.1:8080", MaxFails: 1, MaxConns: 0, FailTimeout: "10s"},
					{Address: "10.0.0.2:8080", MaxFails: 1, MaxConns: 0, FailTimeout: "10s"},
					{Address: "10.0.0.3:8080", MaxFails: 1, MaxConns: 0, FailTimeout: "10s"},
				},
			},
			warning: false,
		},
		{
			name:      "keepalive from cfgParams is applied",
			upsName:   "ext_auth_default_my-auth",
			endpoints: []string{"10.0.0.1:8080"},
			cfgParams: &ConfigParams{Keepalive: 32},
			expected: version1.Upstream{
				Name:             "ext_auth_default_my-auth",
				UpstreamZoneSize: "256k",
				Keepalive:        "32",
				UpstreamServers: []version1.UpstreamServer{
					{Address: "10.0.0.1:8080", MaxFails: 1, MaxConns: 0, FailTimeout: "10s"},
				},
			},
			warning: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			result, warning := createExternalAuthUpstream(test.upsName, test.endpoints, test.cfgParams)
			if diff := cmp.Diff(test.expected, result); diff != "" {
				t.Errorf("createExternalAuthUpstream() mismatch (-want +got):\n%s", diff)
			}
			if (warning != "") != test.warning {
				t.Errorf("createExternalAuthUpstream() warning mismatch (-want +got):\n%s", warning)
			}
		})
	}
}

func TestGenerateIngressExternalAuthLocation(t *testing.T) {
	t.Parallel()

	externalAuth := &version2.ExternalAuth{
		URI: &version2.AuthURI{
			Service:      "auth-svc",
			Upstream:     "ext_auth_default_my-auth",
			Path:         "/auth",
			InternalPath: "/_ext_auth_default_my-auth",
		},
		Snippets: "proxy_set_header X-Custom \"value\"",
	}

	cfg := &ConfigParams{
		Context:                  context.Background(),
		ProxyConnectTimeout:      "10s",
		ProxyReadTimeout:         "15s",
		ProxySendTimeout:         "15s",
		ProxyNextUpstreamTimeout: "5s",
	}

	upstream := version1.Upstream{Name: "ext_auth_default_my-auth", Keepalive: "32"}
	result := generateIngressExternalAuthLocation(externalAuth, upstream, cfg)

	expected := version1.Location{
		Path:           "/_ext_auth_default_my-auth",
		Internal:       true,
		DisableWAF:     true,
		Upstream:       upstream,
		AuthRequestOff: true,
		ProxyPass:      "http://ext_auth_default_my-auth/auth",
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
		ProxyPassRequestBody:     "off",
		ClientMaxBodySize:        "0",
		ProxyNextUpstream:        "error timeout",
		ProxyNextUpstreamTimeout: "5s",
		SkipCustomHTTPErrors:     true,
		LocationSnippets:         []string{"proxy_set_header X-Custom \"value\""},
		ServiceName:              "auth-svc",
	}

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateIngressExternalAuthLocation() mismatch (-want +got):\n%s", diff)
	}
}

func TestGenerateIngressExternalAuthOAuth2Location(t *testing.T) {
	t.Parallel()

	externalAuth := &version2.ExternalAuth{
		URI: &version2.AuthURI{
			Service:      "auth-svc",
			Upstream:     "ext_auth_default_my-auth",
			Path:         "/oauth2/auth",
			InternalPath: "/_ext_auth_default_my-auth",
		},
		SigninURL:              "https://example.com/oauth2/start",
		SigninRedirectBasePath: "/oauth2",
		Snippets:               "proxy_set_header X-Custom \"value\"",
	}

	cfg := &ConfigParams{
		Context:                  context.Background(),
		ProxyConnectTimeout:      "10s",
		ProxyReadTimeout:         "15s",
		ProxySendTimeout:         "15s",
		ProxyNextUpstreamTimeout: "5s",
	}

	upstream := version1.Upstream{Name: "ext_auth_default_my-auth", Keepalive: "32"}
	result := generateIngressExternalAuthOAuth2Location(externalAuth, upstream, cfg)

	expected := version1.Location{
		Path:                     "/oauth2",
		AuthRequestOff:           true,
		Upstream:                 upstream,
		ProxyPass:                "http://ext_auth_default_my-auth",
		ProxySetHeaders:          []version2.Header{{Name: "X-Auth-Request-Redirect", Value: "$request_uri"}, {Name: "X-Scheme", Value: "$scheme"}},
		ProxyConnectTimeout:      "10s",
		ProxyReadTimeout:         "15s",
		ProxySendTimeout:         "15s",
		ProxyPassRequestHeaders:  "on",
		ClientMaxBodySize:        "0",
		ProxyNextUpstream:        "error timeout",
		ProxyNextUpstreamTimeout: "5s",
		LocationSnippets:         []string{"proxy_set_header X-Custom \"value\""},
		ServiceName:              "auth-svc",
	}

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateIngressExternalAuthOAuth2Location() mismatch (-want +got):\n%s", diff)
	}
}

func TestGetExternalAuthServicePort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		externalAuth    *version2.ExternalAuth
		expectedPort    uint16
		expectedWarning string
	}{
		{
			name: "port from ServicePorts",
			externalAuth: &version2.ExternalAuth{
				ServicePorts: []int{8080},
			},
			expectedPort:    8080,
			expectedWarning: "",
		},
		{
			name: "port from URI.Port",
			externalAuth: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Port: "9090",
				},
			},
			expectedPort:    9090,
			expectedWarning: "",
		},
		{
			name: "default port 80",
			externalAuth: &version2.ExternalAuth{
				URI: &version2.AuthURI{},
			},
			expectedPort:    80,
			expectedWarning: "",
		},
		{
			name: "invalid URI.Port returns warning",
			externalAuth: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Port: "invalid",
				},
			},
			expectedPort:    0,
			expectedWarning: "Invalid port in ExternalAuth URI",
		},
		{
			name: "ServicePorts takes precedence over URI.Port",
			externalAuth: &version2.ExternalAuth{
				URI: &version2.AuthURI{
					Port: "9090",
				},
				ServicePorts: []int{7070},
			},
			expectedPort:    7070,
			expectedWarning: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			port, warning := getExternalAuthServicePort(test.externalAuth)
			if port != test.expectedPort {
				t.Errorf("getExternalAuthServicePort() port = %d, want %d", port, test.expectedPort)
			}
			if test.expectedWarning != "" && !strings.Contains(warning, test.expectedWarning) {
				t.Errorf("getExternalAuthServicePort() warning = %q, want it to contain %q", warning, test.expectedWarning)
			}
			if test.expectedWarning == "" && warning != "" {
				t.Errorf("getExternalAuthServicePort() unexpected warning = %q", warning)
			}
		})
	}
}

func TestInternalAuthLocationInLocations(t *testing.T) {
	t.Parallel()

	locations := []version1.Location{
		{Path: "/_ext_auth_1", Internal: true},
		{Path: "/_ext_auth_2", Internal: true},
		{Path: "/coffee"},
	}

	found := false
	for _, loc := range locations {
		if loc.Path == "/_ext_auth_1" && loc.Internal {
			found = true
			break
		}
	}
	if !found {
		t.Error("should find internal auth location /_ext_auth_1 in locations")
	}

	found = false
	for _, loc := range locations {
		if loc.Path == "/_ext_auth_3" && loc.Internal {
			found = true
			break
		}
	}
	if found {
		t.Error("should not find internal auth location /_ext_auth_3 in locations")
	}
}

func TestGenerateNginxCfgForExternalAuth(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/policies"] = "my-ext-auth-policy"
	cafeIngressEx.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/my-ext-auth-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-ext-auth-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &cafeIngressEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if result.Servers[0].ExternalAuth == nil {
		t.Fatal("generateNginxCfg() ExternalAuth should not be nil")
	}
	// Find the internal auth location in server.Locations
	var authLoc *version1.Location
	for i, loc := range result.Servers[0].Locations {
		if loc.Internal && loc.Path == result.Servers[0].ExternalAuth.URI.InternalPath {
			authLoc = &result.Servers[0].Locations[i]
			break
		}
	}
	if authLoc == nil {
		t.Fatal("generateNginxCfg() should have an internal auth location in Locations")
	}
	if authLoc.ProxyPassRequestBody != "off" {
		t.Errorf("auth location ProxyPassRequestBody = %q, want %q", authLoc.ProxyPassRequestBody, "off")
	}

	// There should be an auth upstream in the upstreams
	authUpstreamFound := false
	for _, ups := range result.Upstreams {
		if ups.Name == result.Servers[0].ExternalAuth.URI.Upstream {
			authUpstreamFound = true
			if len(ups.UpstreamServers) == 0 {
				t.Error("ExternalAuth upstream should have servers")
			}
			break
		}
	}
	if !authUpstreamFound {
		t.Error("ExternalAuth upstream not found in upstreams")
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func createEmptyHostIngressEx() IngressEx {
	ingEx := createCafeIngressEx()
	ingEx.Ingress.Spec.TLS = nil
	ingEx.Ingress.Spec.Rules[0].Host = ""
	ingEx.ValidHosts = map[string]bool{"": true}
	ingEx.SecretRefs = map[secrets.SecretRefKey]*secrets.SecretReference{}
	return ingEx
}

func createEmptyHostIngressExWithRootLocation() IngressEx {
	ingEx := createEmptyHostIngressEx()
	ingEx.Ingress.Spec.Rules[0].HTTP.Paths = []networking.HTTPIngressPath{
		{
			Path: "/",
			Backend: networking.IngressBackend{
				Service: &networking.IngressServiceBackend{
					Name: "coffee-svc",
					Port: networking.ServiceBackendPort{
						Number: 80,
					},
				},
			},
		},
	}
	return ingEx
}

func createEmptyHostIngressExWithDefaultBackendNoRoot() IngressEx {
	ingEx := createEmptyHostIngressEx()
	ingEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "tea-svc",
			Port: networking.ServiceBackendPort{
				Number: 80,
			},
		},
	}
	return ingEx
}

func createExpectedConfigForEmptyHostIngressEx(isPlus bool) version1.IngressNginxConfig {
	expected := createExpectedConfigForCafeIngressEx(isPlus)
	server := &expected.Servers[0]
	server.Name = "_"
	server.IsDefaultServer = true
	server.StatusZone = "_"
	server.SSL = true
	server.SSLCertificate = "/etc/nginx/secrets/default"
	server.SSLCertificateKey = "/etc/nginx/secrets/default"
	server.SSLRejectHandshake = true
	server.DefaultServerReturn = "404"
	server.HealthStatus = true
	server.HealthStatusURI = "/nginx-health"
	// Fix upstream names and location upstream names: cafe.example.com -> _
	for i := range expected.Upstreams {
		expected.Upstreams[i].Name = strings.Replace(expected.Upstreams[i].Name, "cafe.example.com", "_", 1)
	}
	for i := range server.Locations {
		server.Locations[i].ProxyPass = strings.Replace(server.Locations[i].ProxyPass, "cafe.example.com", "_", 1)
		server.Locations[i].Upstream.Name = strings.Replace(server.Locations[i].Upstream.Name, "cafe.example.com", "_", 1)
	}
	return expected
}

func createEmptyHostMergeableCafeIngress() *MergeableIngresses {
	mergeableIngs := createMergeableCafeIngress()
	mergeableIngs.Master.Ingress.Spec.TLS = nil
	mergeableIngs.Master.Ingress.Spec.Rules[0].Host = ""
	mergeableIngs.Master.ValidHosts = map[string]bool{"": true}
	mergeableIngs.Master.SecretRefs = map[secrets.SecretRefKey]*secrets.SecretReference{}
	for _, minion := range mergeableIngs.Minions {
		minion.Ingress.Spec.Rules[0].Host = ""
		minion.ValidHosts = map[string]bool{"": true}
	}
	return mergeableIngs
}

func createExpectedConfigForEmptyHostMergeableCafeIngress(isPlus bool) version1.IngressNginxConfig {
	expected := createExpectedConfigForMergeableCafeIngress(isPlus)
	server := &expected.Servers[0]

	server.Name = "_"
	server.IsDefaultServer = true
	server.StatusZone = "_"
	server.SSL = true
	server.SSLCertificate = "/etc/nginx/secrets/default"
	server.SSLCertificateKey = "/etc/nginx/secrets/default"
	server.SSLRejectHandshake = true
	server.DefaultServerReturn = "404"
	server.HealthStatus = true
	server.HealthStatusURI = "/nginx-health"

	for i := range expected.Upstreams {
		expected.Upstreams[i].Name = strings.Replace(expected.Upstreams[i].Name, "cafe.example.com", "_", 1)
	}
	for i := range server.Locations {
		server.Locations[i].ProxyPass = strings.Replace(server.Locations[i].ProxyPass, "cafe.example.com", "_", 1)
		server.Locations[i].Upstream.Name = strings.Replace(server.Locations[i].Upstream.Name, "cafe.example.com", "_", 1)
	}
	return expected
}

func emptyHostStaticParams() *StaticConfigParams {
	return &StaticConfigParams{
		DefaultHTTPListenerPort:  80,
		DefaultHTTPSListenerPort: 443,
		SSLRejectHandshake:       true,
		HealthStatus:             true,
		HealthStatusURI:          "/nginx-health",
	}
}

func TestGenerateNginxCfgForEmptyHost(t *testing.T) {
	t.Parallel()
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	expected := createExpectedConfigForEmptyHostIngressEx(isPlus)
	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         emptyHostStaticParams(),
		ingEx:                new(createEmptyHostIngressEx()),
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfg() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForEmptyHostWithRootLocation(t *testing.T) {
	t.Parallel()
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         emptyHostStaticParams(),
		ingEx:                new(createEmptyHostIngressExWithRootLocation()),
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if len(warnings) != 0 {
		t.Fatalf("generateNginxCfg() returned warnings: %v", warnings)
	}

	if len(result.Servers) == 0 {
		t.Fatal("generateNginxCfg() returned no servers")
	}

	server := result.Servers[0]
	if !server.IsDefaultServer {
		t.Fatalf("expected default server, got IsDefaultServer=%v", server.IsDefaultServer)
	}

	if server.DefaultServerReturn != "" {
		t.Fatalf("DefaultServerReturn = %q, want empty when root location exists", server.DefaultServerReturn)
	}

	rootLocationCount := 0
	for _, location := range server.Locations {
		if location.Path == "/" {
			rootLocationCount++
		}
	}

	if rootLocationCount != 1 {
		t.Fatalf("expected exactly one root location, got %d", rootLocationCount)
	}
}

func TestGenerateNginxCfgForEmptyHostWithDefaultBackendNoRootLocation(t *testing.T) {
	t.Parallel()
	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:         emptyHostStaticParams(),
		ingEx:                new(createEmptyHostIngressExWithDefaultBackendNoRoot()),
		apResources:          nil,
		dosResource:          nil,
		isMinion:             false,
		isPlus:               isPlus,
		BaseCfgParams:        configParams,
		isResolverConfigured: false,
		isWildcardEnabled:    false,
	})

	if len(warnings) != 0 {
		t.Fatalf("generateNginxCfg() returned warnings: %v", warnings)
	}

	if len(result.Servers) == 0 {
		t.Fatal("generateNginxCfg() returned no servers")
	}

	server := result.Servers[0]
	if !server.IsDefaultServer {
		t.Fatalf("expected default server, got IsDefaultServer=%v", server.IsDefaultServer)
	}

	if server.DefaultServerReturn != "" {
		t.Fatalf("DefaultServerReturn = %q, want empty when default backend provides root location", server.DefaultServerReturn)
	}

	rootLocationCount := 0
	for _, location := range server.Locations {
		if location.Path == "/" {
			rootLocationCount++
			if location.ServiceName != "tea-svc" {
				t.Fatalf("root location ServiceName = %q, want %q", location.ServiceName, "tea-svc")
			}
		}
	}

	if rootLocationCount != 1 {
		t.Fatalf("expected exactly one root location, got %d", rootLocationCount)
	}
}

func TestGenerateNginxCfgForExternalAuthWithSignin(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/policies"] = "my-ext-auth-signin-policy"
	cafeIngressEx.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/my-ext-auth-signin-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-ext-auth-signin-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
					AuthSigninURI:    "/oauth2/start",
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &cafeIngressEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if result.Servers[0].ExternalAuth == nil {
		t.Fatal("generateNginxCfg() ExternalAuth should not be nil")
	}
	if result.Servers[0].ExternalAuth.SigninURL == "" {
		t.Error("generateNginxCfg() ExternalAuth.SigninURL should not be empty")
	}
	// Find the OAuth2 location in server.Locations (AuthRequestOff == true)
	var oauth2Loc *version1.Location
	for i, loc := range result.Servers[0].Locations {
		if loc.AuthRequestOff {
			oauth2Loc = &result.Servers[0].Locations[i]
			break
		}
	}
	if oauth2Loc == nil {
		t.Fatal("generateNginxCfg() should have an OAuth2 location in Locations")
	}
	if oauth2Loc.Path == "" {
		t.Error("OAuth2 location Path should not be empty")
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}
}

func TestExternalAuthUpstreamNameUniquePerIngress(t *testing.T) {
	t.Parallel()
	sharedPolicy := map[string]*conf_v1.Policy{
		"default/shared-ext-auth": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "shared-ext-auth",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
				},
			},
		},
	}

	// First Ingress: cafe-ingress on cafe1.example.com
	ingEx1 := createCafeIngressEx()
	ingEx1.Ingress.Name = "cafe-ingress"
	ingEx1.Ingress.Spec.Rules[0].Host = "cafe1.example.com"
	ingEx1.Ingress.Spec.TLS[0].Hosts = []string{"cafe1.example.com"}
	ingEx1.ValidHosts = map[string]bool{"cafe1.example.com": true}
	ingEx1.Ingress.Annotations["nginx.org/policies"] = "shared-ext-auth"
	ingEx1.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	ingEx1.Policies = sharedPolicy

	// Second Ingress: cafe-ingress2 on cafe2.example.com
	ingEx2 := createCafeIngressEx()
	ingEx2.Ingress.Name = "cafe-ingress2"
	ingEx2.Ingress.Spec.Rules[0].Host = "cafe2.example.com"
	ingEx2.Ingress.Spec.TLS[0].Hosts = []string{"cafe2.example.com"}
	ingEx2.ValidHosts = map[string]bool{"cafe2.example.com": true}
	ingEx2.Ingress.Annotations["nginx.org/policies"] = "shared-ext-auth"
	ingEx2.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	ingEx2.Policies = sharedPolicy

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result1, warnings1 := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &ingEx1,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})
	result2, warnings2 := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &ingEx2,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if len(warnings1) != 0 {
		t.Errorf("ingress1: unexpected warnings: %v", warnings1)
	}

	if len(warnings2) != 0 {
		t.Errorf("ingress2: unexpected warnings: %v", warnings2)
	}

	if result1.Servers[0].ExternalAuth == nil {
		t.Fatal("ingress1: ExternalAuth should not be nil")
	}

	if result2.Servers[0].ExternalAuth == nil {
		t.Fatal("ingress2: ExternalAuth should not be nil")
	}

	ups1 := result1.Servers[0].ExternalAuth.URI.Upstream
	ups2 := result2.Servers[0].ExternalAuth.URI.Upstream

	if ups1 == ups2 {
		t.Errorf("two Ingresses with the same ExternalAuth policy must produce different upstream names, both got %q", ups1)
	}

	if !strings.Contains(ups1, "cafe-ingress_") {
		t.Errorf("ingress1 upstream %q should contain the Ingress name 'cafe-ingress_'", ups1)
	}

	if !strings.Contains(ups2, "cafe-ingress2_") {
		t.Errorf("ingress2 upstream %q should contain the Ingress name 'cafe-ingress2_'", ups2)
	}
}

func TestExternalAuthUpstreamNameFormat(t *testing.T) {
	t.Parallel()
	cafeIngressEx := createCafeIngressEx()
	cafeIngressEx.Ingress.Annotations["nginx.org/policies"] = "my-ext-auth-policy"
	cafeIngressEx.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	cafeIngressEx.Policies = map[string]*conf_v1.Policy{
		"default/my-ext-auth-policy": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "my-ext-auth-policy",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &cafeIngressEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}

	if result.Servers[0].ExternalAuth == nil {
		t.Fatal("ExternalAuth should not be nil")
	}

	// Verify the exact upstream name format: ing_<ingNS>_<ingName>_exauth_<polNS>_<polName>
	wantUpstream := "ing_default_cafe-ingress_exauth_default_my-ext-auth-policy"
	gotUpstream := result.Servers[0].ExternalAuth.URI.Upstream

	if gotUpstream != wantUpstream {
		t.Errorf("ExternalAuth upstream name = %q, want %q", gotUpstream, wantUpstream)
	}

	// Verify a matching upstream exists in the generated config
	found := false
	for _, ups := range result.Upstreams {
		if ups.Name == wantUpstream {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("upstream %q not found in result.Upstreams", wantUpstream)
	}
}

func TestExternalAuthUpstreamNameForCrossNamespacePolicy(t *testing.T) {
	t.Parallel()
	ingress := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "app-ingress",
			Namespace: "app-ns",
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
				"nginx.org/policies":          "shared-policies/cross-ns-auth",
			},
		},
		Spec: networking.IngressSpec{
			TLS: []networking.IngressTLS{
				{
					Hosts:      []string{"app.example.com"},
					SecretName: "app-secret",
				},
			},
			Rules: []networking.IngressRule{
				{
					Host: "app.example.com",
					IngressRuleValue: networking.IngressRuleValue{
						HTTP: &networking.HTTPIngressRuleValue{
							Paths: []networking.HTTPIngressPath{
								{
									Path: "/",
									Backend: networking.IngressBackend{
										Service: &networking.IngressServiceBackend{
											Name: "app-svc",
											Port: networking.ServiceBackendPort{
												Number: 80,
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	ingEx := IngressEx{
		Ingress: &ingress,
		Endpoints: map[string][]string{
			"app-svc80":            {"10.0.0.1:80"},
			"app-ns/auth-svc:8080": {"10.0.0.5:8080"},
		},
		ExternalNameSvcs: map[string]bool{},
		ValidHosts:       map[string]bool{"app.example.com": true},
		SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("app-ns/app-secret", secrets.RoleTLS): {
				Secret: &v1.Secret{},
				Path:   "/etc/nginx/secrets/app-ns-app-secret",
			},
		},
		Policies: map[string]*conf_v1.Policy{
			"shared-policies/cross-ns-auth": {
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "cross-ns-auth",
					Namespace: "shared-policies",
				},
				Spec: conf_v1.PolicySpec{
					ExternalAuth: &conf_v1.ExternalAuth{
						AuthServiceName:  "auth-svc",
						AuthServicePorts: []int{8080},
					},
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &ingEx,
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfg() returned warnings: %v", warnings)
	}

	if result.Servers[0].ExternalAuth == nil {
		t.Fatal("ExternalAuth should not be nil")
	}

	// Upstream name must use the Ingress's namespace/name, not the policy's
	wantUpstream := "ing_app-ns_app-ingress_exauth_shared-policies_cross-ns-auth"
	gotUpstream := result.Servers[0].ExternalAuth.URI.Upstream

	if gotUpstream != wantUpstream {
		t.Errorf("ExternalAuth upstream name = %q, want %q", gotUpstream, wantUpstream)
	}

	found := false
	for _, ups := range result.Upstreams {
		if ups.Name == wantUpstream {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("upstream %q not found in result.Upstreams", wantUpstream)
	}
}

func TestGenerateNginxCfgForMergeableIngressesWithExternalAuth(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	// Add ExternalAuth policy to the coffee minion
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/policies"] = "coffee-ext-auth"
	mergeableIngresses.Minions[0].Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/coffee-ext-auth": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "coffee-ext-auth",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	server := result.Servers[0]

	// The coffee minion location should have ExternalAuth set
	coffeeLocFound := false
	for _, loc := range server.Locations {
		if loc.Path == "/coffee" {
			coffeeLocFound = true
			if loc.ExternalAuth == nil {
				t.Error("coffee location ExternalAuth should not be nil")
			}
			break
		}
	}
	if !coffeeLocFound {
		t.Error("coffee location not found")
	}

	// There should be an internal auth location in server.Locations from the minion
	authLocFound := false
	for _, loc := range server.Locations {
		if loc.Internal {
			authLocFound = true
			break
		}
	}
	if !authLocFound {
		t.Error("should have an internal auth location in Locations for mergeable ingresses with ExternalAuth")
	}

	// The tea minion location should NOT have ExternalAuth set
	for _, loc := range server.Locations {
		if loc.Path == "/tea" {
			if loc.ExternalAuth != nil {
				t.Error("tea location ExternalAuth should be nil")
			}
			break
		}
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesForEmptyHost(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createEmptyHostMergeableCafeIngress()

	isPlus := false
	expected := createExpectedConfigForEmptyHostMergeableCafeIngress(isPlus)

	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs:        mergeableIngresses,
		apResources:          nil,
		dosResource:          nil,
		BaseCfgParams:        configParams,
		isPlus:               false,
		isResolverConfigured: false,
		staticParams:         emptyHostStaticParams(),
		isWildcardEnabled:    false,
	})

	if diff := cmp.Diff(expected, result); diff != "" {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned unexpected result (-want +got):\n%s", diff)
	}
	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesWithExternalAuthOnMaster(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	// Add ExternalAuth policy to the master
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/policies"] = "master-ext-auth"
	mergeableIngresses.Master.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{
		"default/master-ext-auth": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "master-ext-auth",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
					AuthURI:          "/auth",
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	server := result.Servers[0]

	// The server should have ExternalAuth set (server-level auth_request)
	if server.ExternalAuth == nil {
		t.Fatal("server ExternalAuth should not be nil when policy is on master")
	}

	// There should be an internal auth location preserved from the master
	authLocFound := false
	for _, loc := range server.Locations {
		if loc.Internal {
			authLocFound = true
			break
		}
	}
	if !authLocFound {
		t.Error("should have an internal auth location preserved from master for server-level auth_request")
	}

	// Minion locations should NOT have location-level ExternalAuth set
	// (they inherit the server-level auth_request directive)
	for _, loc := range server.Locations {
		if loc.Internal {
			continue
		}
		if loc.ExternalAuth != nil {
			t.Errorf("minion location %s should not have location-level ExternalAuth (inherits from server)", loc.Path)
		}
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesWithSameExternalAuthOnMasterAndMinion(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	extAuthPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "shared-ext-auth",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{
				AuthServiceName:  "auth-svc",
				AuthServicePorts: []int{8080},
				AuthURI:          "/auth",
			},
		},
	}

	// Apply the same external auth policy on the master
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/policies"] = "shared-ext-auth"
	mergeableIngresses.Master.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{
		"default/shared-ext-auth": extAuthPolicy,
	}

	// Apply the same external auth policy on the coffee minion
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/policies"] = "shared-ext-auth"
	mergeableIngresses.Minions[0].Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/shared-ext-auth": extAuthPolicy,
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	server := result.Servers[0]

	// Server should have ExternalAuth from the master
	if server.ExternalAuth == nil {
		t.Fatal("server ExternalAuth should not be nil when policy is on master")
	}

	// Count internal auth locations — should be exactly 1 (from master, not duplicated by minion)
	internalCount := 0
	for _, loc := range server.Locations {
		if loc.Internal {
			internalCount++
		}
	}
	if internalCount != 1 {
		t.Errorf("expected exactly 1 internal auth location, got %d", internalCount)
	}

	// The coffee minion location should NOT have location-level ExternalAuth
	// since it's the same policy as the master (deduped, inherits from server level)
	for _, loc := range server.Locations {
		if loc.Path == "/coffee" {
			if loc.ExternalAuth != nil {
				t.Error("coffee location should not have location-level ExternalAuth when same policy is on master")
			}
			break
		}
	}

	// The tea minion location should NOT have ExternalAuth either (no policy on tea minion)
	for _, loc := range server.Locations {
		if loc.Path == "/tea" {
			if loc.ExternalAuth != nil {
				t.Error("tea location should not have ExternalAuth")
			}
			break
		}
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesWithDifferentExternalAuthOnMasterAndMinion(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	// Master uses one external auth policy
	mergeableIngresses.Master.Ingress.Annotations["nginx.org/policies"] = "master-ext-auth"
	mergeableIngresses.Master.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	mergeableIngresses.Master.Policies = map[string]*conf_v1.Policy{
		"default/master-ext-auth": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "master-ext-auth",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
					AuthURI:          "/auth",
				},
			},
		},
	}

	// Coffee minion uses a different external auth policy
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/policies"] = "minion-ext-auth"
	mergeableIngresses.Minions[0].Endpoints["default/other-auth-svc:9090"] = []string{"10.0.0.6:9090"}
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/minion-ext-auth": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "minion-ext-auth",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "other-auth-svc",
					AuthServicePorts: []int{9090},
					AuthURI:          "/verify",
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	server := result.Servers[0]

	// Server should have ExternalAuth from the master
	if server.ExternalAuth == nil {
		t.Fatal("server ExternalAuth should not be nil")
	}

	// Should have 2 internal auth locations: one from master, one from minion (different policies)
	internalCount := 0
	for _, loc := range server.Locations {
		if loc.Internal {
			internalCount++
		}
	}
	if internalCount != 2 {
		t.Errorf("expected 2 internal auth locations (master + minion with different policies), got %d", internalCount)
	}

	// Coffee minion location should have its own location-level ExternalAuth (different policy)
	coffeeFound := false
	for _, loc := range server.Locations {
		if loc.Path == "/coffee" {
			coffeeFound = true
			if loc.ExternalAuth == nil {
				t.Error("coffee location should have its own ExternalAuth (different policy from master)")
			}
			break
		}
	}
	if !coffeeFound {
		t.Error("coffee location not found")
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

func TestGenerateNginxCfgForMergeableIngressesWithExternalAuthAndProxySetHeaders(t *testing.T) {
	t.Parallel()
	mergeableIngresses := createMergeableCafeIngress()

	// Add proxy-set-headers annotation to the coffee minion
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/proxy-set-headers"] = "X-Forwarded-ABC: coffee"

	// Add ExternalAuth policy with signin URL to the coffee minion
	mergeableIngresses.Minions[0].Ingress.Annotations["nginx.org/policies"] = "coffee-ext-auth"
	mergeableIngresses.Minions[0].Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
	mergeableIngresses.Minions[0].Policies = map[string]*conf_v1.Policy{
		"default/coffee-ext-auth": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "coffee-ext-auth",
				Namespace: "default",
			},
			Spec: conf_v1.PolicySpec{
				ExternalAuth: &conf_v1.ExternalAuth{
					AuthServiceName:  "auth-svc",
					AuthServicePorts: []int{8080},
					AuthSigninURI:    "/oauth2/start",
				},
			},
		},
	}

	isPlus := false
	configParams := NewDefaultConfigParams(context.Background(), isPlus)

	result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
		mergeableIngs: mergeableIngresses,
		staticParams:  &StaticConfigParams{},
		isPlus:        isPlus,
		BaseCfgParams: configParams,
	})

	server := result.Servers[0]

	// The coffee minion location should have the merged proxy-set-headers
	coffeeFound := false
	for _, loc := range server.Locations {
		if loc.Path == "/coffee" {
			coffeeFound = true
			expectedHeaders := []version2.Header{{Name: "X-Forwarded-ABC", Value: "coffee"}}
			if diff := cmp.Diff(expectedHeaders, loc.ProxySetHeaders); diff != "" {
				t.Errorf("coffee location ProxySetHeaders mismatch (-want +got):\n%s", diff)
			}
			break
		}
	}
	if !coffeeFound {
		t.Fatal("coffee location not found")
	}

	// The oauth2 location should retain its original headers, NOT the annotation headers
	oauth2Found := false
	for _, loc := range server.Locations {
		if loc.AuthRequestOff && !loc.Internal {
			oauth2Found = true
			expectedHeaders := []version2.Header{
				{Name: "X-Auth-Request-Redirect", Value: "$request_uri"},
				{Name: "X-Scheme", Value: "$scheme"},
			}
			if diff := cmp.Diff(expectedHeaders, loc.ProxySetHeaders); diff != "" {
				t.Errorf("oauth2 location ProxySetHeaders should not be overwritten by annotation (-want +got):\n%s", diff)
			}
			break
		}
	}
	if !oauth2Found {
		t.Fatal("oauth2 location not found")
	}

	// The internal auth location should retain its original headers
	internalAuthFound := false
	for _, loc := range server.Locations {
		if loc.Internal {
			internalAuthFound = true
			expectedHeaders := []version2.Header{
				{Name: "Content-Length", Value: "0"},
				{Name: "X-Scheme", Value: "$scheme"},
				{Name: "X-Forwarded-Prefix", Value: ""},
				{Name: "X-Forwarded-URI", Value: "$request_uri"},
				{Name: "X-Forwarded-Method", Value: "$request_method"},
				{Name: "X-Original-URI", Value: "$request_uri"},
			}
			if diff := cmp.Diff(expectedHeaders, loc.ProxySetHeaders); diff != "" {
				t.Errorf("internal auth location ProxySetHeaders should not be overwritten by annotation (-want +got):\n%s", diff)
			}
			break
		}
	}
	if !internalAuthFound {
		t.Fatal("internal auth location not found")
	}

	if len(warnings) != 0 {
		t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
	}
}

// TestGenerateNginxCfgProxyHTTPVersion asserts the precedence documented for the
// nginx.org/proxy-http-version annotation: annotation > Service appProtocol > unset.
func TestGenerateNginxCfgProxyHTTPVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		annotation          string
		serviceAppProtocols map[string]string
		want                string
	}{
		{
			name: "nothing configured leaves the directive unset",
			want: "",
		},
		{
			name:                "h2c appProtocol infers HTTP/2",
			serviceAppProtocols: map[string]string{"coffee-svc80": "kubernetes.io/h2c", "tea-svc80": "kubernetes.io/h2c"},
			want:                "2",
		},
		{
			name:                "non-h2c appProtocol is ignored",
			serviceAppProtocols: map[string]string{"coffee-svc80": "http", "tea-svc80": "http"},
			want:                "",
		},
		{
			name:       "annotation is used",
			annotation: "1.0",
			want:       "1.0",
		},
		{
			name:                "annotation wins over h2c appProtocol",
			annotation:          "1.1",
			serviceAppProtocols: map[string]string{"coffee-svc80": "kubernetes.io/h2c", "tea-svc80": "kubernetes.io/h2c"},
			want:                "1.1",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ingEx := createCafeIngressEx()
			ingEx.ServiceAppProtocols = test.serviceAppProtocols
			if test.annotation != "" {
				ingEx.Ingress.Annotations[ProxyHTTPVersionAnnotation] = test.annotation
			}

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:  &StaticConfigParams{},
				ingEx:         &ingEx,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
			})
			if len(warnings) != 0 {
				t.Errorf("generateNginxCfg() returned unexpected warnings: %v", warnings)
			}

			if len(result.Servers[0].Locations) == 0 {
				t.Fatal("generateNginxCfg() generated no locations")
			}
			for _, loc := range result.Servers[0].Locations {
				if loc.ProxyHTTPVersion != test.want {
					t.Errorf("location %q: ProxyHTTPVersion = %q, want %q", loc.Path, loc.ProxyHTTPVersion, test.want)
				}
			}
		})
	}
}

// TestGenerateNginxCfgProxyHTTPVersionPerService asserts that the appProtocol is applied per
// backend rather than per Ingress: only the h2c-backed location is upgraded to HTTP/2.
func TestGenerateNginxCfgProxyHTTPVersionPerService(t *testing.T) {
	t.Parallel()

	ingEx := createCafeIngressEx()
	ingEx.ServiceAppProtocols = map[string]string{"coffee-svc80": "kubernetes.io/h2c"}

	result, _ := generateNginxCfg(NginxCfgParams{
		staticParams:  &StaticConfigParams{},
		ingEx:         &ingEx,
		BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
	})

	want := map[string]string{
		"/coffee": "2",
		"/tea":    "",
	}
	for _, loc := range result.Servers[0].Locations {
		if got := loc.ProxyHTTPVersion; got != want[loc.Path] {
			t.Errorf("location %q: ProxyHTTPVersion = %q, want %q", loc.Path, got, want[loc.Path])
		}
	}
}

// TestGenerateNginxCfgProxyHTTPVersionConflicts asserts the warnings for configurations that
// validation accepts but NGINX cannot honor.
func TestGenerateNginxCfgProxyHTTPVersionConflicts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		annotations         map[string]string
		serviceAppProtocols map[string]string
		wantWarning         string
		wantVersion         string
	}{
		{
			name: "gRPC service with the annotation is warned about and left unset",
			annotations: map[string]string{
				ProxyHTTPVersionAnnotation: "1.1",
				"nginx.org/grpc-services":  "coffee-svc",
			},
			wantWarning: `nginx.org/proxy-http-version is ignored for gRPC service "coffee-svc"; gRPC locations always use HTTP/2`,
			wantVersion: "",
		},
		{
			name: "websocket service over HTTP/2 is warned about",
			annotations: map[string]string{
				ProxyHTTPVersionAnnotation:     "2",
				"nginx.org/websocket-services": "coffee-svc",
			},
			wantWarning: `service "coffee-svc" is configured for WebSocket but resolves to an HTTP/2 upstream connection; WebSocket requires HTTP/1.1`,
			wantVersion: "2",
		},
		{
			name: "websocket service over HTTP/1.0 is warned about",
			annotations: map[string]string{
				ProxyHTTPVersionAnnotation:     "1.0",
				"nginx.org/websocket-services": "coffee-svc",
			},
			wantWarning: `service "coffee-svc" is configured for WebSocket but resolves to an HTTP/1.0 upstream connection; WebSocket requires HTTP/1.1`,
			wantVersion: "1.0",
		},
		{
			name: "websocket service over inferred HTTP/2 is warned about",
			annotations: map[string]string{
				"nginx.org/websocket-services": "coffee-svc",
			},
			serviceAppProtocols: map[string]string{"coffee-svc80": "kubernetes.io/h2c"},
			wantWarning:         `service "coffee-svc" is configured for WebSocket but resolves to an HTTP/2 upstream connection; WebSocket requires HTTP/1.1`,
			wantVersion:         "2",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ingEx := createCafeIngressEx()
			ingEx.ServiceAppProtocols = test.serviceAppProtocols
			for name, value := range test.annotations {
				ingEx.Ingress.Annotations[name] = value
			}

			// nginx.org/grpc-services is only honored when HTTP/2 is enabled.
			cfgParams := NewDefaultConfigParams(context.Background(), false)
			cfgParams.HTTP2 = true

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:  &StaticConfigParams{},
				ingEx:         &ingEx,
				BaseCfgParams: cfgParams,
			})

			if !slices.Contains(warnings[ingEx.Ingress], test.wantWarning) {
				t.Errorf("generateNginxCfg() warnings %v do not contain %q", warnings[ingEx.Ingress], test.wantWarning)
			}

			for _, loc := range result.Servers[0].Locations {
				if loc.Path != "/coffee" {
					continue
				}
				if loc.ProxyHTTPVersion != test.wantVersion {
					t.Errorf("location %q: ProxyHTTPVersion = %q, want %q", loc.Path, loc.ProxyHTTPVersion, test.wantVersion)
				}
			}
		})
	}
}

// TestGenerateNginxCfgForMergeableIngressesProxyHTTPVersion asserts that
// nginx.org/proxy-http-version is inherited by minions from the master, that a minion
// annotation overrides the inherited value, and that the inherited value is treated as the
// minion's explicit configuration: it takes precedence over the minion Service appProtocol.
func TestGenerateNginxCfgForMergeableIngressesProxyHTTPVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                      string
		masterAnnotations         map[string]string
		coffeeAnnotations         map[string]string
		coffeeServiceAppProtocols map[string]string
		wantVersions              map[string]string
		wantCoffeeWarning         string
	}{
		{
			name:              "master annotation is inherited by every minion",
			masterAnnotations: map[string]string{ProxyHTTPVersionAnnotation: "1.0"},
			wantVersions:      map[string]string{"/coffee": "1.0", "/tea": "1.0"},
		},
		{
			name:              "minion annotation overrides the master annotation",
			masterAnnotations: map[string]string{ProxyHTTPVersionAnnotation: "1.0"},
			coffeeAnnotations: map[string]string{ProxyHTTPVersionAnnotation: "2"},
			wantVersions:      map[string]string{"/coffee": "2", "/tea": "1.0"},
		},
		{
			name:              "minion-only annotation does not leak into other minions",
			coffeeAnnotations: map[string]string{ProxyHTTPVersionAnnotation: "1.0"},
			wantVersions:      map[string]string{"/coffee": "1.0", "/tea": ""},
		},
		{
			name:                      "inherited master annotation wins over the minion h2c appProtocol",
			masterAnnotations:         map[string]string{ProxyHTTPVersionAnnotation: "1.1"},
			coffeeServiceAppProtocols: map[string]string{"coffee-svc80": "kubernetes.io/h2c"},
			wantVersions:              map[string]string{"/coffee": "1.1", "/tea": "1.1"},
		},
		{
			name:                      "minion h2c appProtocol applies when nothing is inherited",
			coffeeServiceAppProtocols: map[string]string{"coffee-svc80": "kubernetes.io/h2c"},
			wantVersions:              map[string]string{"/coffee": "2", "/tea": ""},
		},
		{
			name:              "inherited HTTP/1.0 on a minion websocket service is warned about on the minion",
			masterAnnotations: map[string]string{ProxyHTTPVersionAnnotation: "1.0"},
			coffeeAnnotations: map[string]string{"nginx.org/websocket-services": "coffee-svc"},
			wantVersions:      map[string]string{"/coffee": "1.0", "/tea": "1.0"},
			wantCoffeeWarning: `service "coffee-svc" is configured for WebSocket but resolves to an HTTP/1.0 upstream connection; WebSocket requires HTTP/1.1`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			for name, value := range test.masterAnnotations {
				mergeableIngresses.Master.Ingress.Annotations[name] = value
			}

			// generateNginxCfgForMergeableIngresses replaces each minion's Ingress with a deep
			// copy and re-keys warnings to the original pointer, so capture it up front.
			var coffee *IngressEx
			for _, m := range mergeableIngresses.Minions {
				if strings.Contains(m.Ingress.Name, "coffee") {
					coffee = m
					break
				}
			}
			if coffee == nil {
				t.Fatal("coffee minion not found in test fixture")
			}
			originalCoffee := coffee.Ingress
			for name, value := range test.coffeeAnnotations {
				coffee.Ingress.Annotations[name] = value
			}
			coffee.ServiceAppProtocols = test.coffeeServiceAppProtocols

			result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs: mergeableIngresses,
				BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
				isPlus:        false,
				staticParams:  &StaticConfigParams{},
			})

			if test.wantCoffeeWarning == "" {
				if len(warnings) != 0 {
					t.Errorf("unexpected warnings: %v", warnings)
				}
			} else if !slices.Contains(warnings[originalCoffee], test.wantCoffeeWarning) {
				t.Errorf("coffee minion warnings %v do not contain %q", warnings[originalCoffee], test.wantCoffeeWarning)
			}

			if len(result.Servers) != 1 {
				t.Fatalf("expected 1 server, got %d", len(result.Servers))
			}

			got := make(map[string]string)
			for _, loc := range result.Servers[0].Locations {
				got[loc.Path] = loc.ProxyHTTPVersion
			}
			for path, want := range test.wantVersions {
				gotVersion, ok := got[path]
				if !ok {
					t.Errorf("no location %q generated", path)
					continue
				}
				if gotVersion != want {
					t.Errorf("location %q: ProxyHTTPVersion = %q, want %q", path, gotVersion, want)
				}
			}
		})
	}
}

// TestGenerateNginxCfgKeepalivePerUpstream verifies that nginx.org/keepalive is
// applied per-upstream (not as a global config-level value), and that in a
// mergeable master/minion setup:
//  1. A keepalive annotation on the master is inherited by minions that don't
//     set their own.
//  2. A minion's own keepalive annotation overrides the inherited master value.
//  3. A minion explicitly setting keepalive "0" disables it even when the master
//     enables it.
func TestGenerateNginxCfgKeepalivePerUpstream(t *testing.T) {
	t.Parallel()

	const (
		coffeeUpstreamName = "default-cafe-ingress-coffee-minion-cafe.example.com-coffee-svc-80"
		teaUpstreamName    = "default-cafe-ingress-tea-minion-cafe.example.com-tea-svc-80"
	)

	tests := []struct {
		name            string
		masterKeepalive string
		coffeeKeepalive string // empty = not set
		teaKeepalive    string // empty = not set
		wantCoffeeKA    string // expected Keepalive on coffee upstream
		wantTeaKA       string // expected Keepalive on tea upstream
	}{
		{
			name:            "master keepalive only – inherited by both minions",
			masterKeepalive: "30",
			wantCoffeeKA:    "30",
			wantTeaKA:       "30",
		},
		{
			name:            "minion overrides master keepalive",
			masterKeepalive: "30",
			coffeeKeepalive: "64",
			wantCoffeeKA:    "64",
			wantTeaKA:       "30",
		},
		{
			name:            "minion explicitly disables keepalive (0) while master enables it",
			masterKeepalive: "30",
			coffeeKeepalive: "0",
			wantCoffeeKA:    "",
			wantTeaKA:       "30",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mergeableIngresses := createMergeableCafeIngress()
			mergeableIngresses.Master.Ingress.Annotations["nginx.org/keepalive"] = tc.masterKeepalive
			setMinionKeepalive(mergeableIngresses.Minions, "coffee", tc.coffeeKeepalive)
			setMinionKeepalive(mergeableIngresses.Minions, "tea", tc.teaKeepalive)

			configParams := NewDefaultConfigParams(context.Background(), false)
			result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs:        mergeableIngresses,
				apResources:          nil,
				dosResource:          nil,
				BaseCfgParams:        configParams,
				isPlus:               false,
				isResolverConfigured: false,
				staticParams:         &StaticConfigParams{},
				isWildcardEnabled:    false,
			})

			if len(warnings) != 0 {
				t.Errorf("generateNginxCfgForMergeableIngresses() returned warnings: %v", warnings)
			}

			upstreams := upstreamsByName(result.Upstreams)
			assertUpstreamKeepalive(t, "coffee", upstreams[coffeeUpstreamName].Keepalive, tc.wantCoffeeKA)
			assertUpstreamKeepalive(t, "tea", upstreams[teaUpstreamName].Keepalive, tc.wantTeaKA)

			// The location's embedded upstream must match so the template renders
			// keepalive and proxy_set_header Connection "" correctly.
			wantLocationKA := map[string]string{
				coffeeUpstreamName: tc.wantCoffeeKA,
				teaUpstreamName:    tc.wantTeaKA,
			}
			for _, loc := range result.Servers[0].Locations {
				if want, ok := wantLocationKA[loc.Upstream.Name]; ok {
					assertUpstreamKeepalive(t, loc.Upstream.Name+" location", loc.Upstream.Keepalive, want)
				}
			}
		})
	}
}

// setMinionKeepalive sets nginx.org/keepalive on every minion whose name
// contains substr, but only when value is non-empty.
func setMinionKeepalive(minions []*IngressEx, substr, value string) {
	if value == "" {
		return
	}
	for i, m := range minions {
		if strings.Contains(m.Ingress.Name, substr) {
			minions[i].Ingress.Annotations["nginx.org/keepalive"] = value
		}
	}
}

// upstreamsByName indexes a slice of upstreams by name for O(1) lookup.
func upstreamsByName(upstreams []version1.Upstream) map[string]version1.Upstream {
	m := make(map[string]version1.Upstream, len(upstreams))
	for _, u := range upstreams {
		m[u.Name] = u
	}
	return m
}

// assertUpstreamKeepalive fails t if got != want.
func assertUpstreamKeepalive(t *testing.T, label, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s Keepalive = %q, want %q", label, got, want)
	}
}

// ingressAuthResponseHeadersPolicy returns an ExternalAuth Policy for the auth response headers tests.
func ingressAuthResponseHeadersPolicy(name, uri string, headers ...string) *conf_v1.Policy {
	return &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{
				AuthURI:             uri,
				AuthServiceName:     "auth-svc",
				AuthServicePorts:    []int{8080},
				AuthResponseHeaders: headers,
			},
		},
	}
}

// withIngressPolicies references the Policies from an Ingress, and adds the endpoints of their auth service.
func withIngressPolicies(ingEx *IngressEx, policies ...*conf_v1.Policy) {
	if ingEx.Policies == nil {
		ingEx.Policies = map[string]*conf_v1.Policy{}
	}
	names := make([]string, 0, len(policies))
	for _, p := range policies {
		ingEx.Policies["default/"+p.Name] = p
		names = append(names, p.Name)
	}
	ingEx.Ingress.Annotations["nginx.org/policies"] = strings.Join(names, ",")
	ingEx.Endpoints["default/auth-svc:8080"] = []string{"10.0.0.5:8080"}
}

// authResponseHeadersByPath returns, for each location of a server that forwards a list, the Policy and the names.
func authResponseHeadersByPath(server version1.Server) map[string]string {
	got := map[string]string{}
	for _, loc := range server.Locations {
		if loc.AuthResponseHeaders != nil {
			got[loc.Path] = describeAuthResponseHeaders(loc.AuthResponseHeaders)
		}
	}
	return got
}

// strippedAuthResponseHeadersByPath returns, for each location of a server that strips client copies, the names, or
// nil when no location strips any.
func strippedAuthResponseHeadersByPath(server version1.Server) map[string]string {
	var got map[string]string
	for _, loc := range server.Locations {
		if len(loc.StrippedAuthResponseHeaders) == 0 {
			continue
		}
		if got == nil {
			got = map[string]string{}
		}
		got[loc.Path] = strings.Join(loc.StrippedAuthResponseHeaders, ", ")
	}
	return got
}

// TestGenerateNginxCfgAuthResponseHeaders covers the standard Ingress scenarios of the ExternalAuth response headers
// design.
func TestGenerateNginxCfgAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	const p = "default/p: Tenant-UUID, User-UUID"
	replacedUserUUID := "Header user-uuid in annotation nginx.org/proxy-set-headers is replaced by the auth response header of ExternalAuth policy default/p"

	withSecondHost := func(ingEx *IngressEx) {
		rule := *ingEx.Ingress.Spec.Rules[0].DeepCopy()
		rule.Host = "cafe2.example.com"
		ingEx.Ingress.Spec.Rules = append(ingEx.Ingress.Spec.Rules, rule)
		ingEx.ValidHosts["cafe2.example.com"] = true
	}
	withDefaultBackend := func(ingEx *IngressEx) {
		ingEx.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
			Service: &networking.IngressServiceBackend{Name: "default-svc", Port: networking.ServiceBackendPort{Number: 80}},
		}
		ingEx.Endpoints["default-svc80"] = []string{"10.0.0.3:80"}
	}

	tests := []struct {
		name  string
		setup func(ingEx *IngressEx, cfgParams *ConfigParams)
		// want holds, for each server, every location that forwards a list.
		want            map[string]map[string]string
		wantHeaderNames map[string][]string
		wantNames       []string
		wantWarnings    []string
	}{
		{
			name: "Every generated location forwards: two hosts, paths, and spec.defaultBackend",
			setup: func(ingEx *IngressEx, _ *ConfigParams) {
				withSecondHost(ingEx)
				withDefaultBackend(ingEx)
				withIngressPolicies(ingEx, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want: map[string]map[string]string{
				"cafe.example.com":  {"/coffee": p, "/tea": p, "/": p},
				"cafe2.example.com": {"/coffee": p, "/tea": p, "/": p},
			},
			wantNames: []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "Configured values are replaced, with one warning: two hosts",
			setup: func(ingEx *IngressEx, _ *ConfigParams) {
				withSecondHost(ingEx)
				ingEx.Ingress.Annotations[ProxySetHeadersAnnotation] = "user-uuid, X-Other"
				withIngressPolicies(ingEx, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want: map[string]map[string]string{
				"cafe.example.com":  {"/coffee": p, "/tea": p},
				"cafe2.example.com": {"/coffee": p, "/tea": p},
			},
			wantHeaderNames: map[string][]string{"/coffee": {"X-Other"}, "/tea": {"X-Other"}},
			wantNames:       []string{"Tenant-UUID", "User-UUID"},
			wantWarnings:    []string{replacedUserUUID},
		},
		{
			name: "gRPC backends",
			setup: func(ingEx *IngressEx, cfgParams *ConfigParams) {
				cfgParams.HTTP2 = true
				ingEx.Ingress.Annotations["nginx.org/grpc-services"] = "coffee-svc,tea-svc"
				ingEx.Ingress.Annotations[ProxySetHeadersAnnotation] = "user-uuid"
				withIngressPolicies(ingEx, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want:            map[string]map[string]string{"cafe.example.com": {"/coffee": p, "/tea": p}},
			wantHeaderNames: map[string][]string{"/coffee": {"user-uuid"}, "/tea": {"user-uuid"}},
			wantNames:       []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "Non-backend locations forward nothing: OAuth2 sign-in location",
			setup: func(ingEx *IngressEx, _ *ConfigParams) {
				policy := ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID")
				policy.Spec.ExternalAuth.AuthSigninURI = "/oauth2/signin"
				withIngressPolicies(ingEx, policy)
			},
			want:      map[string]map[string]string{"cafe.example.com": {"/coffee": p, "/tea": p}},
			wantNames: []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "Shared default backend location: custom-http-errors and spec.defaultBackend",
			setup: func(ingEx *IngressEx, _ *ConfigParams) {
				withDefaultBackend(ingEx)
				ingEx.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "403"
				withIngressPolicies(ingEx, ingressAuthResponseHeadersPolicy("p", "/auth", "User-UUID", "tenant-uuid"))
			},
			want: map[string]map[string]string{"cafe.example.com": {
				"/coffee": "default/p: User-UUID, tenant-uuid",
				"/tea":    "default/p: User-UUID, tenant-uuid",
				"/":       "default/p: User-UUID, tenant-uuid",
			}},
			wantNames: []string{"tenant-uuid", "User-UUID"},
		},
		{
			name: "No field, no change",
			setup: func(ingEx *IngressEx, _ *ConfigParams) {
				withDefaultBackend(ingEx)
				ingEx.Ingress.Annotations[CustomHTTPErrorsAnnotation] = "403"
				withIngressPolicies(ingEx, ingressAuthResponseHeadersPolicy("p", "/auth"))
			},
			want: map[string]map[string]string{"cafe.example.com": {}},
		},
		{
			name: "Every generated location forwards: sslEnabled and sslVerify",
			setup: func(ingEx *IngressEx, _ *ConfigParams) {
				policy := ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID")
				policy.Spec.ExternalAuth.SSLEnabled = true
				policy.Spec.ExternalAuth.SSLVerify = true
				withIngressPolicies(ingEx, policy)
			},
			want:      map[string]map[string]string{"cafe.example.com": {"/coffee": p, "/tea": p}},
			wantNames: []string{"Tenant-UUID", "User-UUID"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ingEx := createCafeIngressEx()
			cfgParams := NewDefaultConfigParams(context.Background(), false)
			tc.setup(&ingEx, cfgParams)

			result, warnings := generateNginxCfg(NginxCfgParams{
				staticParams:  &StaticConfigParams{},
				ingEx:         &ingEx,
				BaseCfgParams: cfgParams,
			})

			got := map[string]map[string]string{}
			for _, server := range result.Servers {
				got[server.Name] = authResponseHeadersByPath(server)
				// A standard Ingress has one Policy, which every location forwards, so no location strips names.
				if stripped := strippedAuthResponseHeadersByPath(server); stripped != nil {
					t.Errorf("locations of %s strip names, want none: %v", server.Name, stripped)
				}
				if diff := cmp.Diff(tc.wantNames, server.AuthResponseHeaderNames); diff != "" {
					t.Errorf("AuthResponseHeaderNames of %s mismatch (-want +got):\n%s", server.Name, diff)
				}
				for _, loc := range server.Locations {
					want, ok := tc.wantHeaderNames[loc.Path]
					if !ok {
						continue
					}
					if diff := cmp.Diff(want, headerNames(loc.ProxySetHeaders)); diff != "" {
						t.Errorf("ProxySetHeaders of %s %s mismatch (-want +got):\n%s", server.Name, loc.Path, diff)
					}
				}
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("forwarding locations mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantWarnings, authResponseHeaderWarnings(warnings, ingEx.Ingress)); diff != "" {
				t.Errorf("warnings mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestGenerateNginxCfgForMergeableIngressesAuthResponseHeaders covers the mergeable Ingress scenarios of the
// ExternalAuth response headers design.
func TestGenerateNginxCfgForMergeableIngressesAuthResponseHeaders(t *testing.T) {
	t.Parallel()

	const p = "default/p: Tenant-UUID, User-UUID"
	replacedUserUUID := "Header user-uuid in annotation nginx.org/proxy-set-headers is replaced by the auth response header of ExternalAuth policy default/p"

	tests := []struct {
		name  string
		setup func(m *MergeableIngresses)
		// want holds every location of the merged server that forwards a list.
		want map[string]string
		// wantStripped holds the names whose client copies each location of the merged server removes, by path.
		wantStripped       map[string]string
		wantNames          []string
		wantDefaultBackend bool
		wantCoffeeWarnings []string
		wantTeaWarnings    []string
	}{
		{
			name: "Every generated location forwards: master Policy, minions without policies",
			setup: func(m *MergeableIngresses) {
				withIngressPolicies(m.Master, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want:      map[string]string{"/coffee": p, "/tea": p},
			wantNames: []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "Every attachment point forwards: one minion with P",
			setup: func(m *MergeableIngresses) {
				withIngressPolicies(m.Minions[0], ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want:         map[string]string{"/coffee": p},
			wantStripped: map[string]string{"/tea": "Tenant-UUID, User-UUID"},
			wantNames:    []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "Every attachment point forwards: P on the master and a minion",
			setup: func(m *MergeableIngresses) {
				withIngressPolicies(m.Master, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
				withIngressPolicies(m.Minions[0], ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want:      map[string]string{"/coffee": p, "/tea": p},
			wantNames: []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "The closer Policy wins: minion Policy lists only X-Session-ID",
			setup: func(m *MergeableIngresses) {
				withIngressPolicies(m.Master, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "X-Session-ID"))
				withIngressPolicies(m.Minions[0], ingressAuthResponseHeadersPolicy("q", "/auth2", "X-Session-ID"))
			},
			want:         map[string]string{"/coffee": "default/q: X-Session-ID", "/tea": "default/p: Tenant-UUID, X-Session-ID"},
			wantStripped: map[string]string{"/coffee": "Tenant-UUID"},
			wantNames:    []string{"Tenant-UUID", "X-Session-ID"},
		},
		{
			name: "The closer Policy wins: minion Policy without a list",
			setup: func(m *MergeableIngresses) {
				withIngressPolicies(m.Master, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
				withIngressPolicies(m.Minions[0], ingressAuthResponseHeadersPolicy("q", "/auth2"))
			},
			want:         map[string]string{"/tea": p},
			wantStripped: map[string]string{"/coffee": "Tenant-UUID, User-UUID"},
			wantNames:    []string{"Tenant-UUID", "User-UUID"},
		},
		{
			name: "Client copies are removed: a minion Policy on the master Policy's auth path forwards nothing",
			setup: func(m *MergeableIngresses) {
				withIngressPolicies(m.Master, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
				withIngressPolicies(m.Minions[0], ingressAuthResponseHeadersPolicy("q", "/auth", "X-Session-ID"))
			},
			want:         map[string]string{"/tea": p},
			wantStripped: map[string]string{"/coffee": "Tenant-UUID, User-UUID, X-Session-ID", "/tea": "X-Session-ID"},
			wantNames:    []string{"Tenant-UUID", "User-UUID", "X-Session-ID"},
		},
		{
			name: "Configured values are replaced, with one warning: master annotation, keyed by each minion",
			setup: func(m *MergeableIngresses) {
				m.Master.Ingress.Annotations[ProxySetHeadersAnnotation] = "user-uuid"
				withIngressPolicies(m.Master, ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
			},
			want:               map[string]string{"/coffee": p, "/tea": p},
			wantNames:          []string{"Tenant-UUID", "User-UUID"},
			wantCoffeeWarnings: []string{replacedUserUUID},
			wantTeaWarnings:    []string{replacedUserUUID},
		},
		{
			name: "Shared default backend location: only minion A has P, minion B sets custom-http-errors",
			setup: func(m *MergeableIngresses) {
				m.Master.Ingress.Spec.DefaultBackend = &networking.IngressBackend{
					Service: &networking.IngressServiceBackend{Name: "default-svc", Port: networking.ServiceBackendPort{Number: 80}},
				}
				m.Master.Endpoints["default-svc80"] = []string{"10.0.0.3:80"}
				withIngressPolicies(m.Minions[0], ingressAuthResponseHeadersPolicy("p", "/auth", "Tenant-UUID", "User-UUID"))
				m.Minions[1].Ingress.Annotations[CustomHTTPErrorsAnnotation] = "403"
			},
			want:               map[string]string{"/coffee": p},
			wantStripped:       map[string]string{"/tea": "Tenant-UUID, User-UUID"},
			wantNames:          []string{"Tenant-UUID", "User-UUID"},
			wantDefaultBackend: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := createMergeableCafeIngress()
			tc.setup(m)
			master, coffee, tea := m.Master.Ingress, m.Minions[0].Ingress, m.Minions[1].Ingress

			result, warnings := generateNginxCfgForMergeableIngresses(NginxCfgParams{
				mergeableIngs: m,
				staticParams:  &StaticConfigParams{},
				BaseCfgParams: NewDefaultConfigParams(context.Background(), false),
			})

			server := result.Servers[0]
			if diff := cmp.Diff(tc.want, authResponseHeadersByPath(server)); diff != "" {
				t.Errorf("forwarding locations mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantStripped, strippedAuthResponseHeadersByPath(server)); diff != "" {
				t.Errorf("stripping locations mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantNames, server.AuthResponseHeaderNames); diff != "" {
				t.Errorf("AuthResponseHeaderNames mismatch (-want +got):\n%s", diff)
			}
			if got := server.CustomHTTPErrorBackend != ""; got != tc.wantDefaultBackend {
				t.Errorf("server renders @custom_default_backend: got %v, want %v", got, tc.wantDefaultBackend)
			}
			if diff := cmp.Diff(tc.wantCoffeeWarnings, authResponseHeaderWarnings(warnings, coffee)); diff != "" {
				t.Errorf("coffee minion warnings mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantTeaWarnings, authResponseHeaderWarnings(warnings, tea)); diff != "" {
				t.Errorf("tea minion warnings mismatch (-want +got):\n%s", diff)
			}
			if got := authResponseHeaderWarnings(warnings, master); len(got) > 0 {
				t.Errorf("header warnings keyed by the master, want none: %v", got)
			}
		})
	}
}
