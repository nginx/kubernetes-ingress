package configs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	networking "k8s.io/api/networking/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nginx/kubernetes-ingress/internal/configs/version1"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	"github.com/nginx/kubernetes-ingress/internal/nginx"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	"github.com/nginx/kubernetes-ingress/pkg/apis/dos/v1beta1"
	api_v1 "k8s.io/api/core/v1"
)

func createTestStaticConfigParams() *StaticConfigParams {
	return &StaticConfigParams{
		HealthStatus:                   true,
		HealthStatusURI:                "/nginx-health",
		NginxStatus:                    true,
		NginxStatusAllowCIDRs:          []string{"127.0.0.1"},
		NginxStatusPort:                8080,
		StubStatusOverUnixSocketForOSS: false,
		NginxVersion:                   nginx.NewVersion("nginx version: nginx/1.25.3 (nginx-plus-r31)"),
	}
}

func createTestConfigurator(t *testing.T) *Configurator {
	t.Helper()
	manager := nginx.NewFakeManager("/etc/nginx")
	return createTestConfiguratorWithManager(t, manager)
}

func createTestConfiguratorWithManager(t *testing.T, manager nginx.Manager) *Configurator {
	t.Helper()
	templateExecutor, err := version1.NewTemplateExecutor("version1/nginx-plus.tmpl", "version1/nginx-plus.ingress.tmpl")
	if err != nil {
		t.Fatal(err)
	}

	templateExecutorV2, err := version2.NewTemplateExecutor("version2/nginx-plus.virtualserver.tmpl", "version2/nginx-plus.transportserver.tmpl", "version2/oidc.tmpl")
	if err != nil {
		t.Fatal(err)
	}

	cnf := NewConfigurator(ConfiguratorParams{
		NginxManager:            manager,
		StaticCfgParams:         createTestStaticConfigParams(),
		Config:                  NewDefaultConfigParams(context.Background(), false),
		MGMTCfgParams:           NewDefaultMGMTConfigParams(context.Background()),
		TemplateExecutor:        templateExecutor,
		TemplateExecutorV2:      templateExecutorV2,
		LatencyCollector:        nil,
		LabelUpdater:            nil,
		IsPlus:                  false,
		IsWildcardEnabled:       false,
		IsPrometheusEnabled:     false,
		IsLatencyMetricsEnabled: false,
		NginxVersion:            nginx.NewVersion("nginx version: nginx/1.25.3 (nginx-plus-r31)"),
	})
	cnf.EnableReloads()
	return cnf
}

type errorOnDefaultServerCreateManager struct {
	*nginx.FakeManager
}

func (m *errorOnDefaultServerCreateManager) CreateConfig(name string, content []byte) (bool, error) {
	if name == DefaultServerConfigName {
		return false, fmt.Errorf("default server create failed")
	}
	return m.FakeManager.CreateConfig(name, content)
}

func createTestConfiguratorInvalidIngressTemplate(t *testing.T) *Configurator {
	t.Helper()
	templateExecutor, err := version1.NewTemplateExecutor("version1/nginx-plus.tmpl", "version1/nginx-plus.ingress.tmpl")
	if err != nil {
		t.Fatal(err)
	}

	if err := templateExecutor.UpdateIngressTemplate(new("{{.Upstreams.This.Field.Does.Not.Exist}}")); err != nil {
		t.Fatal(err)
	}

	manager := nginx.NewFakeManager("/etc/nginx")
	cnf := NewConfigurator(ConfiguratorParams{
		NginxManager:            manager,
		StaticCfgParams:         createTestStaticConfigParams(),
		Config:                  NewDefaultConfigParams(context.Background(), false),
		TemplateExecutor:        templateExecutor,
		TemplateExecutorV2:      &version2.TemplateExecutor{},
		LatencyCollector:        nil,
		LabelUpdater:            nil,
		IsPlus:                  false,
		IsWildcardEnabled:       false,
		IsPrometheusEnabled:     false,
		IsLatencyMetricsEnabled: false,
	})
	cnf.EnableReloads()
	return cnf
}

func createHostlessCafeIngressEx() IngressEx {
	ingEx := createCafeIngressEx()
	ingEx.Ingress.Spec.TLS = nil
	ingEx.Ingress.Spec.Rules[0].Host = ""
	ingEx.ValidHosts = map[string]bool{"": true}
	ingEx.SecretRefs = map[secrets.SecretRefKey]*secrets.SecretReference{}
	return ingEx
}

func createHostlessMergeableCafeIngress() *MergeableIngresses {
	mergeableIngress := createMergeableCafeIngress()
	mergeableIngress.Master.Ingress.Spec.TLS = nil
	mergeableIngress.Master.Ingress.Spec.Rules[0].Host = ""
	mergeableIngress.Master.ValidHosts = map[string]bool{"": true}
	mergeableIngress.Master.SecretRefs = map[secrets.SecretRefKey]*secrets.SecretReference{}

	for _, minion := range mergeableIngress.Minions {
		minion.Ingress.Spec.Rules[0].Host = ""
		minion.ValidHosts = map[string]bool{"": true}
	}

	return mergeableIngress
}

func TestConfiguratorUpdatesConfigWithNilCustomMainTemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{MainTemplate: nil}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("Got warnings when updating config: %+v", warnings)
	}
	if cnf.CfgParams.MainTemplate != nil {
		t.Errorf("Want nil MainTemplate, got %+v\n", cnf.CfgParams.MainTemplate)
	}
}

func TestConfiguratorUpdatesConfigWithCustomMainTemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{MainTemplate: &customTestMainTemplate}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("Got warnings when updating config: %+v", warnings)
	}

	got := *cnf.CfgParams.MainTemplate
	want := customTestMainTemplate

	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestConfiguratorUpdatesConfigWithNilCustomIngressTemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{IngressTemplate: nil}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("Got warnings when updating config: %+v", warnings)
	}
	if cnf.CfgParams.IngressTemplate != nil {
		t.Errorf("Want nil MainTemplate, got %+v\n", cnf.CfgParams.IngressTemplate)
	}
}

func TestConfiguratorUpdatesConfigWithCustomIngressTemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{IngressTemplate: &customTestIngressTemplate}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("Got warnings when updating config: %+v", warnings)
	}

	got := *cnf.CfgParams.IngressTemplate
	want := customTestIngressTemplate

	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestConfigratorUpdatesConfigWithCustomVStemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{VirtualServerTemplate: &customTestVStemplate}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("Got warning when updating config: %+v\n", warnings)
	}

	got := *cnf.CfgParams.VirtualServerTemplate
	want := customTestVStemplate

	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestConfiguratorUpdatesConfigWithNilCustomVSemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{VirtualServerTemplate: nil}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("Got warnings when updating config: %+v", warnings)
	}
	if cnf.CfgParams.VirtualServerTemplate != nil {
		t.Errorf("Want nil VirtualServer template, got %+v\n", cnf.CfgParams.VirtualServerTemplate)
	}
}

func TestConfigratorUpdatesConfigWithCustomTStemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	cnf.CfgParams = &ConfigParams{
		TransportServerTemplate: &customTestTStemplate,
	}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("Got warning when updating config: %+v\n", warnings)
	}

	got := *cnf.CfgParams.TransportServerTemplate
	want := customTestTStemplate

	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestConfiguratorUpdatesConfigWithNilCustomTStemplate(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.CfgParams = &ConfigParams{TransportServerTemplate: nil}
	cnf.MgmtCfgParams = &MGMTConfigParams{}
	warnings, _, err := cnf.UpdateConfig(ExtendedResources{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("Got warnings when updating config: %+v", warnings)
	}
	if cnf.CfgParams.TransportServerTemplate != nil {
		t.Errorf("Want nil TransportServer template, got %+v\n", cnf.CfgParams.TransportServerTemplate)
	}
}

func TestAddOrUpdateLicenseSecret(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)
	cnf.MgmtCfgParams.Secrets.License = "default/license-token"
	license := api_v1.Secret{
		TypeMeta: meta_v1.TypeMeta{
			Kind:       "Secret",
			APIVersion: "v1",
		},
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "license-token",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"license.jwt": []byte(base64.StdEncoding.EncodeToString([]byte("license-token"))),
		},
		Type: "nginx.com/license",
	}

	err := cnf.AddOrUpdateLicenseSecret(&license)
	if err != nil {
		t.Errorf("AddOrUpdateLicenseSecret returned:  \n%v, but expected: \n%v", err, nil)
	}
}

func TestAddOrUpdateIngress(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	ingress := createCafeIngressEx()

	warnings, err := cnf.AddOrUpdateIngress(&ingress)
	if err != nil {
		t.Errorf("AddOrUpdateIngress returned:  \n%v, but expected: \n%v", err, nil)
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateIngress returned warnings: %v", warnings)
	}

	cnfHasIngress := cnf.HasIngress(ingress.Ingress)
	if !cnfHasIngress {
		t.Errorf("AddOrUpdateIngress didn't add ingress successfully. HasIngress returned %v, expected %v", cnfHasIngress, true)
	}
}

func TestAddOrUpdateIngressFailsWithInvalidIngressTemplate(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)

	warnings, err := cnf.AddOrUpdateIngress(new(createCafeIngressEx()))
	if err == nil {
		t.Errorf("AddOrUpdateIngress returned \n%v,  but expected \n%v", nil, "template execution error")
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateIngress returned warnings: %v", warnings)
	}
}

func TestAddOrUpdateIngressForEmptyHostFailsWithInvalidIngressTemplate(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)
	hostlessIngress := createHostlessCafeIngressEx()

	warnings, err := cnf.AddOrUpdateIngress(&hostlessIngress)
	if err == nil {
		t.Errorf("expected AddOrUpdateIngress to fail for invalid ingress template")
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateIngress returned warnings: %v", warnings)
	}

	if cnf.HasIngress(hostlessIngress.Ingress) {
		t.Errorf("empty-host ingress should not be stored when template execution fails")
	}
}

func TestAddOrUpdateMergeableIngress(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	mergeableIngress := createMergeableCafeIngress()

	warnings, err := cnf.AddOrUpdateMergeableIngress(mergeableIngress)
	if err != nil {
		t.Errorf("AddOrUpdateMergeableIngress returned \n%v, expected \n%v", err, nil)
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateMergeableIngress returned warnings: %v", warnings)
	}

	cnfHasMergeableIngress := cnf.HasIngress(mergeableIngress.Master.Ingress)
	if !cnfHasMergeableIngress {
		t.Errorf("AddOrUpdateMergeableIngress didn't add mergeable ingress successfully. HasIngress returned %v, expected %v", cnfHasMergeableIngress, true)
	}
}

func TestAddOrUpdateMergeableIngressFailsWithInvalidIngressTemplate(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)

	mergeableIngress := createMergeableCafeIngress()

	warnings, err := cnf.AddOrUpdateMergeableIngress(mergeableIngress)
	if err == nil {
		t.Errorf("AddOrUpdateMergeableIngress returned \n%v, but expected \n%v", nil, "template execution error")
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateMergeableIngress returned warnings: %v", warnings)
	}
}

func TestAddOrUpdateMergeableIngressForEmptyHostFailsWithInvalidIngressTemplate(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)

	mergeableIngress := createHostlessMergeableCafeIngress()

	warnings, err := cnf.AddOrUpdateMergeableIngress(mergeableIngress)
	if err == nil {
		t.Errorf("expected AddOrUpdateMergeableIngress to fail for invalid ingress template")
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateMergeableIngress returned warnings: %v", warnings)
	}

	if cnf.HasIngress(mergeableIngress.Master.Ingress) {
		t.Errorf("empty-host mergeable ingress should not be stored when template execution fails")
	}
}

func TestUpdateEndpoints(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	ingresses := []*IngressEx{new(createCafeIngressEx())}

	_, err := cnf.UpdateEndpoints(ingresses)
	if err != nil {
		t.Errorf("UpdateEndpoints returned\n%v, but expected \n%v", err, nil)
	}

	_, err = cnf.UpdateEndpoints(ingresses)
	if err != nil {
		t.Errorf("UpdateEndpoints returned\n%v, but expected \n%v", err, nil)
	}
}

func TestUpdateEndpointsMergeableIngress(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	mergeableIngress := createMergeableCafeIngress()
	mergeableIngresses := []*MergeableIngresses{mergeableIngress}

	_, err := cnf.UpdateEndpointsMergeableIngress(mergeableIngresses)
	if err != nil {
		t.Errorf("UpdateEndpointsMergeableIngress returned \n%v, but expected \n%v", err, nil)
	}

	_, err = cnf.UpdateEndpointsMergeableIngress(mergeableIngresses)
	if err != nil {
		t.Errorf("UpdateEndpointsMergeableIngress returned \n%v, but expected \n%v", err, nil)
	}
}

// Recording mock — embeds FakeManager, overrides UpdateServersInPlus to capture calls
type recordingFakeManager struct {
	*nginx.FakeManager
	updatedUpstreams map[string][]string
}

func (m *recordingFakeManager) UpdateServersInPlus(upstream string, servers []string, _ nginx.ServerConfig) error {
	m.updatedUpstreams[upstream] = servers
	return nil
}

// endpointFailureManager simulates per-resource config write failures, such as a
// config that `nginx -t` rejects under -enable-config-safety. CreateConfig and
// CreateStreamConfig fail for any name in failNames and record successful validations.
// Reloads and Plus API writes are counted by the embedded recordingBatchManager.
type endpointFailureManager struct {
	*recordingBatchManager
	failNames map[string]bool
	unchanged bool
	validated []string
}

func newEndpointFailureManager(failNames ...string) *endpointFailureManager {
	m := &endpointFailureManager{
		recordingBatchManager: newRecordingBatchManager(),
		failNames:             map[string]bool{},
	}
	for _, name := range failNames {
		m.failNames[name] = true
	}
	return m
}

func (m *endpointFailureManager) record(name string) (bool, error) {
	if m.failNames[name] {
		return false, fmt.Errorf("simulated config write failure for %s", name)
	}
	m.validated = append(m.validated, name)
	return !m.unchanged, nil
}

func (m *endpointFailureManager) CreateConfig(name string, _ []byte) (bool, error) {
	return m.record(name)
}

func (m *endpointFailureManager) CreateStreamConfig(name string, _ []byte) (bool, error) {
	return m.record(name)
}

func TestUpdatePlusExternalAuthEndpoints(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		policies      map[string]*conf_v1.Policy
		endpoints     map[string][]string
		parentIngress *networking.Ingress
		wantUpstreams map[string][]string
		wantErr       bool
	}{
		{
			name: "policy with nil ExternalAuth is skipped",
			policies: map[string]*conf_v1.Policy{
				"default/no-extauth": {Spec: conf_v1.PolicySpec{}},
			},
			wantUpstreams: map[string][]string{},
		},
		{
			name: "policy with empty AuthServiceName is skipped",
			policies: map[string]*conf_v1.Policy{
				"default/empty-svc": {
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{AuthServiceName: ""},
					},
				},
			},
			wantUpstreams: map[string][]string{},
		},
		{
			name: "valid policy with matching endpoints",
			policies: map[string]*conf_v1.Policy{
				"default/my-auth": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "my-auth", Namespace: "default"},
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthServiceName:  "auth-svc",
							AuthServicePorts: []int{8080},
						},
					},
				},
			},
			endpoints: map[string][]string{
				"default/auth-svc:8080": {"10.0.0.5:8080"},
			},
			parentIngress: &networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{Name: "cafe", Namespace: "default"},
			},
			wantUpstreams: map[string][]string{
				"ing_default_cafe_exauth_default_my-auth": {"10.0.0.5:8080"},
			},
		},
		{
			name: "valid policy with no matching endpoints is skipped",
			policies: map[string]*conf_v1.Policy{
				"default/my-auth": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "my-auth", Namespace: "default"},
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthServiceName:  "auth-svc",
							AuthServicePorts: []int{8080},
						},
					},
				},
			},
			endpoints: map[string][]string{},
			parentIngress: &networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{Name: "cafe", Namespace: "default"},
			},
			wantUpstreams: map[string][]string{},
		},
		{
			name: "cross-namespace policy uses parent ingress identity",
			policies: map[string]*conf_v1.Policy{
				"auth-ns/shared-auth": {
					ObjectMeta: meta_v1.ObjectMeta{Name: "shared-auth", Namespace: "auth-ns"},
					Spec: conf_v1.PolicySpec{
						ExternalAuth: &conf_v1.ExternalAuth{
							AuthServiceName:  "auth-svc",
							AuthServicePorts: []int{9090},
						},
					},
				},
			},
			endpoints: map[string][]string{
				"auth-ns/auth-svc:9090": {"10.0.0.10:9090"},
			},
			parentIngress: &networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{Name: "app-ingress", Namespace: "app-ns"},
			},
			wantUpstreams: map[string][]string{
				"ing_app-ns_app-ingress_exauth_auth-ns_shared-auth": {"10.0.0.10:9090"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mgr := &recordingFakeManager{
				FakeManager:      nginx.NewFakeManager("/etc/nginx"),
				updatedUpstreams: make(map[string][]string),
			}
			cnf := createTestConfiguratorWithManager(t, mgr)
			cnf.EnableReloads()

			err := cnf.updatePlusExternalAuthEndpoints(
				tt.policies, tt.endpoints, tt.parentIngress, nginx.ServerConfig{},
			)

			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}

			if diff := cmp.Diff(tt.wantUpstreams, mgr.updatedUpstreams); diff != "" {
				t.Errorf("upstream mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestUpdateEndpointsFailsWithInvalidTemplate(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)

	ingresses := []*IngressEx{new(createCafeIngressEx())}

	_, err := cnf.UpdateEndpoints(ingresses)
	if err == nil {
		t.Errorf("UpdateEndpoints returned\n%v, but expected \n%v", nil, "template execution error")
	}
}

func TestUpdateEndpointsMergeableIngressFailsWithInvalidTemplate(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)

	mergeableIngress := createMergeableCafeIngress()
	mergeableIngresses := []*MergeableIngresses{mergeableIngress}

	_, err := cnf.UpdateEndpointsMergeableIngress(mergeableIngresses)
	if err == nil {
		t.Errorf("UpdateEndpointsMergeableIngress returned \n%v, but expected \n%v", nil, "template execution error")
	}
}

// endpointFailureKind describes one UpdateEndpoints* function under test.
type endpointFailureKind struct {
	name                 string
	configName           func(name string) string
	update               func(cnf *Configurator, names []string) error
	apiWrites            func(m *endpointFailureManager) int32
	apiWritesPerResource int
}

// endpointFailureVariant describes one ordering of healthy and failing resources.
type endpointFailureVariant struct {
	name        string
	isPlus      bool
	order       []string
	unchanged   bool
	pending     bool
	wantReloads int32
}

func namedCafeIngressEx(name string) *IngressEx {
	ingEx := createCafeIngressEx()
	ingEx.Ingress.Name = name
	return &ingEx
}

func namedMergeableCafeIngress(name string) *MergeableIngresses {
	m := createMergeableCafeIngress()
	m.Master.Ingress.Name = name
	return m
}

func namedCafeVSEx(name string) *VirtualServerEx {
	vsEx := cafeVSExWithEndpoints("10.0.0.1:80")
	vsEx.VirtualServer.Name = name
	return vsEx
}

func namedDNSTSEx(name string) *TransportServerEx {
	tsEx := dnsTSExWithEndpoints("10.0.0.1:5353")
	tsEx.TransportServer.Name = name
	return tsEx
}

func buildEach[T any](names []string, build func(string) T) []T {
	out := make([]T, 0, len(names))
	for _, n := range names {
		out = append(out, build(n))
	}
	return out
}

// TestUpdateEndpointsContinuesPastFailingResource checks that with -enable-config-safety,
// a resource whose config fails to rebuild during an EndpointSlice update must not stop
// the remaining resources from being updated, or stop NGINX from being reloaded or
// updated via the Plus API.
func TestUpdateEndpointsContinuesPastFailingResource(t *testing.T) {
	t.Parallel()

	httpAPIWrites := func(m *endpointFailureManager) int32 { return m.updateServersInPlus.Load() }

	kinds := []endpointFailureKind{
		{
			name: "Ingress",
			configName: func(name string) string {
				return objectMetaToFileName(&namedCafeIngressEx(name).Ingress.ObjectMeta)
			},
			update: func(cnf *Configurator, names []string) error {
				_, err := cnf.UpdateEndpoints(buildEach(names, namedCafeIngressEx))
				return err
			},
			apiWrites:            httpAPIWrites,
			apiWritesPerResource: 2, // coffee and tea
		},
		{
			name: "MergeableIngress",
			configName: func(name string) string {
				return objectMetaToFileName(&namedMergeableCafeIngress(name).Master.Ingress.ObjectMeta)
			},
			update: func(cnf *Configurator, names []string) error {
				_, err := cnf.UpdateEndpointsMergeableIngress(buildEach(names, namedMergeableCafeIngress))
				return err
			},
			apiWrites:            httpAPIWrites,
			apiWritesPerResource: 2, // one upstream per minion
		},
		{
			name: "VirtualServer",
			configName: func(name string) string {
				return getFileNameForVirtualServer(namedCafeVSEx(name).VirtualServer)
			},
			update: func(cnf *Configurator, names []string) error {
				_, err := cnf.UpdateEndpointsForVirtualServers(buildEach(names, namedCafeVSEx))
				return err
			},
			apiWrites:            httpAPIWrites,
			apiWritesPerResource: 1,
		},
		{
			name: "TransportServer",
			configName: func(name string) string {
				return getFileNameForTransportServer(namedDNSTSEx(name).TransportServer)
			},
			update: func(cnf *Configurator, names []string) error {
				return cnf.UpdateEndpointsForTransportServers(buildEach(names, namedDNSTSEx))
			},
			apiWrites:            func(m *endpointFailureManager) int32 { return m.updateStreamServers.Load() },
			apiWritesPerResource: 1,
		},
	}

	variants := []endpointFailureVariant{
		{name: "oss/bad first", order: []string{"bad", "good"}, wantReloads: 1},
		{name: "oss/bad between two healthy", order: []string{"good", "bad", "good2"}, wantReloads: 1},
		{name: "oss/all rejected", order: []string{"bad", "bad2"}},
		{name: "oss/rejected with pending reload", order: []string{"bad"}, pending: true, wantReloads: 1},
		{name: "oss/unchanged and rejected", order: []string{"good", "bad"}, unchanged: true},
		{name: "oss/unchanged", order: []string{"good"}, unchanged: true},
		{name: "plus/bad first", isPlus: true, order: []string{"bad", "good"}},
		{name: "plus/good first", isPlus: true, order: []string{"good", "bad"}},
		{name: "plus/bad between two healthy", isPlus: true, order: []string{"good", "bad", "good2"}},
		{name: "plus/two bad first", isPlus: true, order: []string{"bad", "bad2", "good"}},
		{name: "plus/all rejected", isPlus: true, order: []string{"bad", "bad2"}},
		{name: "plus/rejected with pending reload", isPlus: true, order: []string{"bad"}, pending: true, wantReloads: 1},
	}

	for _, k := range kinds {
		for _, v := range variants {
			t.Run(k.name+"/"+v.name, func(t *testing.T) {
				t.Parallel()
				checkUpdateEndpointsPastFailure(t, k, v)
			})
		}
	}
}

func checkUpdateEndpointsPastFailure(t *testing.T, k endpointFailureKind, v endpointFailureVariant) {
	t.Helper()

	badNames := slices.DeleteFunc(slices.Clone(v.order), func(n string) bool { return !strings.HasPrefix(n, "bad") })
	mgr := newEndpointFailureManager(buildEach(badNames, k.configName)...)
	mgr.unchanged = v.unchanged
	cnf := createTestConfiguratorWithManager(t, mgr)
	cnf.isPlus = v.isPlus
	cnf.reloadDeferred = v.pending

	err := k.update(cnf, v.order)
	if (err != nil) != (len(badNames) > 0) {
		t.Fatalf("error = %v, want errors for %v", err, badNames)
	}
	for _, bad := range badNames {
		if !strings.Contains(err.Error(), "/"+bad+":") {
			t.Errorf("error %q does not name failing resource %q", err, bad)
		}
	}
	for _, name := range v.order {
		configName := k.configName(name)
		if !slices.Contains(badNames, name) && !slices.Contains(mgr.validated, configName) {
			t.Errorf("config %q for the healthy resource was not processed; validated: %v", configName, mgr.validated)
		}
	}
	if got := mgr.reloads.Load(); got != v.wantReloads {
		t.Errorf("reloads = %d, want %d", got, v.wantReloads)
	}
	var wantAPIWrites int
	if v.isPlus {
		wantAPIWrites = (len(v.order) - len(badNames)) * k.apiWritesPerResource
	}
	if got := int(k.apiWrites(mgr)); got != wantAPIWrites {
		t.Errorf("Plus API writes = %d, want %d", got, wantAPIWrites)
	}
}

func TestSyncDefaultServerConfigReturnsErrorOnTemplateFailure(t *testing.T) {
	t.Parallel()
	cnf := createTestConfiguratorInvalidIngressTemplate(t)

	_, err := cnf.syncDefaultServerConfig()
	if err == nil {
		t.Errorf("expected syncDefaultServerConfig to fail when template execution fails")
	}
}

func TestSyncDefaultServerConfigSuppressedByEmptyHostIngress(t *testing.T) {
	t.Parallel()
	manager := &errorOnDefaultServerCreateManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}
	cnf := createTestConfiguratorWithManager(t, manager)

	_, err := cnf.syncDefaultServerConfig()
	if err == nil {
		t.Fatal("expected syncDefaultServerConfig to fail without an active empty-host ingress")
	}

	hostlessIngress := createHostlessCafeIngressEx()
	cnf.ingresses[objectMetaToFileName(&hostlessIngress.Ingress.ObjectMeta)] = &hostlessIngress

	_, err = cnf.syncDefaultServerConfig()
	if err != nil {
		t.Fatalf("expected syncDefaultServerConfig to be skipped with an active empty-host ingress: %v", err)
	}
}

func TestSyncDefaultServerConfigDoesNotSetServerZoneLabels(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.isPlus = true
	cnf.isPrometheusEnabled = true
	cnf.labelUpdater = newFakeLabelUpdater()

	_, err := cnf.syncDefaultServerConfig()
	if err != nil {
		t.Fatalf("syncDefaultServerConfig() returned error: %v", err)
	}

	if len(cnf.labelUpdater.(*mockLabelUpdater).serverZoneLabels) != 0 {
		t.Fatalf("syncDefaultServerConfig() expected no server zone labels, got: %v", cnf.labelUpdater.(*mockLabelUpdater).serverZoneLabels)
	}
}

func TestAddOrUpdateIngressReturnsErrorWhenDefaultServerSyncFails(t *testing.T) {
	t.Parallel()
	manager := &errorOnDefaultServerCreateManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}
	cnf := createTestConfiguratorWithManager(t, manager)
	ingress := createCafeIngressEx()

	warnings, err := cnf.AddOrUpdateIngress(&ingress)
	if len(warnings) != 0 {
		t.Fatalf("AddOrUpdateIngress returned warnings: %v", warnings)
	}
	if err == nil {
		t.Fatal("expected AddOrUpdateIngress to fail when default server sync fails")
	}
	if err.Error() != "error adding or updating ingress default/cafe-ingress: error syncing default server config for ingress default-cafe-ingress: error writing default server config: default server create failed" {
		t.Fatalf("unexpected AddOrUpdateIngress error: %v", err)
	}
}

func TestAddOrUpdateMergeableIngressReturnsErrorWhenDefaultServerSyncFails(t *testing.T) {
	t.Parallel()
	manager := &errorOnDefaultServerCreateManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}
	cnf := createTestConfiguratorWithManager(t, manager)
	mergeableIngress := createMergeableCafeIngress()

	warnings, err := cnf.AddOrUpdateMergeableIngress(mergeableIngress)
	if len(warnings) != 0 {
		t.Fatalf("AddOrUpdateMergeableIngress returned warnings: %v", warnings)
	}
	if err == nil {
		t.Fatal("expected AddOrUpdateMergeableIngress to fail when default server sync fails")
	}
	if err.Error() != "error when adding or updating ingress default/cafe-ingress-master: error syncing default server config for mergeable ingress default-cafe-ingress-master: error writing default server config: default server create failed" {
		t.Fatalf("unexpected AddOrUpdateMergeableIngress error: %v", err)
	}
}

func TestDeleteIngressReturnsErrorWhenDefaultServerSyncFails(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)
	ingress := createCafeIngressEx()

	_, err := cnf.AddOrUpdateIngress(&ingress)
	if err != nil {
		t.Fatalf("AddOrUpdateIngress returned error: %v", err)
	}

	cnf.nginxManager = &errorOnDefaultServerCreateManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}

	err = cnf.DeleteIngress(generateNamespaceNameKey(&ingress.Ingress.ObjectMeta), true)
	if err == nil {
		t.Fatal("expected DeleteIngress to fail when default server sync fails")
	}
	if err.Error() != "error syncing default server config after deleting ingress default/cafe-ingress: error writing default server config: default server create failed" {
		t.Fatalf("unexpected DeleteIngress error: %v", err)
	}
}

func TestGenerateDefaultServerConfig(t *testing.T) {
	t.Parallel()

	staticCfg := &StaticConfigParams{
		DefaultHTTPListenerPort:  8081,
		DefaultHTTPSListenerPort: 8444,
		HealthStatus:             true,
		HealthStatusURI:          "/custom-health",
		TLSPassthrough:           true,
		SSLRejectHandshake:       true,
		DisableIPV6:              true,
		DynamicSSLReload:         true,
		StaticSSLPath:            "/tmp/ssl",
	}
	cfg := &ConfigParams{
		DefaultServerAccessLogOff: true,
		DefaultServerReturn:       "302 https://example.com",
		ServerTokens:              "build",
		HTTP2:                     true,
		ProxyProtocol:             true,
		RealIPHeader:              "X-Forwarded-For",
		SetRealIPFrom:             []string{"10.0.0.0/8"},
		RealIPRecursive:           true,
	}

	got := GenerateDefaultServerConfig(staticCfg, cfg)
	want := version1.IngressNginxConfig{
		Servers: []version1.Server{{
			Name:                emptyHostToken,
			StatusZone:          emptyHostToken,
			IsDefaultServer:     true,
			Ports:               []int{8081},
			SSLPorts:            []int{8444},
			SSL:                 true,
			SSLCertificate:      DefaultServerSecretPath,
			SSLCertificateKey:   DefaultServerSecretPath,
			SSLRejectHandshake:  true,
			AccessLogOff:        true,
			DefaultServerReturn: "302 https://example.com",
			HealthStatus:        true,
			HealthStatusURI:     "/custom-health",
			ServerTokens:        "build",
			TLSPassthrough:      true,
			HTTP2:               true,
			GRPCOnly:            false,
			ProxyProtocol:       true,
			RealIPHeader:        "X-Forwarded-For",
			SetRealIPFrom:       []string{"10.0.0.0/8"},
			RealIPRecursive:     true,
			DisableIPV6:         true,
		}},
		Ingress:                 version1.Ingress{},
		DynamicSSLReloadEnabled: true,
		StaticSSLPath:           "/tmp/ssl",
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("GenerateDefaultServerConfig() mismatch (-want +got):\n%s", diff)
	}
}

func TestGetVirtualServerConfigFileName(t *testing.T) {
	t.Parallel()
	vs := conf_v1.VirtualServer{
		ObjectMeta: meta_v1.ObjectMeta{
			Namespace: "test",
			Name:      "virtual-server",
		},
	}

	expected := "vs_test_virtual-server"

	result := getFileNameForVirtualServer(&vs)
	if result != expected {
		t.Errorf("getFileNameForVirtualServer returned %v, but expected %v", result, expected)
	}
}

func TestGetFileNameForVirtualServerFromKey(t *testing.T) {
	t.Parallel()
	key := "default/cafe"

	expected := "vs_default_cafe"

	result := getFileNameForVirtualServerFromKey(key)
	if result != expected {
		t.Errorf("getFileNameForVirtualServerFromKey returned %v, but expected %v", result, expected)
	}
}

func TestGetFileNameForTransportServer(t *testing.T) {
	t.Parallel()
	transportServer := &conf_v1.TransportServer{
		ObjectMeta: meta_v1.ObjectMeta{
			Namespace: "default",
			Name:      "test-server",
		},
	}

	expected := "ts_default_test-server"

	result := getFileNameForTransportServer(transportServer)
	if result != expected {
		t.Errorf("getFileNameForTransportServer() returned %q but expected %q", result, expected)
	}
}

func TestGetFileNameForTransportServerFromKey(t *testing.T) {
	t.Parallel()
	key := "default/test-server"

	expected := "ts_default_test-server"

	result := getFileNameForTransportServerFromKey(key)
	if result != expected {
		t.Errorf("getFileNameForTransportServerFromKey(%q) returned %q but expected %q", key, result, expected)
	}
}

func TestGenerateNamespaceNameKey(t *testing.T) {
	t.Parallel()
	objectMeta := &meta_v1.ObjectMeta{
		Namespace: "default",
		Name:      "test-server",
	}

	expected := "default/test-server"

	result := generateNamespaceNameKey(objectMeta)
	if result != expected {
		t.Errorf("generateNamespaceNameKey() returned %q but expected %q", result, expected)
	}
}

func TestGenerateTLSPassthroughHostsConfig(t *testing.T) {
	t.Parallel()
	tlsPassthroughPairs := map[string]tlsPassthroughPair{
		"default/ts-1": {
			Host:       "one.example.com",
			UnixSocket: "socket1.sock",
		},
		"default/ts-2": {
			Host:       "two.example.com",
			UnixSocket: "socket2.sock",
		},
	}

	expectedCfg := &version2.TLSPassthroughHostsConfig{
		"one.example.com": "socket1.sock",
		"two.example.com": "socket2.sock",
	}

	resultCfg := generateTLSPassthroughHostsConfig(tlsPassthroughPairs)
	if !reflect.DeepEqual(resultCfg, expectedCfg) {
		t.Errorf("generateTLSPassthroughHostsConfig() returned %v but expected %v", resultCfg, expectedCfg)
	}
}

func TestFindRemovedKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		currentKeys []string
		newKeys     map[string]bool
		expected    []string
	}{
		{
			currentKeys: []string{"key1", "key2"},
			newKeys:     map[string]bool{"key1": true, "key2": true},
			expected:    nil,
		},
		{
			currentKeys: []string{"key1", "key2"},
			newKeys:     map[string]bool{"key2": true, "key3": true},
			expected:    []string{"key1"},
		},
		{
			currentKeys: []string{"key1", "key2"},
			newKeys:     map[string]bool{"key3": true, "key4": true},
			expected:    []string{"key1", "key2"},
		},
		{
			currentKeys: []string{"key1", "key2"},
			newKeys:     map[string]bool{"key3": true},
			expected:    []string{"key1", "key2"},
		},
	}
	for _, test := range tests {
		result := findRemovedKeys(test.currentKeys, test.newKeys)
		if !reflect.DeepEqual(result, test.expected) {
			t.Errorf("findRemovedKeys(%v, %v) returned %v but expected %v", test.currentKeys, test.newKeys, result, test.expected)
		}
	}
}

type mockLabelUpdater struct {
	upstreamServerLabels           map[string][]string
	serverZoneLabels               map[string][]string
	upstreamServerPeerLabels       map[string][]string
	streamUpstreamServerPeerLabels map[string][]string
	streamUpstreamServerLabels     map[string][]string
	streamServerZoneLabels         map[string][]string
	cacheZoneLabels                map[string][]string
	workerPIDVariableLabels        map[string][]string
}

func newFakeLabelUpdater() *mockLabelUpdater {
	return &mockLabelUpdater{
		upstreamServerLabels:           make(map[string][]string),
		serverZoneLabels:               make(map[string][]string),
		upstreamServerPeerLabels:       make(map[string][]string),
		streamUpstreamServerPeerLabels: make(map[string][]string),
		streamUpstreamServerLabels:     make(map[string][]string),
		streamServerZoneLabels:         make(map[string][]string),
		cacheZoneLabels:                make(map[string][]string),
		workerPIDVariableLabels:        make(map[string][]string),
	}
}

// UpdateUpstreamServerPeerLabels updates the Upstream Server Peer Labels
func (u *mockLabelUpdater) UpdateUpstreamServerPeerLabels(upstreamServerPeerLabels map[string][]string) {
	for k, v := range upstreamServerPeerLabels {
		u.upstreamServerPeerLabels[k] = v
	}
}

// DeleteUpstreamServerPeerLabels deletes the Upstream Server Peer Labels
func (u *mockLabelUpdater) DeleteUpstreamServerPeerLabels(peers []string) {
	for _, k := range peers {
		delete(u.upstreamServerPeerLabels, k)
	}
}

// UpdateStreamUpstreamServerPeerLabels updates the Upstream Server Peer Labels
func (u *mockLabelUpdater) UpdateStreamUpstreamServerPeerLabels(upstreamServerPeerLabels map[string][]string) {
	for k, v := range upstreamServerPeerLabels {
		u.streamUpstreamServerPeerLabels[k] = v
	}
}

// DeleteStreamUpstreamServerPeerLabels deletes the Upstream Server Peer Labels
func (u *mockLabelUpdater) DeleteStreamUpstreamServerPeerLabels(peers []string) {
	for _, k := range peers {
		delete(u.streamUpstreamServerPeerLabels, k)
	}
}

// UpdateUpstreamServerLabels updates the Upstream Server Labels
func (u *mockLabelUpdater) UpdateUpstreamServerLabels(upstreamServerLabelValues map[string][]string) {
	for k, v := range upstreamServerLabelValues {
		u.upstreamServerLabels[k] = v
	}
}

// DeleteUpstreamServerLabels deletes the Upstream Server Labels
func (u *mockLabelUpdater) DeleteUpstreamServerLabels(upstreamNames []string) {
	for _, k := range upstreamNames {
		delete(u.upstreamServerLabels, k)
	}
}

// UpdateStreamUpstreamServerLabels updates the Stream Upstream Server Labels
func (u *mockLabelUpdater) UpdateStreamUpstreamServerLabels(streamUpstreamServerLabelValues map[string][]string) {
	for k, v := range streamUpstreamServerLabelValues {
		u.streamUpstreamServerLabels[k] = v
	}
}

// DeleteStreamUpstreamServerLabels deletes the Stream Upstream Server Labels
func (u *mockLabelUpdater) DeleteStreamUpstreamServerLabels(streamUpstreamServerNames []string) {
	for _, k := range streamUpstreamServerNames {
		delete(u.streamUpstreamServerLabels, k)
	}
}

// UpdateServerZoneLabels updates the Server Zone Labels
func (u *mockLabelUpdater) UpdateServerZoneLabels(serverZoneLabelValues map[string][]string) {
	for k, v := range serverZoneLabelValues {
		u.serverZoneLabels[k] = v
	}
}

// DeleteServerZoneLabels deletes the Server Zone Labels
func (u *mockLabelUpdater) DeleteServerZoneLabels(zoneNames []string) {
	for _, k := range zoneNames {
		delete(u.serverZoneLabels, k)
	}
}

// UpdateStreamServerZoneLabels updates the Server Zone Labels
func (u *mockLabelUpdater) UpdateStreamServerZoneLabels(streamServerZoneLabelValues map[string][]string) {
	for k, v := range streamServerZoneLabelValues {
		u.streamServerZoneLabels[k] = v
	}
}

// DeleteStreamServerZoneLabels deletes the Server Zone Labels
func (u *mockLabelUpdater) DeleteStreamServerZoneLabels(zoneNames []string) {
	for _, k := range zoneNames {
		delete(u.streamServerZoneLabels, k)
	}
}

// UpdateCacheZoneLabels updates the Cache Zone Labels
func (u *mockLabelUpdater) UpdateCacheZoneLabels(cacheZoneLabelValues map[string][]string) {
	for k, v := range cacheZoneLabelValues {
		u.cacheZoneLabels[k] = v
	}
}

// DeleteCacheZoneLabels deletes the Cache Zone Labels
func (u *mockLabelUpdater) DeleteCacheZoneLabels(cacheZoneNames []string) {
	for _, k := range cacheZoneNames {
		delete(u.cacheZoneLabels, k)
	}
}

// UpdateWorkerLabels updates the Worker Labels
func (u *mockLabelUpdater) UpdateWorkerLabels(workerValues map[string][]string) {
	for k, v := range workerValues {
		u.workerPIDVariableLabels[k] = v
	}
}

// DeleteWorkerLabels deletes the Worker Labels
func (u *mockLabelUpdater) DeleteWorkerLabels(workerNames []string) {
	for _, k := range workerNames {
		delete(u.workerPIDVariableLabels, k)
	}
}

type mockLatencyCollector struct {
	upstreamServerLabels        map[string][]string
	upstreamServerPeerLabels    map[string][]string
	upstreamServerPeersToDelete []string
}

func newMockLatencyCollector() *mockLatencyCollector {
	return &mockLatencyCollector{
		upstreamServerLabels:     make(map[string][]string),
		upstreamServerPeerLabels: make(map[string][]string),
	}
}

// DeleteMetrics deletes metrics for the given upstream server peers
func (u *mockLatencyCollector) DeleteMetrics(upstreamServerPeerNames []string) {
	u.upstreamServerPeersToDelete = upstreamServerPeerNames
}

// UpdateUpstreamServerLabels updates the Upstream Server Labels
func (u *mockLatencyCollector) UpdateUpstreamServerLabels(upstreamServerLabelValues map[string][]string) {
	for k, v := range upstreamServerLabelValues {
		u.upstreamServerLabels[k] = v
	}
}

// DeleteUpstreamServerLabels deletes the Upstream Server Labels
func (u *mockLatencyCollector) DeleteUpstreamServerLabels(upstreamNames []string) {
	for _, k := range upstreamNames {
		delete(u.upstreamServerLabels, k)
	}
}

// UpdateUpstreamServerPeerLabels updates the Upstream Server Peer Labels
func (u *mockLatencyCollector) UpdateUpstreamServerPeerLabels(upstreamServerPeerLabels map[string][]string) {
	for k, v := range upstreamServerPeerLabels {
		u.upstreamServerPeerLabels[k] = v
	}
}

// DeleteUpstreamServerPeerLabels deletes the Upstream Server Peer Labels
func (u *mockLatencyCollector) DeleteUpstreamServerPeerLabels(peers []string) {
	for _, k := range peers {
		delete(u.upstreamServerPeerLabels, k)
	}
}

// RecordLatency implements a fake RecordLatency method
func (u *mockLatencyCollector) RecordLatency(string) {}

// Register implements a fake Register method
func (u *mockLatencyCollector) Register(*prometheus.Registry) error { return nil }

func TestUpdateIngressMetricsLabels(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	cnf.isPlus = true
	cnf.labelUpdater = newFakeLabelUpdater()
	testLatencyCollector := newMockLatencyCollector()
	cnf.latencyCollector = testLatencyCollector

	ingEx := &IngressEx{
		Ingress: &networking.Ingress{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-ingress",
				Namespace: "default",
			},
			Spec: networking.IngressSpec{
				Rules: []networking.IngressRule{
					{
						Host: "example.com",
					},
				},
			},
		},
		PodsByIP: map[string]PodInfo{
			"10.0.0.1:80": {Name: "pod-1"},
			"10.0.0.2:80": {Name: "pod-2"},
		},
	}

	upstreams := []version1.Upstream{
		{
			Name: "upstream-1",
			UpstreamServers: []version1.UpstreamServer{
				{
					Address: "10.0.0.1:80",
				},
			},
			UpstreamLabels: version1.UpstreamLabels{
				Service:           "service-1",
				ResourceType:      "ingress",
				ResourceName:      ingEx.Ingress.Name,
				ResourceNamespace: ingEx.Ingress.Namespace,
			},
		},
		{
			Name: "upstream-2",
			UpstreamServers: []version1.UpstreamServer{
				{
					Address: "10.0.0.2:80",
				},
			},
			UpstreamLabels: version1.UpstreamLabels{
				Service:           "service-2",
				ResourceType:      "ingress",
				ResourceName:      ingEx.Ingress.Name,
				ResourceNamespace: ingEx.Ingress.Namespace,
			},
		},
	}
	upstreamServerLabels := map[string][]string{
		"upstream-1": {"service-1", "ingress", "test-ingress", "default"},
		"upstream-2": {"service-2", "ingress", "test-ingress", "default"},
	}
	upstreamServerPeerLabels := map[string][]string{
		"upstream-1/10.0.0.1:80": {"pod-1"},
		"upstream-2/10.0.0.2:80": {"pod-2"},
	}
	expectedLabelUpdater := &mockLabelUpdater{
		upstreamServerLabels: upstreamServerLabels,
		serverZoneLabels: map[string][]string{
			"example.com": {"ingress", "test-ingress", "default"},
		},
		upstreamServerPeerLabels:       upstreamServerPeerLabels,
		streamUpstreamServerPeerLabels: make(map[string][]string),
		streamUpstreamServerLabels:     make(map[string][]string),
		streamServerZoneLabels:         make(map[string][]string),
		cacheZoneLabels:                make(map[string][]string),
		workerPIDVariableLabels:        make(map[string][]string),
	}
	expectedLatencyCollector := &mockLatencyCollector{
		upstreamServerLabels:     upstreamServerLabels,
		upstreamServerPeerLabels: upstreamServerPeerLabels,
	}

	// add labels for a new Ingress resource
	cnf.updateIngressMetricsLabels(ingEx, upstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateIngressMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}
	if !reflect.DeepEqual(testLatencyCollector, expectedLatencyCollector) {
		t.Errorf("updateIngressMetricsLabels() updated latency collector labels to \n%+v but expected \n%+v", testLatencyCollector, expectedLatencyCollector)
	}

	updatedUpstreams := []version1.Upstream{
		{
			Name: "upstream-1",
			UpstreamServers: []version1.UpstreamServer{
				{
					Address: "10.0.0.1:80",
				},
			},
			UpstreamLabels: version1.UpstreamLabels{
				Service:           "service-1",
				ResourceType:      "ingress",
				ResourceName:      ingEx.Ingress.Name,
				ResourceNamespace: ingEx.Ingress.Namespace,
			},
		},
	}

	upstreamServerLabels = map[string][]string{
		"upstream-1": {"service-1", "ingress", "test-ingress", "default"},
	}

	upstreamServerPeerLabels = map[string][]string{
		"upstream-1/10.0.0.1:80": {"pod-1"},
	}

	expectedLabelUpdater = &mockLabelUpdater{
		upstreamServerLabels: upstreamServerLabels,
		serverZoneLabels: map[string][]string{
			"example.com": {"ingress", "test-ingress", "default"},
		},
		upstreamServerPeerLabels:       upstreamServerPeerLabels,
		streamUpstreamServerPeerLabels: make(map[string][]string),
		streamUpstreamServerLabels:     make(map[string][]string),
		streamServerZoneLabels:         make(map[string][]string),
		cacheZoneLabels:                make(map[string][]string),
		workerPIDVariableLabels:        make(map[string][]string),
	}
	expectedLatencyCollector = &mockLatencyCollector{
		upstreamServerLabels:        upstreamServerLabels,
		upstreamServerPeerLabels:    upstreamServerPeerLabels,
		upstreamServerPeersToDelete: []string{"upstream-2/10.0.0.2:80"},
	}

	// update labels for an updated Ingress with deleted upstream-2
	cnf.updateIngressMetricsLabels(ingEx, updatedUpstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateIngressMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}
	if !reflect.DeepEqual(testLatencyCollector, expectedLatencyCollector) {
		t.Errorf("updateIngressMetricsLabels() updated latency collector labels to \n%+v but expected \n%+v", testLatencyCollector, expectedLatencyCollector)
	}

	upstreamServerLabels = map[string][]string{}
	upstreamServerPeerLabels = map[string][]string{}

	expectedLabelUpdater = &mockLabelUpdater{
		upstreamServerLabels:           map[string][]string{},
		serverZoneLabels:               map[string][]string{},
		upstreamServerPeerLabels:       map[string][]string{},
		streamUpstreamServerPeerLabels: map[string][]string{},
		streamUpstreamServerLabels:     map[string][]string{},
		streamServerZoneLabels:         map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}
	expectedLatencyCollector = &mockLatencyCollector{
		upstreamServerLabels:        upstreamServerLabels,
		upstreamServerPeerLabels:    upstreamServerPeerLabels,
		upstreamServerPeersToDelete: []string{"upstream-1/10.0.0.1:80"},
	}

	// delete labels for a deleted Ingress
	cnf.deleteIngressMetricsLabels("default/test-ingress")
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("deleteIngressMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}
	if !reflect.DeepEqual(testLatencyCollector, expectedLatencyCollector) {
		t.Errorf("updateIngressMetricsLabels() updated latency collector labels to \n%+v but expected \n%+v", testLatencyCollector, expectedLatencyCollector)
	}
}

func TestUpdateIngressMetricsLabelsUsesEmptyHostTokenForServerZone(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.isPlus = true
	cnf.isPrometheusEnabled = true
	cnf.labelUpdater = newFakeLabelUpdater()
	testLatencyCollector := newMockLatencyCollector()
	cnf.latencyCollector = testLatencyCollector

	ingEx := createHostlessCafeIngressEx()

	// Empty-host ingresses render to zone "_", so storing labels under the empty string would miss the scrape path.
	cnf.updateIngressMetricsLabels(&ingEx, nil)

	got := cnf.labelUpdater.(*mockLabelUpdater).serverZoneLabels
	want := map[string][]string{
		emptyHostToken: {"ingress", ingEx.Ingress.Name, ingEx.Ingress.Namespace},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("updateIngressMetricsLabels() server zone labels mismatch (-want +got):\n%s", diff)
	}
	if _, exists := got[emptyHostName]; exists {
		t.Fatalf("updateIngressMetricsLabels() stored labels for empty host key")
	}
}

func TestDeleteEmptyHostIngressClearsServerZoneLabels(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)
	cnf.isPlus = true
	cnf.isPrometheusEnabled = true
	cnf.labelUpdater = newFakeLabelUpdater()
	testLatencyCollector := newMockLatencyCollector()
	cnf.latencyCollector = testLatencyCollector

	ingEx := createHostlessCafeIngressEx()
	if _, err := cnf.AddOrUpdateIngress(&ingEx); err != nil {
		t.Fatalf("AddOrUpdateIngress() returned error: %v", err)
	}

	err := cnf.DeleteIngress(generateNamespaceNameKey(&ingEx.Ingress.ObjectMeta), true)
	if err != nil {
		t.Fatalf("DeleteIngress() returned error: %v", err)
	}

	if len(cnf.labelUpdater.(*mockLabelUpdater).serverZoneLabels) != 0 {
		t.Fatalf("DeleteIngress() expected server zone labels to be cleared, got: %v", cnf.labelUpdater.(*mockLabelUpdater).serverZoneLabels)
	}
}

func TestUpdateVirtualServerMetricsLabels(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	cnf.isPlus = true
	cnf.labelUpdater = newFakeLabelUpdater()
	testLatencyCollector := newMockLatencyCollector()
	cnf.latencyCollector = testLatencyCollector

	vsEx := &VirtualServerEx{
		VirtualServer: &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-vs",
				Namespace: "default",
			},
			Spec: conf_v1.VirtualServerSpec{
				Host: "example.com",
			},
		},
		PodsByIP: map[string]PodInfo{
			"10.0.0.1:80": {Name: "pod-1"},
			"10.0.0.2:80": {Name: "pod-2"},
		},
	}

	upstreams := []version2.Upstream{
		{
			Name: "upstream-1",
			Servers: []version2.UpstreamServer{
				{
					Address: "10.0.0.1:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-1",
				ResourceType:      "virtualserver",
				ResourceName:      vsEx.VirtualServer.Name,
				ResourceNamespace: vsEx.VirtualServer.Namespace,
			},
		},
		{
			Name: "upstream-2",
			Servers: []version2.UpstreamServer{
				{
					Address: "10.0.0.2:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-2",
				ResourceType:      "virtualserver",
				ResourceName:      vsEx.VirtualServer.Name,
				ResourceNamespace: vsEx.VirtualServer.Namespace,
			},
		},
	}

	upstreamServerLabels := map[string][]string{
		"upstream-1": {"service-1", "virtualserver", "test-vs", "default"},
		"upstream-2": {"service-2", "virtualserver", "test-vs", "default"},
	}

	upstreamServerPeerLabels := map[string][]string{
		"upstream-1/10.0.0.1:80": {"pod-1"},
		"upstream-2/10.0.0.2:80": {"pod-2"},
	}

	expectedLabelUpdater := &mockLabelUpdater{
		upstreamServerLabels: upstreamServerLabels,
		serverZoneLabels: map[string][]string{
			"example.com": {"virtualserver", "test-vs", "default"},
		},
		upstreamServerPeerLabels:       upstreamServerPeerLabels,
		streamUpstreamServerPeerLabels: map[string][]string{},
		streamUpstreamServerLabels:     map[string][]string{},
		streamServerZoneLabels:         map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}

	expectedLatencyCollector := &mockLatencyCollector{
		upstreamServerLabels:     upstreamServerLabels,
		upstreamServerPeerLabels: upstreamServerPeerLabels,
	}

	// add labels for a new VirtualServer resource
	cnf.updateVirtualServerMetricsLabels(vsEx, upstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateVirtualServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}
	if !reflect.DeepEqual(testLatencyCollector, expectedLatencyCollector) {
		t.Errorf("updateVirtualServerMetricsLabels() updated latency collector's labels to \n%+v but expected \n%+v", testLatencyCollector, expectedLatencyCollector)
	}

	updatedUpstreams := []version2.Upstream{
		{
			Name: "upstream-1",
			Servers: []version2.UpstreamServer{
				{
					Address: "10.0.0.1:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-1",
				ResourceType:      "virtualserver",
				ResourceName:      vsEx.VirtualServer.Name,
				ResourceNamespace: vsEx.VirtualServer.Namespace,
			},
		},
	}

	upstreamServerLabels = map[string][]string{
		"upstream-1": {"service-1", "virtualserver", "test-vs", "default"},
	}
	upstreamServerPeerLabels = map[string][]string{
		"upstream-1/10.0.0.1:80": {"pod-1"},
	}

	expectedLabelUpdater = &mockLabelUpdater{
		upstreamServerLabels: upstreamServerLabels,
		serverZoneLabels: map[string][]string{
			"example.com": {"virtualserver", "test-vs", "default"},
		},
		upstreamServerPeerLabels:       upstreamServerPeerLabels,
		streamUpstreamServerPeerLabels: map[string][]string{},
		streamUpstreamServerLabels:     map[string][]string{},
		streamServerZoneLabels:         map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}

	expectedLatencyCollector = &mockLatencyCollector{
		upstreamServerLabels:        upstreamServerLabels,
		upstreamServerPeerLabels:    upstreamServerPeerLabels,
		upstreamServerPeersToDelete: []string{"upstream-2/10.0.0.2:80"},
	}

	// update labels for an updated VirtualServer with deleted upstream-2
	cnf.updateVirtualServerMetricsLabels(vsEx, updatedUpstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateVirtualServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}
	if !reflect.DeepEqual(testLatencyCollector, expectedLatencyCollector) {
		t.Errorf("updateVirtualServerMetricsLabels() updated latency collector's labels to \n%+v but expected \n%+v", testLatencyCollector, expectedLatencyCollector)
	}

	expectedLabelUpdater = &mockLabelUpdater{
		upstreamServerLabels:           map[string][]string{},
		serverZoneLabels:               map[string][]string{},
		upstreamServerPeerLabels:       map[string][]string{},
		streamUpstreamServerPeerLabels: map[string][]string{},
		streamUpstreamServerLabels:     map[string][]string{},
		streamServerZoneLabels:         map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}

	expectedLatencyCollector = &mockLatencyCollector{
		upstreamServerLabels:        map[string][]string{},
		upstreamServerPeerLabels:    map[string][]string{},
		upstreamServerPeersToDelete: []string{"upstream-1/10.0.0.1:80"},
	}

	// delete labels for a deleted VirtualServer
	cnf.deleteVirtualServerMetricsLabels("default/test-vs")
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("deleteVirtualServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}

	if !reflect.DeepEqual(testLatencyCollector, expectedLatencyCollector) {
		t.Errorf("updateVirtualServerMetricsLabels() updated latency collector's labels to \n%+v but expected \n%+v", testLatencyCollector, expectedLatencyCollector)
	}
}

func TestUpdateTransportServerMetricsLabels(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	cnf.isPlus = true
	cnf.labelUpdater = newFakeLabelUpdater()

	tsEx := &TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-transportserver",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "dns-tcp",
					Protocol: "TCP",
				},
			},
		},
		PodsByIP: map[string]string{
			"10.0.0.1:80": "pod-1",
			"10.0.0.2:80": "pod-2",
		},
	}

	streamUpstreams := []version2.StreamUpstream{
		{
			Name: "upstream-1",
			Servers: []version2.StreamUpstreamServer{
				{
					Address: "10.0.0.1:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-1",
				ResourceType:      "transportserver",
				ResourceName:      tsEx.TransportServer.Name,
				ResourceNamespace: tsEx.TransportServer.Namespace,
			},
		},
		{
			Name: "upstream-2",
			Servers: []version2.StreamUpstreamServer{
				{
					Address: "10.0.0.2:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-2",
				ResourceType:      "transportserver",
				ResourceName:      tsEx.TransportServer.Name,
				ResourceNamespace: tsEx.TransportServer.Namespace,
			},
		},
	}

	streamUpstreamServerLabels := map[string][]string{
		"upstream-1": {"service-1", "transportserver", "test-transportserver", "default"},
		"upstream-2": {"service-2", "transportserver", "test-transportserver", "default"},
	}

	streamUpstreamServerPeerLabels := map[string][]string{
		"upstream-1/10.0.0.1:80": {"pod-1"},
		"upstream-2/10.0.0.2:80": {"pod-2"},
	}

	expectedLabelUpdater := &mockLabelUpdater{
		streamUpstreamServerLabels: streamUpstreamServerLabels,
		streamServerZoneLabels: map[string][]string{
			"dns-tcp": {"transportserver", "test-transportserver", "default"},
		},
		streamUpstreamServerPeerLabels: streamUpstreamServerPeerLabels,
		upstreamServerPeerLabels:       make(map[string][]string),
		upstreamServerLabels:           make(map[string][]string),
		serverZoneLabels:               make(map[string][]string),
		cacheZoneLabels:                make(map[string][]string),
		workerPIDVariableLabels:        make(map[string][]string),
	}

	cnf.updateTransportServerMetricsLabels(tsEx, streamUpstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateTransportServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}

	updatedStreamUpstreams := []version2.StreamUpstream{
		{
			Name: "upstream-1",
			Servers: []version2.StreamUpstreamServer{
				{
					Address: "10.0.0.1:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-1",
				ResourceType:      "transportserver",
				ResourceName:      tsEx.TransportServer.Name,
				ResourceNamespace: tsEx.TransportServer.Namespace,
			},
		},
	}

	streamUpstreamServerLabels = map[string][]string{
		"upstream-1": {"service-1", "transportserver", "test-transportserver", "default"},
	}

	streamUpstreamServerPeerLabels = map[string][]string{
		"upstream-1/10.0.0.1:80": {"pod-1"},
	}

	expectedLabelUpdater = &mockLabelUpdater{
		streamUpstreamServerLabels: streamUpstreamServerLabels,
		streamServerZoneLabels: map[string][]string{
			"dns-tcp": {"transportserver", "test-transportserver", "default"},
		},
		streamUpstreamServerPeerLabels: streamUpstreamServerPeerLabels,
		upstreamServerPeerLabels:       map[string][]string{},
		upstreamServerLabels:           map[string][]string{},
		serverZoneLabels:               map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}

	cnf.updateTransportServerMetricsLabels(tsEx, updatedStreamUpstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateTransportServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}

	expectedLabelUpdater = &mockLabelUpdater{
		upstreamServerLabels:           map[string][]string{},
		serverZoneLabels:               map[string][]string{},
		upstreamServerPeerLabels:       map[string][]string{},
		streamUpstreamServerPeerLabels: map[string][]string{},
		streamUpstreamServerLabels:     map[string][]string{},
		streamServerZoneLabels:         map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}

	cnf.deleteTransportServerMetricsLabels("default/test-transportserver")
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("deleteTransportServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}

	tsExTLS := &TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-transportserver-tls",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tls-passthrough",
					Protocol: "TLS_PASSTHROUGH",
				},
				Host: "example.com",
			},
		},
		PodsByIP: map[string]string{
			"10.0.0.3:80": "pod-3",
		},
	}

	streamUpstreams = []version2.StreamUpstream{
		{
			Name: "upstream-3",
			Servers: []version2.StreamUpstreamServer{
				{
					Address: "10.0.0.3:80",
				},
			},
			UpstreamLabels: version2.UpstreamLabels{
				Service:           "service-3",
				ResourceType:      "transportserver",
				ResourceName:      tsExTLS.TransportServer.Name,
				ResourceNamespace: tsExTLS.TransportServer.Namespace,
			},
		},
	}

	streamUpstreamServerLabels = map[string][]string{
		"upstream-3": {"service-3", "transportserver", "test-transportserver-tls", "default"},
	}

	streamUpstreamServerPeerLabels = map[string][]string{
		"upstream-3/10.0.0.3:80": {"pod-3"},
	}

	expectedLabelUpdater = &mockLabelUpdater{
		streamUpstreamServerLabels: streamUpstreamServerLabels,
		streamServerZoneLabels: map[string][]string{
			"example.com": {"transportserver", "test-transportserver-tls", "default"},
		},
		streamUpstreamServerPeerLabels: streamUpstreamServerPeerLabels,
		upstreamServerPeerLabels:       make(map[string][]string),
		upstreamServerLabels:           make(map[string][]string),
		serverZoneLabels:               make(map[string][]string),
		cacheZoneLabels:                make(map[string][]string),
		workerPIDVariableLabels:        make(map[string][]string),
	}

	cnf.updateTransportServerMetricsLabels(tsExTLS, streamUpstreams)
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("updateTransportServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}

	expectedLabelUpdater = &mockLabelUpdater{
		upstreamServerLabels:           map[string][]string{},
		serverZoneLabels:               map[string][]string{},
		upstreamServerPeerLabels:       map[string][]string{},
		streamUpstreamServerPeerLabels: map[string][]string{},
		streamUpstreamServerLabels:     map[string][]string{},
		streamServerZoneLabels:         map[string][]string{},
		cacheZoneLabels:                map[string][]string{},
		workerPIDVariableLabels:        map[string][]string{},
	}

	cnf.deleteTransportServerMetricsLabels("default/test-transportserver-tls")
	if !reflect.DeepEqual(cnf.labelUpdater, expectedLabelUpdater) {
		t.Errorf("deleteTransportServerMetricsLabels() updated labels to \n%+v but expected \n%+v", cnf.labelUpdater, expectedLabelUpdater)
	}
}

func TestUpdateApResources(t *testing.T) {
	t.Parallel()
	conf := createTestConfigurator(t)

	appProtectPolicy := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"namespace": "test-ns",
				"name":      "test-name",
			},
		},
	}
	appProtectLogConf := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"namespace": "test-ns",
				"name":      "test-name",
			},
		},
	}
	policyApPol := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"namespace": "pol-ns",
				"name":      "pol-name",
			},
		},
	}
	policyLogConf := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"metadata": map[string]interface{}{
				"namespace": "pol-ns",
				"name":      "pol-log",
			},
		},
	}
	appProtectLogDst := "test-dst"

	tests := []struct {
		ingEx    *IngressEx
		expected *AppProtectResources
		msg      string
	}{
		{
			ingEx: &IngressEx{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
			},
			expected: &AppProtectResources{},
			msg:      "no app protect resources",
		},
		{
			ingEx: &IngressEx{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				AppProtectPolicy: appProtectPolicy,
			},
			expected: &AppProtectResources{
				AppProtectPolicy: "/etc/nginx/waf/nac-policies/test-ns_test-name",
			},
			msg: "app protect policy",
		},
		{
			ingEx: &IngressEx{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				AppProtectLogs: []AppProtectLog{
					{
						LogConf: appProtectLogConf,
						Dest:    appProtectLogDst,
					},
				},
			},
			expected: &AppProtectResources{
				AppProtectLogconfs: []string{"/etc/nginx/waf/nac-logconfs/test-ns_test-name test-dst"},
			},
			msg: "app protect log conf",
		},
		{
			ingEx: &IngressEx{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				ApPolRefs: map[string]*unstructured.Unstructured{
					"pol-ns/pol-name": policyApPol,
				},
				LogConfRefs: map[string]*unstructured.Unstructured{
					"pol-ns/pol-log": policyLogConf,
				},
			},
			expected: &AppProtectResources{},
			msg:      "policy-based app protect resources",
		},
		{
			ingEx: &IngressEx{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				AppProtectPolicy: appProtectPolicy,
				AppProtectLogs: []AppProtectLog{
					{
						LogConf: appProtectLogConf,
						Dest:    appProtectLogDst,
					},
				},
			},
			expected: &AppProtectResources{
				AppProtectPolicy:   "/etc/nginx/waf/nac-policies/test-ns_test-name",
				AppProtectLogconfs: []string{"/etc/nginx/waf/nac-logconfs/test-ns_test-name test-dst"},
			},
			msg: "app protect policy and log conf",
		},
	}

	for _, test := range tests {
		result := conf.updateApResources(test.ingEx)
		if !reflect.DeepEqual(result, test.expected) {
			t.Errorf("updateApResources() returned \n%v but expected\n%v for the case of %s", result, test.expected, test.msg)
		}
	}
}

func TestUpdateApResourcesForVs(t *testing.T) {
	t.Parallel()
	conf := createTestConfigurator(t)

	apPolRefs := map[string]*unstructured.Unstructured{
		"test-ns-1/test-name-1": {
			Object: map[string]interface{}{
				"metadata": map[string]interface{}{
					"namespace": "test-ns-1",
					"name":      "test-name-1",
				},
			},
		},
		"test-ns-2/test-name-2": {
			Object: map[string]interface{}{
				"metadata": map[string]interface{}{
					"namespace": "test-ns-2",
					"name":      "test-name-2",
				},
			},
		},
	}
	logConfRefs := map[string]*unstructured.Unstructured{
		"test-ns-1/test-name-1": {
			Object: map[string]interface{}{
				"metadata": map[string]interface{}{
					"namespace": "test-ns-1",
					"name":      "test-name-1",
				},
			},
		},
		"test-ns-2/test-name-2": {
			Object: map[string]interface{}{
				"metadata": map[string]interface{}{
					"namespace": "test-ns-2",
					"name":      "test-name-2",
				},
			},
		},
	}

	tests := []struct {
		vsEx     *VirtualServerEx
		expected *appProtectPolicyResources
		msg      string
	}{
		{
			vsEx: &VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
			},
			expected: &appProtectPolicyResources{
				Policies: map[string]string{},
				LogConfs: map[string]string{},
			},
			msg: "no app protect resources",
		},
		{
			vsEx: &VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				ApPolRefs: apPolRefs,
			},
			expected: &appProtectPolicyResources{
				Policies: map[string]string{
					"test-ns-1/test-name-1": "/etc/nginx/waf/nac-policies/test-ns-1_test-name-1",
					"test-ns-2/test-name-2": "/etc/nginx/waf/nac-policies/test-ns-2_test-name-2",
				},
				LogConfs: map[string]string{},
			},
			msg: "app protect policies",
		},
		{
			vsEx: &VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				LogConfRefs: logConfRefs,
			},
			expected: &appProtectPolicyResources{
				Policies: map[string]string{},
				LogConfs: map[string]string{
					"test-ns-1/test-name-1": "/etc/nginx/waf/nac-logconfs/test-ns-1_test-name-1",
					"test-ns-2/test-name-2": "/etc/nginx/waf/nac-logconfs/test-ns-2_test-name-2",
				},
			},
			msg: "app protect log confs",
		},
		{
			vsEx: &VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{},
				},
				ApPolRefs:   apPolRefs,
				LogConfRefs: logConfRefs,
			},
			expected: &appProtectPolicyResources{
				Policies: map[string]string{
					"test-ns-1/test-name-1": "/etc/nginx/waf/nac-policies/test-ns-1_test-name-1",
					"test-ns-2/test-name-2": "/etc/nginx/waf/nac-policies/test-ns-2_test-name-2",
				},
				LogConfs: map[string]string{
					"test-ns-1/test-name-1": "/etc/nginx/waf/nac-logconfs/test-ns-1_test-name-1",
					"test-ns-2/test-name-2": "/etc/nginx/waf/nac-logconfs/test-ns-2_test-name-2",
				},
			},
			msg: "app protect policies and log confs",
		},
	}

	for _, test := range tests {
		result := conf.updateApResourcesForVs(test.vsEx)
		if diff := cmp.Diff(test.expected, result); diff != "" {
			t.Errorf("updateApResourcesForVs() '%s' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestUpstreamsForHost_ReturnsNilForNoVirtualServers(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.virtualServers = map[string]*VirtualServerEx{
		"vs": invalidVirtualServerEx,
	}

	got := tcnf.UpstreamsForHost("tea.example.com")
	if got != nil {
		t.Errorf("want nil, got %+v", got)
	}
}

func TestUpstreamsForHost_VirtualServerRoutes(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.virtualServers = map[string]*VirtualServerEx{
		"vs": validVirtualServerExWithRouteUpstreams,
	}

	want := []string{
		"vs_default_cafe-vs_vsr_tea_tea-app_tea",
		"vs_default_cafe-vs_vsr_coffee_coffee-app_coffee",
	}
	got := tcnf.UpstreamsForHost("cafe.example.com")
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestUpstreamsForVirtualServerIncludesChallengeRoutes(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	vsEx := newACMETestVirtualServerEx([]*conf_v1.VirtualServerRoute{newACMETestChallengeRoute()})

	got := tcnf.upstreamsForVirtualServer(&vsEx)

	var found bool
	for _, name := range got {
		if name == acmeTestChallengeUpstream {
			found = true
		}
	}
	if !found {
		t.Errorf("want %q in upstreamsForVirtualServer result, got %v", acmeTestChallengeUpstream, got)
	}
}

func TestUpstreamsForHost_DoesNotReturnUpstreamsOnBogusHostname(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.virtualServers = map[string]*VirtualServerEx{
		"vs": validVirtualServerExWithUpstreams,
	}

	got := tcnf.UpstreamsForHost("bogus.host.org")
	if got != nil {
		t.Errorf("want nil, got %+v", got)
	}
}

func TestUpstreamsForHost_ReturnsUpstreamsNamesForValidHostname(t *testing.T) {
	t.Parallel()
	tcnf := createTestConfigurator(t)
	tcnf.virtualServers = map[string]*VirtualServerEx{
		"vs": validVirtualServerExWithUpstreams,
	}

	want := []string{"vs_default_test-vs_tea-app"}
	got := tcnf.UpstreamsForHost("tea.example.com")
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestStreamUpstreamsForName_DoesNotReturnUpstreamsForBogusName(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.transportServers = map[string]*TransportServerEx{
		"ts": validTransportServerExWithUpstreams,
	}

	got := tcnf.StreamUpstreamsForName("bogus-service-name")
	if got != nil {
		t.Errorf("want nil, got %+v", got)
	}
}

func TestStreamUpstreamsForName_ReturnsStreamUpstreamsNamesOnValidServiceName(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.transportServers = map[string]*TransportServerEx{
		"ts": validTransportServerExWithUpstreams,
	}

	want := []string{"ts_default_secure-app_secure-app"}
	got := tcnf.StreamUpstreamsForName("secure-app")
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestGetIngressAnnotations(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)

	ingress := &IngressEx{
		Ingress: &networking.Ingress{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-ingress",
				Namespace: "default",
				Annotations: map[string]string{
					"appprotect.f5.com/app-protect-enable": "False",
					"nginx.org/proxy-set-header":           "X-Forwarded-ABC",
					"nginx.org/ssl-redirect":               "True",
					"ingress.kubernetes.io/ssl-redirect":   "True",
				},
			},
		},
	}

	_, err := tcnf.AddOrUpdateIngress(ingress)
	if err != nil {
		t.Fatalf("AddOrUpdateIngress returned error: %v", err)
	}

	annotationList := tcnf.GetIngressAnnotations()

	expectedAnnotations := []string{
		"appprotect.f5.com/app-protect-enable",
		"nginx.org/proxy-set-header",
		"nginx.org/ssl-redirect",
		"ingress.kubernetes.io/ssl-redirect",
	}

	if len(annotationList) != len(expectedAnnotations) {
		t.Errorf("got %d annotations, want %d", len(annotationList), len(expectedAnnotations))
	}

	foundAnnotations := make(map[string]bool)
	for _, annotation := range annotationList {
		foundAnnotations[annotation] = true
	}

	for _, expected := range expectedAnnotations {
		if !foundAnnotations[expected] {
			t.Errorf("expected annotation %q not found", expected)
		}
	}
}

func TestGetInvalidIngressAnnotations(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)

	ingress := &IngressEx{
		Ingress: &networking.Ingress{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-ingress",
				Namespace: "default",
				Annotations: map[string]string{
					"kubectl.kubernetes.io/last-applied-configuration": "s",
					"alb.ingress.kubernetes.io/group.order":            "0",
					"alb.ingress.kubernetes.io/ip-address-type":        "ipv4",
					"alb.ingress.kubernetes.io/scheme":                 "internal",
				},
			},
		},
	}

	_, err := tcnf.AddOrUpdateIngress(ingress)
	if err != nil {
		t.Fatalf("AddOrUpdateIngress returned error: %v", err)
	}

	expectedAnnotations := []string{
		"alb.ingress.kubernetes.io/scheme",
		"alb.ingress.kubernetes.io/group.order",
		"alb.ingress.kubernetes.io/ip-address-type",
	}

	annotationList := tcnf.GetIngressAnnotations()

	foundAnnotations := make(map[string]bool)
	for _, annotation := range annotationList {
		foundAnnotations[annotation] = true
	}

	for _, expected := range expectedAnnotations {
		if foundAnnotations[expected] {
			t.Errorf("expected annotation %q not found", expected)
		}
	}
}

func TestGetMixedIngressAnnotations(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)

	ingress := &IngressEx{
		Ingress: &networking.Ingress{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-ingress",
				Namespace: "default",
				Annotations: map[string]string{
					"kubectl.kubernetes.io/last-applied-configuration": "s",
					"alb.ingress.kubernetes.io/group.order":            "0",
					"alb.ingress.kubernetes.io/ip-address-type":        "ipv4",
					"alb.ingress.kubernetes.io/scheme":                 "internal",
					"appprotect.f5.com/app-protect-enable":             "False",
					"nginx.org/proxy-set-header":                       "X-Forwarded-ABC",
					"nginx.org/ssl-redirect":                           "True",
					"ingress.kubernetes.io/ssl-redirect":               "True",
				},
			},
		},
	}

	_, err := tcnf.AddOrUpdateIngress(ingress)
	if err != nil {
		t.Fatalf("AddOrUpdateIngress returned error: %v", err)
	}

	expectedAnnotations := []string{
		"nginx.org/ssl-redirect",
		"ingress.kubernetes.io/ssl-redirect",
		"nginx.org/proxy-set-header",
		"appprotect.f5.com/app-protect-enable",
	}

	annotationList := tcnf.GetIngressAnnotations()

	foundAnnotations := make(map[string]bool)
	for _, annotation := range annotationList {
		foundAnnotations[annotation] = true
	}

	for _, expected := range expectedAnnotations {
		if !foundAnnotations[expected] {
			t.Errorf("expected annotation %q not found", expected)
		}
	}
}

func TestGetVitualServerCountsReportsNumberOfVSAndVSR(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.virtualServers = map[string]*VirtualServerEx{
		"vs": validVirtualServerExWithUpstreams,
	}

	gotVS, gotVSRoutes := tcnf.GetVirtualServerCounts()
	wantVS, wantVSRoutes := 1, 0

	if gotVS != wantVS {
		t.Errorf("GetVirtualServerCounts() = %d, %d, want %d, %d", gotVS, gotVSRoutes, wantVS, wantVSRoutes)
	}
	if gotVSRoutes != wantVSRoutes {
		t.Errorf("GetVirtualServerCounts() = %d, %d, want %d, %d", gotVS, gotVSRoutes, wantVS, wantVSRoutes)
	}
}

func TestGetVitualServerCountsNotExistingVS(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)
	tcnf.virtualServers = nil

	gotVS, gotVSRoutes := tcnf.GetVirtualServerCounts()
	wantVS, wantVSRoutes := 0, 0

	if gotVS != wantVS {
		t.Errorf("GetVirtualServerCounts() = %d, %d, want %d, %d", gotVS, gotVSRoutes, wantVS, wantVSRoutes)
	}
	if gotVSRoutes != wantVSRoutes {
		t.Errorf("GetVirtualServerCounts() = %d, %d, want %d, %d", gotVS, gotVSRoutes, wantVS, wantVSRoutes)
	}
}

func TestGetVirtualServerCountsSharedVSRCountedOnce(t *testing.T) {
	t.Parallel()

	tcnf := createTestConfigurator(t)

	// A hostless VirtualServerRoute referenced by two distinct VirtualServers
	// must be counted once in the VSR total, not twice.
	sharedVSR := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "coffee",
			Namespace: "default",
		},
	}
	tcnf.virtualServers = map[string]*VirtualServerEx{
		"default/cafe": {
			VirtualServer: &conf_v1.VirtualServer{
				ObjectMeta: meta_v1.ObjectMeta{Name: "cafe", Namespace: "default"},
				Spec:       conf_v1.VirtualServerSpec{Host: "cafe.example.com"},
			},
			VirtualServerRoutes: []*conf_v1.VirtualServerRoute{sharedVSR},
		},
		"default/cafe2": {
			VirtualServer: &conf_v1.VirtualServer{
				ObjectMeta: meta_v1.ObjectMeta{Name: "cafe2", Namespace: "default"},
				Spec:       conf_v1.VirtualServerSpec{Host: "cafe2.example.com"},
			},
			VirtualServerRoutes: []*conf_v1.VirtualServerRoute{sharedVSR},
		},
	}

	gotVS, gotVSRoutes := tcnf.GetVirtualServerCounts()
	wantVS, wantVSRoutes := 2, 1

	if gotVS != wantVS || gotVSRoutes != wantVSRoutes {
		t.Errorf("GetVirtualServerCounts() = %d, %d, want %d, %d", gotVS, gotVSRoutes, wantVS, wantVSRoutes)
	}
}

func TestAddOrUpdateTransportServer(t *testing.T) {
	t.Parallel()
	cnf := createTestConfigurator(t)

	warnings, err := cnf.AddOrUpdateTransportServer(new(createTransportServerExWithHostNoTLSPassthrough()))
	if err != nil {
		t.Errorf("AddOrUpdateTransportServer returned:  \n%v, but expected: \n%v", err, nil)
	}
	if len(warnings) != 0 {
		t.Errorf("AddOrUpdateTransportServer returned warnings: %v", warnings)
	}
}

var (
	invalidVirtualServerEx = &VirtualServerEx{
		VirtualServer: &conf_v1.VirtualServer{},
	}

	validVirtualServerExWithUpstreams = &VirtualServerEx{
		VirtualServer: &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "test-vs",
				Namespace: "default",
			},
			Spec: conf_v1.VirtualServerSpec{
				Host: "tea.example.com",
				Upstreams: []conf_v1.Upstream{
					{
						Name: "tea-app",
					},
				},
			},
		},
	}

	validVirtualServerExWithRouteUpstreams = &VirtualServerEx{
		VirtualServerRoutes: []*conf_v1.VirtualServerRoute{
			{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "tea-app",
					Namespace: "tea",
				},
				Spec: conf_v1.VirtualServerRouteSpec{
					Upstreams: []conf_v1.Upstream{
						{
							Name:    "tea",
							Service: "tea-svc",
						},
					},
				},
			},
			{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-app",
					Namespace: "coffee",
				},
				Spec: conf_v1.VirtualServerRouteSpec{
					Upstreams: []conf_v1.Upstream{
						{
							Name:    "coffee",
							Service: "coffee-svc",
						},
					},
				},
			},
		},
		VirtualServer: &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "cafe-vs",
				Namespace: "default",
			},
			Spec: conf_v1.VirtualServerSpec{
				Host: "cafe.example.com",
				Routes: []conf_v1.Route{
					{
						Route: "tea/tea",
					},
					{
						Route: "coffee/coffee",
					},
				},
			},
		},
	}
	validTransportServerExWithUpstreams = &TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "secure-app",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tls-passthrough",
					Protocol: "TLS_PASSTHROUGH",
				},
				Host: "example.com",
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:    "secure-app",
						Service: "secure-app",
						Port:    8443,
					},
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "secure-app",
				},
			},
		},
	}
)

func TestGenerateApDosAllowListFileContent(t *testing.T) {
	tests := []struct {
		name      string
		allowList []v1beta1.AllowListEntry
		want      []byte
		wantErr   bool
	}{
		{
			name:      "Empty allow list",
			allowList: []v1beta1.AllowListEntry{},
			want:      []byte(`{"policy":{"ip-address-lists":[{"ipAddresses":[],"blockRequests":"transparent"}]}}`),
			wantErr:   false,
		},
		{
			name: "Single valid IPv4 entry",
			allowList: []v1beta1.AllowListEntry{
				{IPWithMask: "192.168.1.1/32"},
			},
			want:    []byte(`{"policy":{"ip-address-lists":[{"ipAddresses":[{"ipAddress":"192.168.1.1/32"}],"blockRequests":"transparent"}]}}`),
			wantErr: false,
		},
		{
			name: "Single valid IPv6 entry",
			allowList: []v1beta1.AllowListEntry{
				{IPWithMask: "2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"},
			},
			want:    []byte(`{"policy":{"ip-address-lists":[{"ipAddresses":[{"ipAddress":"2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"}],"blockRequests":"transparent"}]}}`),
			wantErr: false,
		},
		{
			name: "Multiple valid entries",
			allowList: []v1beta1.AllowListEntry{
				{IPWithMask: "192.168.1.1/32"},
				{IPWithMask: "2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"},
			},
			want:    []byte(`{"policy":{"ip-address-lists":[{"ipAddresses":[{"ipAddress":"192.168.1.1/32"},{"ipAddress":"2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"}],"blockRequests":"transparent"}]}}`),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := generateApDosAllowListFileContent(tt.allowList)
			if (got == nil) != tt.wantErr {
				t.Errorf("generateApDosAllowListFileContent() error = %v, wantErr %v", got == nil, tt.wantErr)
				return
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
				var gotFormatted, wantFormatted interface{}
				if err := json.Unmarshal(got, &gotFormatted); err != nil {
					t.Errorf("Failed to unmarshal got: %v", err)
				}
				if err := json.Unmarshal(tt.want, &wantFormatted); err != nil {
					t.Errorf("Failed to unmarshal want: %v", err)
				}
				t.Errorf("generateApDosAllowListFileContent() = \n%#v, \nwant \n%#v", gotFormatted, wantFormatted)
			}
		})
	}
}

func createTransportServerExWithHostNoTLSPassthrough() TransportServerEx {
	return TransportServerEx{
		SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/echo-secret", secrets.RoleTLS): {
				Secret: &api_v1.Secret{},
				Path:   "secret.pem",
			},
		},
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "echo-app",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Host: "example.com",
				TLS: &conf_v1.TransportServerTLS{
					Secret: "echo-secret",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:    "echo-app",
						Service: "echo-app",
						Port:    7000,
					},
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "echo-app",
				},
			},
		},
	}
}

var (
	// customTestMainTemplate represents a custom Main template passed via ConfigMap
	customTestMainTemplate = `# TEST NEW MAIN TEMPLATE
{{- /*gotype: github.com/nginx/kubernetes-ingress/internal/configs/version1.MainConfig*/ -}}
worker_processes  {{.WorkerProcesses}};
{{- if .WorkerRlimitNofile}}
worker_rlimit_nofile {{.WorkerRlimitNofile}};{{end}}
{{- if .WorkerCPUAffinity}}
worker_cpu_affinity {{.WorkerCPUAffinity}};{{end}}
{{- if .WorkerShutdownTimeout}}
worker_shutdown_timeout {{.WorkerShutdownTimeout}};{{end}}

daemon off;

error_log  stderr {{.ErrorLogLevel}};
pid        /var/lib/nginx/nginx.pid;

{{- if .AppProtectLoadModule}}
load_module modules/ngx_http_app_protect_module.so;
{{- end}}
{{- if .AppProtectDosLoadModule}}
load_module modules/ngx_http_app_protect_dos_module.so;
{{- end}}
load_module modules/ngx_fips_check_module.so;
{{- if .MainSnippets}}
{{range $value := .MainSnippets}}
{{$value}}{{end}}
{{- end}}

load_module modules/ngx_http_js_module.so;

events {
    worker_connections  {{.WorkerConnections}};
}

http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    map_hash_max_size {{.MapHashMaxSize}};
    map_hash_bucket_size {{.MapHashBucketSize}};

    js_import /etc/nginx/njs/apikey_auth.js;
    js_set $apikey_auth_hash apikey_auth.hash;

    {{- if .HTTPSnippets}}
    {{range $value := .HTTPSnippets}}
    {{$value}}{{end}}
    {{- end}}

    {{if .LogFormat -}}
    log_format  main {{if .LogFormatEscaping}}escape={{ .LogFormatEscaping }} {{end}}
                     {{range $i, $value := .LogFormat -}}
                     {{with $value}}'{{if $i}} {{end}}{{$value}}'
                     {{end}}{{end}};
    {{- else -}}
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';
    {{- end}}

    map $upstream_trailer_grpc_status $grpc_status {
        default $upstream_trailer_grpc_status;
        '' $sent_http_grpc_status;
    }

    {{- if .DynamicSSLReloadEnabled }}
    map $nginx_version $secret_dir_path {
        default "{{ .StaticSSLPath }}";
    }
    {{- end }}

    {{- if .AppProtectDosLoadModule}}
    {{- if .AppProtectDosLogFormat}}
    log_format  log_dos {{if .AppProtectDosLogFormatEscaping}}escape={{ .AppProtectDosLogFormatEscaping }} {{end}}
                    {{range $i, $value := .AppProtectDosLogFormat -}}
                    {{with $value}}'{{if $i}} {{end}}{{$value}}'
                    {{end}}{{end}};
    {{- else }}
    log_format  log_dos ', vs_name_al=$app_protect_dos_vs_name, ip=$remote_addr, tls_fp=$app_protect_dos_tls_fp, '
                        'outcome=$app_protect_dos_outcome, reason=$app_protect_dos_outcome_reason, '
                        'ip_tls=$remote_addr:$app_protect_dos_tls_fp, ';

    {{- end}}
    {{- if .AppProtectDosArbFqdn}}
    app_protect_dos_arb_fqdn {{.AppProtectDosArbFqdn}};
    {{- end}}
    {{- end}}

    {{- if .AppProtectV5LoadModule}}
    app_protect_enforcer_address {{ .AppProtectV5EnforcerAddr }};
    {{- end}}

    access_log {{.AccessLog}};

    {{- if .LatencyMetrics}}
    log_format response_time '{"upstreamAddress":"$upstream_addr", "upstreamResponseTime":"$upstream_response_time", "proxyHost":"$proxy_host", "upstreamStatus": "$upstream_status", "upstreamCacheStatus":"$upstream_cache_status"}';
    access_log syslog:server=unix:/var/lib/nginx/nginx-syslog.sock,nohostname,tag=nginx response_time;
    {{- end}}

    {{- if .AppProtectLoadModule}}
    {{if .AppProtectFailureModeAction}}app_protect_failure_mode_action {{.AppProtectFailureModeAction}};{{end}}
    {{if .AppProtectCompressedRequestsAction}}app_protect_compressed_requests_action {{.AppProtectCompressedRequestsAction}};{{end}}
    {{if .AppProtectCookieSeed}}app_protect_cookie_seed {{.AppProtectCookieSeed}};{{end}}
    {{if .AppProtectCPUThresholds}}app_protect_cpu_thresholds {{.AppProtectCPUThresholds}};{{end}}
    {{if .AppProtectPhysicalMemoryThresholds}}app_protect_physical_memory_util_thresholds {{.AppProtectPhysicalMemoryThresholds}};{{end}}
    {{if .AppProtectReconnectPeriod}}app_protect_reconnect_period_seconds {{.AppProtectReconnectPeriod}};{{end}}
    include /etc/nginx/waf/nac-usersigs/index.conf;
    {{- end}}

    sendfile        on;
    #tcp_nopush     on;

    keepalive_timeout {{.KeepaliveTimeout}};
    keepalive_requests {{.KeepaliveRequests}};

    #gzip  on;

    server_names_hash_max_size {{.ServerNamesHashMaxSize}};
    {{if .ServerNamesHashBucketSize}}server_names_hash_bucket_size {{.ServerNamesHashBucketSize}};{{end}}

    variables_hash_bucket_size {{.VariablesHashBucketSize}};
    variables_hash_max_size {{.VariablesHashMaxSize}};

    map $request_uri $request_uri_no_args {
        "~^(?P<path>[^?]*)(\?.*)?$" $path;
    }

    map $http_upgrade $connection_upgrade {
        default upgrade;
        ''      close;
    }
    map $http_upgrade $vs_connection_header {
        default upgrade;
        ''      $default_connection_header;
    }
    {{- if .SSLProtocols}}
    ssl_protocols {{.SSLProtocols}};
    {{- end}}
    {{- if .SSLCiphers}}
    ssl_ciphers "{{.SSLCiphers}}";
    {{- end}}
    {{- if .SSLPreferServerCiphers}}
    ssl_prefer_server_ciphers on;
    {{- end}}
    {{- if .SSLDHParam}}
    ssl_dhparam {{.SSLDHParam}};
    {{- end}}

    {{- if .ResolverAddresses}}
    resolver {{range $resolver := .ResolverAddresses}}{{$resolver}}{{end}}{{if .ResolverValid}} valid={{.ResolverValid}}{{end}}{{if not .ResolverIPV6}} ipv6=off{{end}};
    {{- if .ResolverTimeout}}resolver_timeout {{.ResolverTimeout}};{{end}}
    {{- end}}

    {{- if .OIDC}}
    include oidc/oidc_common.conf;
    {{- end}}

    map $http_upgrade $default_connection_header {
        default "";
    }
    map $http_host $resource_type {
        default "";
    }
    map $http_host $resource_name {
        default "";
    }
    map $http_host $resource_namespace {
        default "";
    }
    map $http_host $service {
        default "";
    }

    {{- if .NginxStatus}}
    # NGINX Plus APIs
    server {
        listen {{.NginxStatusPort}};
        {{if not .DisableIPV6}}listen [::]:{{.NginxStatusPort}};{{end}}

        root /usr/share/nginx/html;

        access_log off;

        location  = /dashboard.html {
        }
        {{if .AppProtectDosLoadModule}}
        location = /dashboard-dos.html {
        }
        {{end}}
        {{range $value := .NginxStatusAllowCIDRs}}
        allow {{$value}};{{end}}

        deny all;
        location /api {
            {{if .AppProtectDosLoadModule}}
            app_protect_dos_api on;
            {{end}}
            api write=off;
        }
    }
    {{- end}}

    # NGINX Plus API over unix socket
    server {
        listen unix:/var/lib/nginx/nginx-plus-api.sock;
        access_log off;

        # $config_version_mismatch is defined in /etc/nginx/config-version.conf
        location /configVersionCheck {
            if ($config_version_mismatch) {
                return 503;
            }
            return 200;
        }

        location /api {
            api write=on;
        }
    }

    include /etc/nginx/config-version.conf;
    include /etc/nginx/conf.d/*.conf;

    server {
        listen unix:/var/lib/nginx/nginx-418-server.sock;
        access_log off;

        return 418;
    }
}

stream {
    {{if .StreamLogFormat -}}
    log_format  stream-main {{if .StreamLogFormatEscaping}}escape={{ .StreamLogFormatEscaping }} {{end}}
                            {{range $i, $value := .StreamLogFormat -}}
                            {{with $value}}'{{if $i}} {{end}}{{$value}}'
                            {{end}}{{end}};
    {{- else -}}
    log_format  stream-main  '$remote_addr [$time_local] '
                      '$protocol $status $bytes_sent $bytes_received '
                      '$session_time "$ssl_preread_server_name"';
    {{- end}}

    access_log  /dev/stdout  stream-main;

    {{- range $value := .StreamSnippets}}
    {{$value}}{{end}}

    {{- if .ResolverAddresses}}
    resolver {{range $resolver := .ResolverAddresses}}{{$resolver}}{{end}}{{if .ResolverValid}} valid={{.ResolverValid}}{{end}}{{if not .ResolverIPV6}} ipv6=off{{end}};
    {{if .ResolverTimeout}}resolver_timeout {{.ResolverTimeout}};{{end}}
    {{- end}}

    map_hash_max_size {{.MapHashMaxSize}};
    {{if .MapHashBucketSize}}map_hash_bucket_size {{.MapHashBucketSize}};{{end}}

    {{- if .DynamicSSLReloadEnabled }}
    map $nginx_version $secret_dir_path {
        default "{{ .StaticSSLPath }}";
    }
    {{- end }}

    {{- if .TLSPassthrough}}
    map $ssl_preread_server_name $dest_internal_passthrough  {
        default unix:/var/lib/nginx/passthrough-https.sock;
        include /etc/nginx/tls-passthrough-hosts.conf;
    }

    server {
        listen {{.TLSPassthroughPort}}{{if .ProxyProtocol}} proxy_protocol{{end}};
        {{if not .DisableIPV6}}listen [::]:{{.TLSPassthroughPort}}{{if .ProxyProtocol}} proxy_protocol{{end}};{{end}}

        {{if .ProxyProtocol}}
        {{range $setRealIPFrom := .SetRealIPFrom}}
        set_real_ip_from {{$setRealIPFrom}};{{end}}
        {{end}}

        ssl_preread on;

        proxy_protocol on;
        proxy_pass $dest_internal_passthrough;
    }
    {{end}}

    include /etc/nginx/stream-conf.d/*.conf;
}

{{- if (.NginxVersion.PlusGreaterThanOrEqualTo "nginx-plus-r31") }}
mgmt {
    usage_report interval=0s;
}
{{- end}}
`

	// customTestIngressTemplate represents a custom Ingress template passed via ConfigMap
	customTestIngressTemplate = `# TEST NEW CUSTOM INGRESS TEMPLATE
{{- /*gotype: github.com/nginx/kubernetes-ingress/internal/configs/version1.IngressNginxConfig*/ -}}
# configuration for {{.Ingress.Namespace}}/{{.Ingress.Name}}
{{- range $upstream := .Upstreams}}
upstream {{$upstream.Name}} {
	{{- if ne $upstream.UpstreamZoneSize "0"}}zone {{$upstream.Name}} {{$upstream.UpstreamZoneSize}};{{end}}
	{{- if $upstream.LBMethod }}
	{{$upstream.LBMethod}};
	{{- end}}
	{{- range $server := $upstream.UpstreamServers}}
	server {{$server.Address}} max_fails={{$server.MaxFails}} fail_timeout={{$server.FailTimeout}} max_conns={{$server.MaxConns}};{{end}}
	{{- if $upstream.Keepalive}}keepalive {{$upstream.Keepalive}};{{end}}
}
{{end -}}

{{range $limitReqZone := .LimitReqZones}}
limit_req_zone {{ $limitReqZone.Key }} zone={{ $limitReqZone.Name }}:{{$limitReqZone.Size}} rate={{$limitReqZone.Rate}};
{{end}}

{{range $server := .Servers}}
server {
	{{- if not $server.GRPCOnly}}
	{{- range $port := $server.Ports}}
	listen {{$port}}{{if $server.ProxyProtocol}} proxy_protocol{{end}};
	{{- if not $server.DisableIPV6}}listen [::]:{{$port}}{{if $server.ProxyProtocol}} proxy_protocol{{end}};{{end}}
	{{- end}}

	{{- if $server.SSL}}
	{{- if $server.TLSPassthrough}}
	listen unix:/var/lib/nginx/passthrough-https.sock ssl proxy_protocol;
	set_real_ip_from unix:;
	real_ip_header proxy_protocol;
	{{- else}}
	{{- range $port := $server.SSLPorts}}
	listen {{$port}} ssl{{if $server.ProxyProtocol}} proxy_protocol{{end}};
	{{- if not $server.DisableIPV6}}listen [::]:{{$port}} ssl{{if $server.ProxyProtocol}} proxy_protocol{{end}};{{end}}
	{{- end}}
	{{- end}}
	{{- if $server.HTTP2}}
	http2 on;
	{{- end}}
	{{- if $server.SSLRejectHandshake}}
	ssl_reject_handshake on;
	{{- else}}
	ssl_certificate {{ makeSecretPath $server.SSLCertificate $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
	ssl_certificate_key {{ makeSecretPath $server.SSLCertificateKey $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
	{{- end}}
	{{- end}}
	{{- end}}

	{{- range $setRealIPFrom := $server.SetRealIPFrom}}
	set_real_ip_from {{$setRealIPFrom}};{{end}}
	{{- if $server.RealIPHeader}}real_ip_header {{$server.RealIPHeader}};{{end}}
	{{- if $server.RealIPRecursive}}real_ip_recursive on;{{end}}

	server_tokens {{$server.ServerTokens}};

	server_name {{$server.Name}};

	set $resource_type "ingress";
	set $resource_name "{{$.Ingress.Name}}";
	set $resource_namespace "{{$.Ingress.Namespace}}";

	{{- range $proxyHideHeader := $server.ProxyHideHeaders}}
	proxy_hide_header {{$proxyHideHeader}};{{end}}
	{{- range $proxyPassHeader := $server.ProxyPassHeaders}}
	proxy_pass_header {{$proxyPassHeader}};{{end}}

	{{- if and $server.HSTS (or $server.SSL $server.HSTSBehindProxy)}}
	set $hsts_header_val "";
	proxy_hide_header Strict-Transport-Security;
	{{- if $server.HSTSBehindProxy}}
	if ($http_x_forwarded_proto = 'https') {
	{{- else}}
	if ($https = on) {
	{{- end}}
		set $hsts_header_val "max-age={{$server.HSTSMaxAge}}; {{if $server.HSTSIncludeSubdomains}}includeSubDomains; {{end}}preload";
	}

	add_header Strict-Transport-Security "$hsts_header_val" always;
	{{- end}}

	{{- if $server.SSL}}
	{{- if not $server.GRPCOnly}}
	{{- if $server.SSLRedirect}}
	if ($scheme = http) {
		return 301 https://$host:{{index $server.SSLPorts 0}}$request_uri;
	}
	{{- end}}
	{{- end}}
	{{- end}}

	{{- if $server.RedirectToHTTPS}}
	if ($http_x_forwarded_proto = 'http') {
		return 301 https://$host$request_uri;
	}
	{{- end}}

	{{- with $server.BasicAuth }}
	auth_basic {{ printf "%q" .Realm }};
	auth_basic_user_file {{ .Secret }};
	{{- end }}

	{{- if $server.ServerSnippets}}
	{{- range $value := $server.ServerSnippets}}
	{{$value}}{{end}}
	{{- end}}

	{{- range $location := $server.Locations}}
	location {{  makeLocationPath $location $.Ingress.Annotations | printf }} {
		set $service "{{$location.ServiceName}}";
		{{- with $location.MinionIngress}}
		# location for minion {{$location.MinionIngress.Namespace}}/{{$location.MinionIngress.Name}}
		set $resource_name "{{$location.MinionIngress.Name}}";
		set $resource_namespace "{{$location.MinionIngress.Namespace}}";
		{{- end}}
		{{- if $location.GRPC}}
		{{- if not $server.GRPCOnly}}
		error_page 400 @grpcerror400;
		error_page 401 @grpcerror401;
		error_page 403 @grpcerror403;
		error_page 404 @grpcerror404;
		error_page 405 @grpcerror405;
		error_page 408 @grpcerror408;
		error_page 414 @grpcerror414;
		error_page 426 @grpcerror426;
		error_page 500 @grpcerror500;
		error_page 501 @grpcerror501;
		error_page 502 @grpcerror502;
		error_page 503 @grpcerror503;
		error_page 504 @grpcerror504;
		{{- end}}

		{{- if $location.LocationSnippets}}
		{{- range $value := $location.LocationSnippets}}
		{{$value}}{{end}}
		{{- end}}

		{{- with $location.BasicAuth }}
		auth_basic {{ printf "%q" .Realm }};
		auth_basic_user_file {{ .Secret }};
		{{- end }}

		grpc_connect_timeout {{$location.ProxyConnectTimeout}};
		grpc_read_timeout {{$location.ProxyReadTimeout}};
		grpc_send_timeout {{$location.ProxySendTimeout}};
		grpc_set_header Host $host;
		grpc_set_header X-Real-IP $remote_addr;
		grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
		grpc_set_header X-Forwarded-Host $host;
		grpc_set_header X-Forwarded-Port $server_port;
		grpc_set_header X-Forwarded-Proto {{if $server.RedirectToHTTPS}}https{{else}}$scheme{{end}};

		{{- if $location.ProxyBufferSize}}
		grpc_buffer_size {{$location.ProxyBufferSize}};
		{{- end}}
		{{- if $location.SSL}}
		grpc_pass grpcs://{{$location.Upstream.Name}}{{$location.Rewrite}};
		{{- else}}
		grpc_pass grpc://{{$location.Upstream.Name}}{{$location.Rewrite}};
		{{- end}}
		{{- else}}
		{{- if $location.ProxyHTTPVersion}}
		proxy_http_version {{$location.ProxyHTTPVersion}};
		{{- end}}
		{{- if eq $location.ProxyHTTPVersion "1.0"}}
		proxy_set_header Connection close;
		{{- else if ne $location.ProxyHTTPVersion "2"}}
		{{- if $location.Websocket}}
		proxy_set_header Upgrade $http_upgrade;
		proxy_set_header Connection $connection_upgrade;
		{{- else}}
		{{- if $location.Upstream.Keepalive}}
		proxy_set_header Connection "";{{end}}
		{{- end}}
		{{- end}}
		{{- if $location.LocationSnippets}}
		{{range $value := $location.LocationSnippets}}
		{{$value}}{{end}}
		{{- end}}
		{{- with $location.BasicAuth }}
		auth_basic {{ printf "%q" .Realm }};
		auth_basic_user_file {{ .Secret }};
		{{- end }}
		proxy_connect_timeout {{$location.ProxyConnectTimeout}};
		proxy_read_timeout {{$location.ProxyReadTimeout}};
		proxy_send_timeout {{$location.ProxySendTimeout}};
		client_max_body_size {{$location.ClientMaxBodySize}};
		{{- range $header := $location.ProxySetHeaders}}
		proxy_set_header {{ $header.Name }} {{ printf "%q" $header.Value }};
		{{- end}}
		proxy_set_header Host $host;
		proxy_set_header X-Real-IP $remote_addr;
		proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
		proxy_set_header X-Forwarded-Host $host;
		proxy_set_header X-Forwarded-Port $server_port;
		proxy_set_header X-Forwarded-Proto {{if $server.RedirectToHTTPS}}https{{else}}$scheme{{end}};
		proxy_buffering {{if $location.ProxyBuffering}}on{{else}}off{{end}};

		{{- if $location.ProxyBuffers}}
		proxy_buffers {{$location.ProxyBuffers}};
		{{- end}}
		{{- if $location.ProxyBufferSize}}
		proxy_buffer_size {{$location.ProxyBufferSize}};
		{{- end}}
		{{- if $location.ProxyMaxTempFileSize}}
		proxy_max_temp_file_size {{$location.ProxyMaxTempFileSize}};
		{{- end}}
		{{- if $location.SSL}}
		proxy_pass https://{{$location.Upstream.Name}}{{$location.Rewrite}};
		{{- else}}
		proxy_pass http://{{$location.Upstream.Name}}{{$location.Rewrite}};
		{{- end}}
		{{- end}}

		{{with $location.LimitReq}}
		limit_req zone={{ $location.LimitReq.Zone }} {{if $location.LimitReq.Burst}}burst={{$location.LimitReq.Burst}}{{end}} {{if $location.LimitReq.NoDelay}}nodelay{{else if $location.LimitReq.Delay}}delay={{$location.LimitReq.Delay}}{{end}};
		{{if $location.LimitReq.DryRun}}limit_req_dry_run on;{{end}}
		{{if $location.LimitReq.LogLevel}}limit_req_log_level {{$location.LimitReq.LogLevel}};{{end}}
		{{if $location.LimitReq.RejectCode}}limit_req_status {{$location.LimitReq.RejectCode}};{{end}}
		{{end}}
	}
	{{end -}}
	{{- if $server.GRPCOnly}}
	error_page 400 @grpcerror400;
	error_page 401 @grpcerror401;
	error_page 403 @grpcerror403;
	error_page 404 @grpcerror404;
	error_page 405 @grpcerror405;
	error_page 408 @grpcerror408;
	error_page 414 @grpcerror414;
	error_page 426 @grpcerror426;
	error_page 500 @grpcerror500;
	error_page 501 @grpcerror501;
	error_page 502 @grpcerror502;
	error_page 503 @grpcerror503;
	error_page 504 @grpcerror504;
	{{- end}}
	{{- if $server.HTTP2}}
	location @grpcerror400 { default_type application/grpc; return 400 "\n"; }
	location @grpcerror401 { default_type application/grpc; return 401 "\n"; }
	location @grpcerror403 { default_type application/grpc; return 403 "\n"; }
	location @grpcerror404 { default_type application/grpc; return 404 "\n"; }
	location @grpcerror405 { default_type application/grpc; return 405 "\n"; }
	location @grpcerror408 { default_type application/grpc; return 408 "\n"; }
	location @grpcerror414 { default_type application/grpc; return 414 "\n"; }
	location @grpcerror426 { default_type application/grpc; return 426 "\n"; }
	location @grpcerror500 { default_type application/grpc; return 500 "\n"; }
	location @grpcerror501 { default_type application/grpc; return 501 "\n"; }
	location @grpcerror502 { default_type application/grpc; return 502 "\n"; }
	location @grpcerror503 { default_type application/grpc; return 503 "\n"; }
	location @grpcerror504 { default_type application/grpc; return 504 "\n"; }
	{{- end}}
}{{end}}
`

	// customTestVStemplate represents the custom VirtualServer template passed via ConfigMap
	customTestVStemplate = `# TEST CUSTOM VIRTUALSERVER TEMPLATE
{{- /*gotype: github.com/nginx/kubernetes-ingress/internal/configs/version2.VirtualServerConfig*/ -}}
{{ range $u := .Upstreams }}
upstream {{ $u.Name }} {
    zone {{ $u.Name }} {{ if ne $u.UpstreamZoneSize "0" }}{{ $u.UpstreamZoneSize }}{{ else }}512k{{ end }};
    {{- if $u.LBMethod }}
    {{ $u.LBMethod }};
    {{- end }}

    {{- range $s := $u.Servers }}
    server {{ $s.Address }} max_fails={{ $u.MaxFails }} fail_timeout={{ $u.FailTimeout }}{{ if $u.SlowStart }} slow_start={{ $u.SlowStart }}{{ end }} max_conns={{ $u.MaxConns }}{{ if $u.Resolve }} resolve{{ end }};
    {{- end }}

    {{- range $b := $u.BackupServers }}
    server {{ $b.Address }} backup resolve;
    {{- end }}

    {{- if $u.Keepalive }}
    keepalive {{ $u.Keepalive }};
    {{- end }}

    {{- if $u.Queue }}
    queue {{ $u.Queue.Size }} timeout={{ $u.Queue.Timeout }};
    {{- end }}

    {{- with $u.SessionCookie }}
        {{- if .Enable }}
    sticky cookie {{ .Name }}{{ if .Expires }} expires={{ .Expires }}{{ end }}{{ if .Domain }} domain={{ .Domain }}{{ end }}{{ if .HTTPOnly }} httponly{{ end }}{{ if .SameSite}} samesite={{.SameSite | toLower }}{{ end }}{{ if .Secure }} secure{{ end }}{{ if .Path }} path={{ .Path }}{{ end }};
        {{- end }}
    {{- end }}

    {{- if $u.NTLM }}
	ntlm;
	{{- end }}
}
{{ end }}

{{- range $kvz := .KeyValZones }}
keyval_zone zone={{ $kvz.Name }}:{{ $kvz.Size}} state={{ $kvz.State }};
{{- end }}

{{- range $kv := .KeyVals }}
keyval {{ $kv.Key}} {{ $kv.Variable}} zone={{ $kv.ZoneName }};
{{- end }}

{{- range $sc := .SplitClients }}
split_clients {{ $sc.Source }} {{ $sc.Variable }} {
    {{- range $d := $sc.Distributions }}
    {{ $d.Weight }} {{ $d.Value }};
    {{- end }}
}
{{- end }}

{{- range $m := .Maps }}
map {{ $m.Source }} {{ $m.Variable }} {
    {{- range $p := $m.Parameters }}
    {{ $p.Value }} {{ $p.Result }};
    {{- end }}
}
{{- end }}

{{- range $snippet := .HTTPSnippets }}
{{ $snippet }}
{{- end }}

{{- range $z := .LimitReqZones }}
limit_req_zone {{ $z.Key }} zone={{ $z.ZoneName }}:{{ $z.ZoneSize }} rate={{ $z.Rate }};
{{- end }}

{{- range $m := .StatusMatches }}
match {{ $m.Name }} {
    status {{ $m.Code }};
}
{{- end }}

{{- $s := .Server }}

{{- with $s.JWKSAuthEnabled }}
proxy_cache_path /var/cache/nginx/jwks_uri_{{$s.VSName}} levels=1 keys_zone=jwks_uri_{{$s.VSName}}:1m max_size=10m;
{{- end }}

server {
    {{- if $s.Gunzip }}
	gunzip on;
	{{- end }}
    {{ makeHTTPListener $s | printf }}

    server_name {{ $s.ServerName }};
    status_zone {{ $s.StatusZone }};
    set $resource_type "virtualserver";
    set $resource_name "{{$s.VSName}}";
    set $resource_namespace "{{$s.VSNamespace}}";

    {{- with $oidc := $s.OIDC }}
    include oidc/oidc.conf;

    set $oidc_pkce_enable 0;
    set $oidc_logout_redirect "{{ $oidc.PostLogoutRedirectURI }}";
    set $oidc_hmac_key "{{ $s.VSName }}";
    set $zone_sync_leeway {{ $oidc.ZoneSyncLeeway }};

    set $oidc_authz_endpoint "{{ $oidc.AuthEndpoint }}";
    set $oidc_authz_extra_args "{{ $oidc.AuthExtraArgs }}";
    set $oidc_token_endpoint "{{ $oidc.TokenEndpoint }}";
    set $oidc_end_session_endpoint "{{ $oidc.EndSessionEndpoint }}";
    set $oidc_jwt_keyfile "{{ $oidc.JwksURI }}";
    set $oidc_scopes "{{ $oidc.Scope }}";
    set $oidc_client "{{ $oidc.ClientID }}";
    set $oidc_client_secret "{{ $oidc.ClientSecret }}";
    set $redir_location "{{ $oidc.RedirectURI }}";
    {{- end }}

    {{- with $ssl := $s.SSL }}
        {{- if $s.TLSPassthrough }}
    listen unix:/var/lib/nginx/passthrough-https.sock proxy_protocol;
    set_real_ip_from unix:;
    real_ip_header proxy_protocol;
        {{- else }}
    {{ makeHTTPSListener $s | printf }}
        {{- end }}
    {{- end }}
    {{- if $s.HTTP2 }}
    http2 on;
    {{- end }}
    {{- with $ssl := $s.SSL }}

        {{- if $ssl.RejectHandshake }}
    ssl_reject_handshake on;
       {{- else }}
    ssl_certificate {{ makeSecretPath $ssl.Certificate $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
    ssl_certificate_key {{ makeSecretPath $ssl.CertificateKey $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
        {{- end }}
    {{- end }}

    {{- with $s.IngressMTLS }}
    ssl_client_certificate {{ .ClientCert }};
    {{- if .ClientCrl }}
    ssl_crl {{ .ClientCrl }};
    {{- end }}
    ssl_verify_client {{ .VerifyClient }};
    ssl_verify_depth {{ .VerifyDepth }};
    {{- end }}

    {{- with $s.TLSRedirect }}
    if ({{ .BasedOn }} = 'http') {
        return {{ .Code }} https://$host$request_uri;
    }
    {{- end }}

    server_tokens "{{ $s.ServerTokens }}";

    {{- range $setRealIPFrom := $s.SetRealIPFrom }}
    set_real_ip_from {{ $setRealIPFrom }};
    {{- end }}
    {{- if $s.RealIPHeader }}
    real_ip_header {{ $s.RealIPHeader }};
    {{- end }}
    {{- if $s.RealIPRecursive }}
    real_ip_recursive on;
    {{- end }}

    {{- with $s.PoliciesErrorReturn }}
    return {{ .Code }};
    {{- end }}

    {{- range $allow := $s.Allow }}
    allow {{ $allow }};
    {{- end }}
    {{- if gt (len $s.Allow) 0 }}
    deny all;
    {{- end }}

    {{- range $deny := $s.Deny }}
    deny {{ $deny }};
    {{- end }}
    {{- if gt (len $s.Deny) 0 }}
    allow all;
    {{- end }}

    {{- if $s.LimitReqOptions.DryRun }}
    limit_req_dry_run on;
    {{- end }}

    {{- with $level := $s.LimitReqOptions.LogLevel }}
    limit_req_log_level {{ $level }};
    {{- end }}

    {{- with $code := $s.LimitReqOptions.RejectCode }}
    limit_req_status {{ $code }};
    {{- end }}

    {{- range $rl := $s.LimitReqs }}
    limit_req zone={{ $rl.ZoneName }}{{ if $rl.Burst }} burst={{ $rl.Burst }}{{ end }}
        {{ if $rl.Delay }} delay={{ $rl.Delay }}{{ end }}{{ if $rl.NoDelay }} nodelay{{ end }};
    {{- end }}

    {{- with $s.JWTAuth }}
    auth_jwt "{{ .Realm }}"{{ if .Token }} token={{ .Token }}{{ end }};
    {{ if .Secret}}auth_jwt_key_file {{ .Secret }};{{ end }}
    {{- if .JwksURI.JwksHost }}
    {{ if .KeyCache }}auth_jwt_key_cache {{ .KeyCache }};{{ end }}
    auth_jwt_key_request /_jwks_uri_server_{{ .Key }};
    {{- end }}
    {{- end }}

    {{- range $index, $element := $s.JWTAuthList }}
    location = /_jwks_uri_server_{{ .Key }} {
        internal;
        proxy_method GET;
        proxy_set_header Content-Length "";
        {{- if .KeyCache }}
        proxy_cache jwks_uri_{{ $s.VSName }};
        proxy_cache_valid 200 12h;
        {{- end }}
        {{- with .JwksURI }}
        proxy_set_header Host {{ .JwksHost }};
        set $idp_backend {{ .JwksHost }};
        proxy_pass {{ .JwksScheme}}://$idp_backend{{ if .JwksPort }}:{{ .JwksPort }}{{ end }}{{ .JwksPath }};
        {{- end }}
    }
    {{- end }}

    {{- if $s.APIKeyEnabled}}
    location = /_validate_apikey_njs {
            internal;
            js_content apikey_auth.validate;
    }
    {{- end }}

    {{- with $s.BasicAuth }}
    auth_basic {{ printf "%q" .Realm }};
    auth_basic_user_file {{ .Secret }};
    {{- end }}

    {{- with $s.EgressMTLS }}
        {{- if .Certificate }}
    proxy_ssl_certificate {{ makeSecretPath .Certificate $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
    proxy_ssl_certificate_key {{ makeSecretPath .CertificateKey $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
        {{- end }}
        {{- if .TrustedCert }}
    proxy_ssl_trusted_certificate {{ .TrustedCert }};
        {{- end }}

    proxy_ssl_verify {{ if .VerifyServer }}on{{else}}off{{end}};
    proxy_ssl_verify_depth {{ .VerifyDepth }};
    proxy_ssl_protocols {{ .Protocols }};
    proxy_ssl_ciphers {{ .Ciphers }};
    proxy_ssl_session_reuse {{ if .SessionReuse }}on{{else}}off{{end}};
    proxy_ssl_server_name {{ if .ServerName }}on{{else}}off{{end}};
    proxy_ssl_name {{ .SSLName }};
    {{- end }}

    {{- with $s.APIKey}}
    js_var $header_query_value {{ makeHeaderQueryValue $s.APIKey | printf }};
    js_var $apikey_auth_local_map "{{ .MapName}}";
    js_var $apikey_auth_token $apikey_auth_hash;
    auth_request /_validate_apikey_njs;
    {{- end }}

    {{- with $s.WAF }}
    app_protect_enable {{ .Enable }};
        {{ if .ApPolicy }}
    app_protect_policy_file {{ .ApPolicy }};
        {{ end }}

        {{ if .ApBundle }}
    app_protect_policy_file {{ .ApBundle }};
        {{ end }}

        {{ if .ApSecurityLogEnable }}
    app_protect_security_log_enable on;
        {{ range $logconf := .ApLogConf }}
    app_protect_security_log {{ $logconf }};
        {{ end }}
        {{ end }}
    {{ end }}

    {{- with $s.Dos }}
    app_protect_dos_enable {{ .Enable }};
        {{- if .Name }}
    app_protect_dos_name "{{ .Name }}";
        {{- end }}

        {{- if .AllowListPath }}
    app_protect_dos_access_file "{{ .AllowListPath }}";
        {{- end }}

        {{- if .ApDosPolicy }}
    app_protect_dos_policy_file {{ .ApDosPolicy }};
        {{- end }}

        {{- if .ApDosSecurityLogEnable }}
    app_protect_dos_security_log_enable on;
    app_protect_dos_security_log {{ .ApDosLogConf }};
        {{- end }}

        {{- if .ApDosAccessLogDest }}
    set $loggable '0';
    # app-protect-dos module will set it to '1'  if a request doesn't pass the rate limit
    access_log {{ .ApDosAccessLogDest }} log_dos if=$loggable;
        {{- end }}

        {{- if .ApDosMonitorURI }}
            {{- if or .ApDosMonitorProtocol .ApDosMonitorTimeout}}
    app_protect_dos_monitor uri={{ .ApDosMonitorURI }}{{if .ApDosMonitorProtocol}} protocol={{.ApDosMonitorProtocol}}{{end}}{{if .ApDosMonitorTimeout}} timeout={{.ApDosMonitorTimeout}}{{end}};
            {{- else}}
    app_protect_dos_monitor "{{ .ApDosMonitorURI }}";
            {{- end}}
        {{- end}}

    {{- end }}

    {{- range $snippet := $s.Snippets }}
    {{ $snippet }}
    {{- end }}

    {{- range $l := $s.InternalRedirectLocations }}
    location {{ $l.Path }} {
        rewrite ^ {{ $l.Destination }} last;
    }
    {{- end }}

    {{- range $hc := $s.HealthChecks }}
    location @hc-{{ $hc.Name }} {
        {{ $proxyOrGRPC := "proxy" }}{{ if $hc.GRPCPass }}{{ $proxyOrGRPC = "grpc" }}{{ end }}
        {{- range $n, $v := $hc.Headers }}
        {{ $proxyOrGRPC }}_set_header {{ $n }} "{{ $v }}";
        {{- end }}
        {{ $proxyOrGRPC }}_connect_timeout {{ $hc.ProxyConnectTimeout }};
        {{ $proxyOrGRPC }}_read_timeout {{ $hc.ProxyReadTimeout }};
        {{ $proxyOrGRPC }}_send_timeout {{ $hc.ProxySendTimeout }};
            {{- if $hc.GRPCPass }}
        grpc_pass {{ $hc.GRPCPass }};
            {{- else }}
        proxy_pass {{ $hc.ProxyPass }};
            {{- end }}
        health_check{{- if $hc.URI }} uri={{ $hc.URI }} {{ end -}}
        {{- if $hc.Port }} port={{ $hc.Port }} {{ end -}}
        interval={{ $hc.Interval }} jitter={{ $hc.Jitter }} fails={{ $hc.Fails }} passes={{ $hc.Passes }}
        {{- if $hc.Match }} match={{ $hc.Match }}{{- end -}}
        {{- if $hc.Mandatory }} mandatory {{ end -}}
        {{- if $hc.Persistent }} persistent {{ end -}}
        {{- if not $hc.IsGRPC }} keepalive_time={{ $hc.KeepaliveTime }}{{ end -}}
        {{- if $hc.GRPCPass }} type=grpc{{- if $hc.GRPCStatus }} grpc_status={{ $hc.GRPCStatus }}{{- end -}}
        {{- if $hc.GRPCService }} grpc_service={{ $hc.GRPCService }}{{- end -}}{{ end -}};

   }
    {{- end }}

    {{- range $e := $s.ErrorPageLocations }}
    location {{ $e.Name }} {
        {{ if $e.DefaultType }}
        default_type "{{ $e.DefaultType }}";
        {{ end }}
        {{ range $h := $e.Headers }}
        add_header {{ $h.Name }} "{{ $h.Value }}" always;
        {{ end }}
        # status code is ignored here, using 0
        return 0 "{{ $e.Return.Text }}";
    }
    {{ end }}

    {{ range $l := $s.ReturnLocations }}
    location {{ $l.Name }} {
        default_type "{{ $l.DefaultType }}";
        {{ range $h := $l.Headers }}
        add_header {{ $h.Name }} "{{ $h.Value }}" always;
        {{ end }}
        # status code is ignored here, using 0
        return 0 "{{ $l.Return.Text }}";
    }
    {{ end }}

    {{ range $l := $s.Locations }}
    location {{ $l.Path }} {
        set $service "{{ $l.ServiceName }}";
        status_zone "{{ $l.ServiceName }}";
        {{- if $l.IsVSR }}
        set $resource_type "virtualserverroute";
        set $resource_name "{{ $l.VSRName }}";
        set $resource_namespace "{{ $l.VSRNamespace }}";
        {{- end }}
        {{- if $l.Internal }}
        internal;
        {{- end }}
        {{- range $snippet := $l.Snippets }}
        {{ $snippet }}
        {{- end }}

        {{- with $l.PoliciesErrorReturn }}
        return {{ .Code }};
        {{- end }}

        {{- range $allow := $l.Allow }}
        allow {{ $allow }};
        {{- end }}
        {{- if gt (len $l.Allow) 0 }}
        deny all;
        {{- end }}

        {{- range $deny := $l.Deny }}
        deny {{ $deny }};
        {{- end }}
        {{- if gt (len $l.Deny) 0 }}
        allow all;
        {{- end }}

        {{- if $l.LimitReqOptions.DryRun }}
        limit_req_dry_run on;
        {{- end }}

        {{- with $level := $l.LimitReqOptions.LogLevel }}
        limit_req_log_level {{ $level }};
        {{- end }}

        {{- with $code := $l.LimitReqOptions.RejectCode }}
        limit_req_status {{ $code }};
        {{- end }}

        {{- range $rl := $l.LimitReqs }}
        limit_req zone={{ $rl.ZoneName }}{{ if $rl.Burst }} burst={{ $rl.Burst }}{{ end }}
            {{ if $rl.Delay }} delay={{ $rl.Delay }}{{ end }}{{ if $rl.NoDelay }} nodelay{{ end }};
        {{- end }}

        {{- with $l.JWTAuth }}
        auth_jwt "{{ .Realm }}"{{ if .Token }} token={{ .Token }}{{ end }};
        {{ if .Secret}}auth_jwt_key_file {{ .Secret }};{{ end }}
        {{- if .JwksURI.JwksHost }}
        {{ if .KeyCache }}auth_jwt_key_cache {{ .KeyCache }};{{ end }}
        auth_jwt_key_request /_jwks_uri_server_{{ .Key }};
        {{- end }}
        {{- end }}

        {{- with $l.BasicAuth }}
        auth_basic {{ printf "%q" .Realm }};
        auth_basic_user_file {{ .Secret }};
        {{- end }}

        {{ $proxyOrGRPC := "proxy" }}{{ if $l.GRPCPass }}{{ $proxyOrGRPC = "grpc" }}{{ end }}

        {{- with $l.EgressMTLS }}
            {{- if .Certificate }}
        {{ $proxyOrGRPC }}_ssl_certificate {{ makeSecretPath .Certificate $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
        {{ $proxyOrGRPC }}_ssl_certificate_key {{ makeSecretPath .CertificateKey $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
            {{- end }}
            {{ if .TrustedCert }}
        {{ $proxyOrGRPC }}_ssl_trusted_certificate {{ .TrustedCert }};
            {{- end }}
        {{ $proxyOrGRPC }}_ssl_verify {{ if .VerifyServer }}on{{else}}off{{end}};
        {{ $proxyOrGRPC }}_ssl_verify_depth {{ .VerifyDepth }};
        {{ $proxyOrGRPC }}_ssl_protocols {{ .Protocols }};
        {{ $proxyOrGRPC }}_ssl_ciphers {{ .Ciphers }};
        {{ $proxyOrGRPC }}_ssl_session_reuse {{ if .SessionReuse }}on{{else}}off{{end}};
        {{ $proxyOrGRPC }}_ssl_server_name {{ if .ServerName }}on{{else}}off{{end}};
        {{ $proxyOrGRPC }}_ssl_name {{ .SSLName }};
        {{- end }}

        {{- if $l.OIDC }}
        auth_jwt "" token=$session_jwt;
        error_page 401 = @do_oidc_flow;
        auth_jwt_key_request /_jwks_uri;
        {{- $proxyOrGRPC }}_set_header username $jwt_claim_sub;
            {{- if $s.OIDC.AccessTokenEnable }}
        {{ $proxyOrGRPC }}_set_header Authorization "Bearer $access_token";
            {{- end }}
        {{- end }}


        {{- with $l.APIKey}}
        set $apikey_auth_local_map  "{{ .MapName }}";
        set $header_query_value {{ makeHeaderQueryValue $l.APIKey | printf }};
        set $apikey_auth_token $apikey_auth_hash;
        auth_request /_validate_apikey_njs;
        {{- else }}
        {{- with $s.APIKey }}
        set $header_query_value {{ makeHeaderQueryValue $s.APIKey | printf }};
        {{- end }}

        {{- end }}

        {{- with $l.WAF }}
        app_protect_enable {{ .Enable }};
            {{- if .ApPolicy }}
        app_protect_policy_file {{ .ApPolicy }};
            {{- end }}

            {{- if .ApBundle }}
        app_protect_policy_file {{ .ApBundle }};
            {{- end }}

            {{- if .ApSecurityLogEnable }}
        app_protect_security_log_enable on;
            {{- range $logconf := .ApLogConf }}
        app_protect_security_log {{ $logconf }};
            {{- end }}
            {{- end }}
        {{- end }}

            {{- if $l.GRPCPass }}
        error_page 400 = @grpc_internal;
        error_page 401 = @grpc_unauthenticated;
        error_page 403 = @grpc_permission_denied;
        error_page 404 = @grpc_unimplemented;
        error_page 429 = @grpc_unavailable;
        error_page 502 = @grpc_unavailable;
        error_page 503 = @grpc_unavailable;
        error_page 504 = @grpc_unavailable;
        error_page 405 = @grpc_internal;
        error_page 408 = @grpc_deadline_exceeded;
        error_page 413 = @grpc_resource_exhausted;
        error_page 414 = @grpc_resource_exhausted;
        error_page 415 = @grpc_internal;
        error_page 426 = @grpc_internal;
        error_page 495 = @grpc_unauthenticated;
        error_page 496 = @grpc_unauthenticated;
        error_page 497 = @grpc_internal;
        error_page 500 = @grpc_internal;
        error_page 501 = @grpc_internal;
            {{- end }}

        {{- with $l.Dos }}
        app_protect_dos_enable {{ .Enable }};

            {{- if .Name }}
        app_protect_dos_name "{{ .Name }}";
            {{- end }}

            {{- if .AllowListPath }}
        app_protect_dos_access_file "{{ .AllowListPath }}";
            {{- end }}

            {{- if .ApDosPolicy }}
        app_protect_dos_policy_file {{ .ApDosPolicy }};
            {{- end }}

            {{ if .ApDosSecurityLogEnable }}
        app_protect_dos_security_log_enable on;
        app_protect_dos_security_log {{ .ApDosLogConf }};
            {{ end }}
            {{- if .ApDosAccessLogDest }}
        set $loggable '0';
        # app-protect-dos module will set it to '1'  if a request doesn't pass the rate limit
        access_log {{ .ApDosAccessLogDest }} log_dos if=$loggable;
            {{- end }}

            {{- if .ApDosMonitorURI }}
                {{- if or .ApDosMonitorProtocol .ApDosMonitorTimeout}}
        app_protect_dos_monitor uri={{ .ApDosMonitorURI }}{{if .ApDosMonitorProtocol}} protocol={{.ApDosMonitorProtocol}}{{end}}{{if .ApDosMonitorTimeout}} timeout={{.ApDosMonitorTimeout}}{{end}};
                {{- else}}
        app_protect_dos_monitor "{{ .ApDosMonitorURI }}";
                {{- end}}
            {{- end}}
        {{- end }}

        {{- range $e := $l.ErrorPages }}
        error_page {{ $e.Codes }} {{ if ne 0 $e.ResponseCode }}={{ $e.ResponseCode }}{{ end }} "{{ $e.Name }}";
        {{- end }}

        {{- if $l.ProxyInterceptErrors }}
        {{ $proxyOrGRPC }}_intercept_errors on;
        {{- end }}

        {{- if $l.InternalProxyPass }}
        proxy_pass {{ $l.InternalProxyPass }};
        {{- end }}
        set $default_connection_header {{ if $l.HasKeepalive }}""{{ else }}close{{ end }};
        {{- if or $l.ProxyPass $l.GRPCPass }}
            {{- range $r := $l.Rewrites }}
        rewrite {{ $r }};
            {{- end }}
        {{ $proxyOrGRPC }}_connect_timeout {{ $l.ProxyConnectTimeout }};
        {{ $proxyOrGRPC }}_read_timeout {{ $l.ProxyReadTimeout }};
        {{ $proxyOrGRPC }}_send_timeout {{ $l.ProxySendTimeout }};
        client_max_body_size {{ $l.ClientMaxBodySize }};

            {{- if $l.ProxyMaxTempFileSize }}
        proxy_max_temp_file_size {{ $l.ProxyMaxTempFileSize }};
            {{- end }}

        proxy_buffering {{ if $l.ProxyBuffering }}on{{ else }}off{{ end }};
            {{- if $l.ProxyBuffers }}
        proxy_buffers {{ $l.ProxyBuffers }};
            {{- end }}
            {{- if $l.ProxyBufferSize }}
        {{ $proxyOrGRPC }}_buffer_size {{ $l.ProxyBufferSize }};
            {{- end }}
            {{- if not $l.GRPCPass }}
        {{- if $l.ProxyHTTPVersion }}
        proxy_http_version {{ $l.ProxyHTTPVersion }};
        {{- end }}
        {{- if eq $l.ProxyHTTPVersion "1.0" }}
        proxy_set_header Connection close;
        {{- else if ne $l.ProxyHTTPVersion "2" }}
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $vs_connection_header;
        {{- end }}
        proxy_pass_request_headers {{ if $l.ProxyPassRequestHeaders }}on{{ else }}off{{ end }};
            {{- end }}

        {{- $custom_headers := $l.ProxySetHeaders | headerListToCIMap }}

        {{- if not ($custom_headers | hasCIKey "X-Real-IP") }}
        {{ $proxyOrGRPC }}_set_header X-Real-IP $remote_addr;
        {{- end }}

        {{- if not ($custom_headers | hasCIKey "X-Forwarded-For") }}
        {{ $proxyOrGRPC }}_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        {{- end }}

        {{- if not ($custom_headers | hasCIKey "X-Forwarded-Host") }}
        {{ $proxyOrGRPC }}_set_header X-Forwarded-Host $host;
        {{- end }}

        {{- if not ($custom_headers | hasCIKey "X-Forwarded-Port") }}
        {{ $proxyOrGRPC }}_set_header X-Forwarded-Port $server_port;
        {{- end }}

        {{- if not ($custom_headers | hasCIKey "X-Forwarded-Proto") }}
        {{ $proxyOrGRPC }}_set_header X-Forwarded-Proto {{ with $s.TLSRedirect }}{{ .BasedOn }}{{ else }}$scheme{{ end }};
        {{- end }}

        {{- range $h := $l.ProxySetHeaders }}
        {{ $proxyOrGRPC }}_set_header {{ $h.Name }} "{{ $h.Value }}";
        {{- end }}

            {{- range $h := $l.ProxyHideHeaders }}
        {{ $proxyOrGRPC }}_hide_header {{ $h }};
            {{- end }}
            {{- range $h := $l.ProxyPassHeaders }}
        {{ $proxyOrGRPC }}_pass_header {{ $h }};
            {{- end }}
            {{- with $l.ProxyIgnoreHeaders }}
        {{ $proxyOrGRPC }}_ignore_headers {{ $l.ProxyIgnoreHeaders }};
            {{- end }}
            {{- range $h := $l.AddHeaders }}
        add_header {{ $h.Name }} "{{ $h.Value }}" {{ if $h.Always }}always{{ end }};
            {{- end }}
            {{-  if $l.GRPCPass }}
        grpc_pass {{ $l.GRPCPass }};
            {{- else }}
        proxy_pass {{ $l.ProxyPass }}{{ $l.ProxyPassRewrite }};
            {{- end }}
        {{ $proxyOrGRPC }}_next_upstream {{ $l.ProxyNextUpstream }};
        {{ $proxyOrGRPC }}_next_upstream_timeout {{ $l.ProxyNextUpstreamTimeout }};
        {{ $proxyOrGRPC }}_next_upstream_tries {{ $l.ProxyNextUpstreamTries }};
        {{- end }}
    }
    {{- end }}

    {{- with $ssl := $s.SSL }}
        {{ if $s.HTTP2 }}
	location @grpc_deadline_exceeded {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 4;
        add_header grpc-message 'deadline exceeded';
        return 204;
    }

    location @grpc_permission_denied {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 7;
        add_header grpc-message 'permission denied';
        return 204;
    }

    location @grpc_resource_exhausted {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 8;
        add_header grpc-message 'resource exhausted';
        return 204;
    }

    location @grpc_unimplemented {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 12;
        add_header grpc-message unimplemented;
        return 204;
    }

    location @grpc_internal {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 13;
        add_header grpc-message 'internal error';
        return 204;
    }

    location @grpc_unavailable {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 14;
        add_header grpc-message unavailable;
        return 204;
    }

    location @grpc_unauthenticated {
        default_type application/grpc;
        add_header content-type application/grpc;
        add_header grpc-status 16;
        add_header grpc-message unauthenticated;
        return 204;
    }

	    {{ end }}
    {{ end }}
}`

	// customTestTStemplate represents a custom TransportServer template passed via ConfigMap
	customTestTStemplate = `# TEST CUSTOM TRANSPORTSERVER TEMPLATE
{{- /*gotype: github.com/nginx/kubernetes-ingress/internal/configs/version2.TransportServerConfig*/ -}}
{{- range $u := .Upstreams }}
upstream {{ $u.Name }} {
    zone {{ $u.Name }} 512k;
    {{- if $u.LoadBalancingMethod }}
    {{ $u.LoadBalancingMethod }};
    {{- end }}

    {{- range $s := $u.Servers }}
    server {{ $s.Address }} max_fails={{ $s.MaxFails }} fail_timeout={{ $s.FailTimeout }} max_conns={{ $s.MaxConnections }}{{ if $u.Resolve }} resolve{{ end }};
    {{- end }}

    {{- range $b := $u.BackupServers }}
    server {{ $b.Address }} resolve backup;
    {{- end }}
}
{{- end }}

{{- range $snippet := .StreamSnippets }}
{{ $snippet }}
{{- end }}

{{ with $m := .Match }}
match {{ $m.Name }} {
    {{ if $m.Send }}
    send "{{ $m.Send }}";
    {{ end }}

    {{ if $m.Expect }}
    expect {{ $m.ExpectRegexModifier }} "{{ $m.Expect }}";
    {{ end }}
}
{{- end }}

{{- $s := .Server }}
server {
    {{- with $ssl := $s.SSL }}
        {{- if $s.TLSPassthrough }}
    listen {{ $s.UnixSocket }} proxy_protocol;
    set_real_ip_from unix:;
        {{- else }}
    {{ makeTransportListener $s | printf }}
    {{- with makeServerName $s }}{{ printf "\t%s" . }}{{- end }}
        {{- end }}

        {{- if $ssl.Enabled }}
    ssl_certificate {{ makeSecretPath $ssl.Certificate $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
	ssl_certificate_key {{ makeSecretPath $ssl.CertificateKey $.StaticSSLPath "$secret_dir_path" $.DynamicSSLReloadEnabled }};
	    {{- end }}
    {{- end }}

    status_zone {{ $s.StatusZone }};

    {{- if $s.ProxyRequests }}
    proxy_requests {{ $s.ProxyRequests }};
    {{- end }}
    {{- if $s.ProxyResponses }}
    proxy_responses {{ $s.ProxyResponses }};
    {{- end }}

    {{- range $snippet := $s.ServerSnippets }}
    {{ $snippet }}
    {{- end }}

    proxy_pass {{ $s.ProxyPass }};

    {{ if $s.HealthCheck }}
    health_check interval={{ $s.HealthCheck.Interval }} {{ if $s.HealthCheck.Port }} port={{ $s.HealthCheck.Port }}{{ end }}
        passes={{ $s.HealthCheck.Passes }} jitter={{ $s.HealthCheck.Jitter }} fails={{ $s.HealthCheck.Fails }}{{ if $s.UDP }} udp{{ end }}{{ if $s.HealthCheck.Match }} match={{ $s.HealthCheck.Match }}{{ end }};
    health_check_timeout {{ $s.HealthCheck.Timeout }};
    {{ end }}

    proxy_timeout {{ $s.ProxyTimeout }};
    proxy_connect_timeout {{ $s.ProxyConnectTimeout }};

    {{- if $s.ProxyNextUpstream }}
    proxy_next_upstream on;
    proxy_next_upstream_timeout {{ $s.ProxyNextUpstreamTimeout }};
    proxy_next_upstream_tries {{ $s.ProxyNextUpstreamTries }};
    {{- end }}
}`
)

// oidcIncludePattern matches the `include oidc-conf.d/<basename>.conf;` directive emitted by
// the Plus VirtualServer template when Server.OIDC is set.
var oidcIncludePattern = regexp.MustCompile(`include oidc-conf\.d/([^;\s]+)\.conf;`)

// configSafetyEnabledFakeManager simulates the ConfigRollbackManager behavior that is active
// only when the controller runs with -enable-config-safety=true: every CreateConfig call runs
// `nginx -t` synchronously and fails if any `include oidc-conf.d/*.conf;` directive points at
// a file that has not yet been written.
// With config safety disabled, LocalManager.CreateConfig just writes the file and the validation
// is deferred to Reload().
type configSafetyEnabledFakeManager struct {
	*nginx.FakeManager
	mu          sync.Mutex
	writtenOIDC map[string]bool
	oidcCalls   int
	vsCalls     int
}

func (m *configSafetyEnabledFakeManager) CreateOIDCConfig(name string, content []byte) bool {
	m.mu.Lock()
	if m.writtenOIDC == nil {
		m.writtenOIDC = map[string]bool{}
	}
	m.writtenOIDC[name] = true
	m.oidcCalls++
	m.mu.Unlock()
	return m.FakeManager.CreateOIDCConfig(name, content)
}

func (m *configSafetyEnabledFakeManager) CreateConfig(name string, content []byte) (bool, error) {
	for _, match := range oidcIncludePattern.FindAllSubmatch(content, -1) {
		included := string(match[1])
		m.mu.Lock()
		present := m.writtenOIDC[included]
		m.mu.Unlock()
		if !present {
			return false, fmt.Errorf(
				`nginx: [emerg] open() "/etc/nginx/oidc-conf.d/%s.conf" failed (2: No such file or directory) in /etc/nginx/conf.d/%s.conf`,
				included, name,
			)
		}
	}
	m.mu.Lock()
	m.vsCalls++
	m.mu.Unlock()
	return m.FakeManager.CreateConfig(name, content)
}

func createOIDCVirtualServerEx() *VirtualServerEx {
	return &VirtualServerEx{
		VirtualServer: &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "cafe",
				Namespace: "default",
			},
			Spec: conf_v1.VirtualServerSpec{
				Host: "cafe.example.com",
				Policies: []conf_v1.PolicyReference{
					{Name: "oidc-policy"},
				},
				Upstreams: []conf_v1.Upstream{
					{Name: "tea", Service: "tea-svc", Port: 80},
				},
				Routes: []conf_v1.Route{
					{Path: "/tea", Action: &conf_v1.Action{Pass: "tea"}},
				},
			},
		},
		Policies: map[string]*conf_v1.Policy{
			"default/oidc-policy": {
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "oidc-policy",
					Namespace: "default",
				},
				Spec: conf_v1.PolicySpec{
					OIDC: &conf_v1.OIDC{
						AuthEndpoint:  "https://auth.example.com",
						TokenEndpoint: "https://token.example.com",
						JWKSURI:       "https://jwks.example.com",
						ClientID:      "example-client-id",
						ClientSecret:  "example-client-secret",
						Scope:         "openid",
					},
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tea-svc:80": {"10.0.0.10:80"},
		},
		SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/example-client-secret", secrets.RoleOIDC): {
				Secret: &api_v1.Secret{
					Data: map[string][]byte{
						"client-secret": []byte("c2VjcmV0"),
					},
				},
			},
		},
	}
}

// TestAddOrUpdateVirtualServer_WithOIDCAndConfigSafetyEnabled_AppliesSuccessfully is the
// test to make sure oidc config is written before the virtual server config when -enable-config-safety is enabled.
func TestAddOrUpdateVirtualServer_WithOIDCAndConfigSafetyEnabled_AppliesSuccessfully(t *testing.T) {
	t.Parallel()

	manager := &configSafetyEnabledFakeManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}
	cnf := createTestConfiguratorWithManager(t, manager)
	cnf.isPlus = true

	vsEx := createOIDCVirtualServerEx()

	if _, err := cnf.AddOrUpdateVirtualServer(vsEx); err != nil {
		t.Fatalf("AddOrUpdateVirtualServer failed under -enable-config-safety (OIDC config likely written after VS config): %v", err)
	}

	if manager.oidcCalls != 1 {
		t.Errorf("expected exactly one CreateOIDCConfig call, got %d", manager.oidcCalls)
	}
	if manager.vsCalls != 1 {
		t.Errorf("expected exactly one CreateConfig call for the VS, got %d", manager.vsCalls)
	}

	wantOIDC := getFileNameForOIDCVirtualServer(vsEx.VirtualServer)
	if !manager.writtenOIDC[wantOIDC] {
		t.Errorf("expected OIDC config %q to be written, written set: %v", wantOIDC, manager.writtenOIDC)
	}
}

// TestAddOrUpdateVirtualServer_WithoutOIDCAndConfigSafetyEnabled_DoesNotWriteOIDCConfig
// is the test to make sure oidc config is not written when the virtual server does not have OIDC and -enable-config-safety is enabled.
func TestAddOrUpdateVirtualServer_WithoutOIDCAndConfigSafetyEnabled_DoesNotWriteOIDCConfig(t *testing.T) {
	t.Parallel()

	manager := &configSafetyEnabledFakeManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}
	cnf := createTestConfiguratorWithManager(t, manager)
	cnf.isPlus = true

	vsEx := &VirtualServerEx{
		VirtualServer: &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "cafe",
				Namespace: "default",
			},
			Spec: conf_v1.VirtualServerSpec{
				Host: "cafe.example.com",
				Upstreams: []conf_v1.Upstream{
					{Name: "tea", Service: "tea-svc", Port: 80},
				},
				Routes: []conf_v1.Route{
					{Path: "/tea", Action: &conf_v1.Action{Pass: "tea"}},
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tea-svc:80": {"10.0.0.10:80"},
		},
	}

	if _, err := cnf.AddOrUpdateVirtualServer(vsEx); err != nil {
		t.Fatalf("AddOrUpdateVirtualServer returned unexpected error: %v", err)
	}

	if manager.oidcCalls != 0 {
		t.Errorf("expected no CreateOIDCConfig calls for a VS without OIDC, got %d", manager.oidcCalls)
	}
	if manager.vsCalls != 1 {
		t.Errorf("expected exactly one CreateConfig call for the VS, got %d", manager.vsCalls)
	}
}

// -----------------------------------------------------------------------------
// applyResourceUpdates: shared-input early-exit behavior
// -----------------------------------------------------------------------------

// makeTask builds a resourceUpdateTask whose update() returns the given err.
// Kind and namespace are fixed because these tests exercise the shared plumbing,
// not per-kind or per-namespace attribution.
func makeTask(name string, err error) resourceUpdateTask {
	return resourceUpdateTask{
		kind: "Ingress", namespace: "default", name: name,
		update: func() (Warnings, []WeightUpdate, error) {
			return nil, nil, err
		},
	}
}

func TestApplyResourceUpdates_AllSuccess(t *testing.T) {
	cnf := createTestConfigurator(t)
	tasks := []resourceUpdateTask{
		makeTask("a", nil),
		makeTask("b", nil),
		makeTask("c", nil),
	}
	resourceErrors := make(ResourceErrors)

	res, err := cnf.applyResourceUpdates(tasks, true, true, resourceErrors)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.sharedInputFailure {
		t.Error("sharedInputFailure should be false when all tasks succeed")
	}
	if res.consecutiveFailures != 0 {
		t.Errorf("consecutiveFailures = %d, want 0", res.consecutiveFailures)
	}
	if res.processedCount != 3 {
		t.Errorf("processedCount = %d, want 3", res.processedCount)
	}
	if len(resourceErrors) != 0 {
		t.Errorf("resourceErrors = %v, want empty", resourceErrors)
	}
}

func TestApplyResourceUpdates_TwoConsecutiveFailuresTriggerEarlyExit(t *testing.T) {
	cnf := createTestConfigurator(t)
	boom := fmt.Errorf("nginx -t failed")
	tasks := []resourceUpdateTask{
		makeTask("a", boom),
		makeTask("b", boom),
		makeTask("c", nil), // should not run
		makeTask("d", nil), // should not run
	}
	resourceErrors := make(ResourceErrors)

	res, err := cnf.applyResourceUpdates(tasks, true, true, resourceErrors)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.sharedInputFailure {
		t.Error("sharedInputFailure should be true after 2 consecutive failures")
	}
	if res.consecutiveFailures != 2 {
		t.Errorf("consecutiveFailures = %d, want 2", res.consecutiveFailures)
	}
	if res.processedCount != 2 {
		t.Errorf("processedCount = %d, want 2 (should stop after triggering early exit)", res.processedCount)
	}
	if len(resourceErrors) != 2 {
		t.Errorf("resourceErrors has %d entries, want 2", len(resourceErrors))
	}
	for _, name := range []string{"a", "b"} {
		if _, ok := resourceErrors[MakeResourceErrorKey("Ingress", "default", name)]; !ok {
			t.Errorf("resourceErrors missing entry for %q", name)
		}
	}
}

func TestApplyResourceUpdates_SuccessResetsCounter(t *testing.T) {
	cnf := createTestConfigurator(t)
	boom := fmt.Errorf("nginx -t failed")
	// Pattern: fail, success, fail, success, fail — counter should never reach 2.
	tasks := []resourceUpdateTask{
		makeTask("a", boom),
		makeTask("b", nil),
		makeTask("c", boom),
		makeTask("d", nil),
		makeTask("e", boom),
	}
	resourceErrors := make(ResourceErrors)

	res, err := cnf.applyResourceUpdates(tasks, true, true, resourceErrors)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.sharedInputFailure {
		t.Error("sharedInputFailure should be false when failures are interleaved with successes")
	}
	if res.processedCount != 5 {
		t.Errorf("processedCount = %d, want 5", res.processedCount)
	}
	if len(resourceErrors) != 3 {
		t.Errorf("resourceErrors has %d entries, want 3", len(resourceErrors))
	}
}

func TestApplyResourceUpdates_EarlyExitDisabledStillRecordsErrors(t *testing.T) {
	// Nuclear-fallback scenario: enableEarlyExit=false, all failures recorded, no break.
	cnf := createTestConfigurator(t)
	boom := fmt.Errorf("nginx -t failed")
	tasks := []resourceUpdateTask{
		makeTask("a", boom),
		makeTask("b", boom),
		makeTask("c", boom),
	}
	resourceErrors := make(ResourceErrors)

	res, err := cnf.applyResourceUpdates(tasks, true, false, resourceErrors)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.sharedInputFailure {
		t.Error("sharedInputFailure should be false when enableEarlyExit=false")
	}
	if res.processedCount != 3 {
		t.Errorf("processedCount = %d, want 3 (all tasks should be attempted)", res.processedCount)
	}
	if len(resourceErrors) != 3 {
		t.Errorf("resourceErrors has %d entries, want 3", len(resourceErrors))
	}
}

func TestApplyResourceUpdates_NonRollbackManagerFailsFast(t *testing.T) {
	// Legacy path: no rollback manager → first error propagates immediately.
	cnf := createTestConfigurator(t)
	boom := fmt.Errorf("hard failure")
	tasks := []resourceUpdateTask{
		makeTask("a", nil),
		makeTask("b", boom),
		makeTask("c", nil), // must not run
	}
	resourceErrors := make(ResourceErrors)

	res, err := cnf.applyResourceUpdates(tasks, false, false, resourceErrors)
	if err == nil {
		t.Fatal("expected error to propagate in non-rollback-manager mode")
	}
	if res.processedCount != 2 {
		t.Errorf("processedCount = %d, want 2 (a succeeded, b failed and returned)", res.processedCount)
	}
	if len(resourceErrors) != 0 {
		t.Errorf("resourceErrors should be empty in non-rollback-manager mode, got %v", resourceErrors)
	}
}

// -----------------------------------------------------------------------------
// buildFilenameToErrorKey: empty-host + regular mapping
// -----------------------------------------------------------------------------

func TestBuildFilenameToErrorKey_EmptyHostMapsToDefaultServer(t *testing.T) {
	// An empty-host Ingress writes to _default-server.conf (not namespace-name.conf),
	// so batch isolation records BatchExclusion{ResourceName: "_default-server"} and
	// the per-Ingress "namespace-name" file is never in batchFiles. The map must
	// therefore contain the DefaultServerConfigName key and must NOT contain an
	// entry for the per-Ingress filename (which would be dead attribution).
	resources := ExtendedResources{
		IngressExes: []*IngressEx{
			{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "empty"},
				},
				ValidHosts: map[string]bool{emptyHostName: true},
			},
			{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "named"},
				},
				ValidHosts: map[string]bool{"named.example.com": true},
			},
		},
	}

	m := buildFilenameToErrorKey(resources)

	wantEmptyKey := MakeResourceErrorKey("Ingress", "default", "empty")
	wantNamedKey := MakeResourceErrorKey("Ingress", "default", "named")

	if got := m[DefaultServerConfigName]; len(got) != 1 || got[0] != wantEmptyKey {
		t.Errorf("m[%q] = %v, want [%q] — empty-host Ingress must map to DefaultServerConfigName", DefaultServerConfigName, got, wantEmptyKey)
	}
	if got, ok := m["default-empty"]; ok {
		t.Errorf("m[default-empty] = %v, want no entry — empty-host Ingress never writes its per-Ingress file, so it must not appear in the attribution map", got)
	}
	if got := m["default-named"]; len(got) != 1 || got[0] != wantNamedKey {
		t.Errorf("m[default-named] = %v, want [%q] — named Ingress must map to its file-name key", got, wantNamedKey)
	}
	for _, key := range m[DefaultServerConfigName] {
		if key == wantNamedKey {
			t.Error("DefaultServerConfigName must not map to a named-host Ingress")
		}
	}
}

func TestBuildFilenameToErrorKey_MergeableEmptyHostMasterMapsToDefaultServer(t *testing.T) {
	resources := ExtendedResources{
		MergeableIngresses: []*MergeableIngresses{
			{
				Master: &IngressEx{
					Ingress: &networking.Ingress{
						ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "master"},
					},
					ValidHosts: map[string]bool{emptyHostName: true},
				},
			},
		},
	}

	m := buildFilenameToErrorKey(resources)
	wantKey := MakeResourceErrorKey("Ingress", "default", "master")

	if got := m[DefaultServerConfigName]; len(got) != 1 || got[0] != wantKey {
		t.Errorf("m[%q] = %v, want [%q] — mergeable master with empty host must map to DefaultServerConfigName", DefaultServerConfigName, got, wantKey)
	}
}

// TestBuildFilenameToErrorKey_MultipleEmptyHostIngressesAllMap covers the
// shared-file case where multiple empty-host Ingresses collapse to a single
// _default-server.conf. All owners must appear so the controller can emit a
// per-resource event on each one and the readiness gate can accurately count
// the effectively-excluded resources.
func TestBuildFilenameToErrorKey_MultipleEmptyHostIngressesAllMap(t *testing.T) {
	resources := ExtendedResources{
		IngressExes: []*IngressEx{
			{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "empty-a"},
				},
				ValidHosts: map[string]bool{emptyHostName: true},
			},
			{
				Ingress: &networking.Ingress{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "empty-b"},
				},
				ValidHosts: map[string]bool{emptyHostName: true},
			},
		},
		MergeableIngresses: []*MergeableIngresses{
			{
				Master: &IngressEx{
					Ingress: &networking.Ingress{
						ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "master-c"},
					},
					ValidHosts: map[string]bool{emptyHostName: true},
				},
			},
		},
	}

	m := buildFilenameToErrorKey(resources)

	want := map[string]struct{}{
		MakeResourceErrorKey("Ingress", "default", "empty-a"):  {},
		MakeResourceErrorKey("Ingress", "default", "empty-b"):  {},
		MakeResourceErrorKey("Ingress", "default", "master-c"): {},
	}

	got := m[DefaultServerConfigName]
	if len(got) != len(want) {
		t.Fatalf("m[%q] = %v, want %d entries (%v)", DefaultServerConfigName, got, len(want), want)
	}
	for _, key := range got {
		if _, ok := want[key]; !ok {
			t.Errorf("unexpected entry %q in m[%q]; want any of %v", key, DefaultServerConfigName, want)
		}
	}
}

func TestAddOrUpdateSecretMaterialization(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)

	tests := []struct {
		name        string
		secret      *api_v1.Secret
		role        secrets.SecretRole
		wantPath    string
		wantCRLPath string
	}{
		{
			name: "TLS secret produces ssl_keypair_ prefix with .pem",
			secret: &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "my-tls"},
				Data: map[string][]byte{
					api_v1.TLSCertKey:       []byte("cert"),
					api_v1.TLSPrivateKeyKey: []byte("key"),
				},
			},
			role:     secrets.RoleTLS,
			wantPath: "/etc/nginx/secrets/ssl_keypair_default_my-tls.pem",
		},
		{
			name: "CA secret with CRL produces cert_bundle_ (.crt) and crl_bundle_ (.pem)",
			secret: &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Namespace: "prod", Name: "root-ca"},
				Data: map[string][]byte{
					secrets.CAKey:    []byte("ca-cert"),
					secrets.CACrlKey: []byte("ca-crl"),
				},
			},
			role:        secrets.RoleCA,
			wantPath:    "/etc/nginx/secrets/cert_bundle_prod_root-ca.crt",
			wantCRLPath: "/etc/nginx/secrets/crl_bundle_prod_root-ca.pem",
		},
		{
			name: "CA secret without CRL produces only cert_bundle_",
			secret: &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Namespace: "prod", Name: "ca-only"},
				Data: map[string][]byte{
					secrets.CAKey: []byte("ca-cert"),
				},
			},
			role:        secrets.RoleCA,
			wantPath:    "/etc/nginx/secrets/cert_bundle_prod_ca-only.crt",
			wantCRLPath: "",
		},
		{
			name: "JWK secret produces jwt_key_ prefix without extension",
			secret: &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Namespace: "auth", Name: "jwk-keys"},
				Data: map[string][]byte{
					secrets.JWTKeyKey: []byte(`{"keys":[]}`),
				},
			},
			role:     secrets.RoleJWK,
			wantPath: "/etc/nginx/secrets/jwt_key_auth_jwk-keys",
		},
		{
			name: "BasicAuth htpasswd secret produces basic_auth_ prefix without extension",
			secret: &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Namespace: "secure", Name: "creds"},
				Data: map[string][]byte{
					secrets.HtpasswdFileKey: []byte("user:pass"),
				},
			},
			role:     secrets.RoleHtpasswd,
			wantPath: "/etc/nginx/secrets/basic_auth_secure_creds",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := cnf.AddOrUpdateSecret(tc.secret, tc.role)
			if got.Path != tc.wantPath {
				t.Errorf("AddOrUpdateSecret().Path = %q, want %q", got.Path, tc.wantPath)
			}
			if got.CRLPath != tc.wantCRLPath {
				t.Errorf("AddOrUpdateSecret().CRLPath = %q, want %q", got.CRLPath, tc.wantCRLPath)
			}

			key := generateNamespaceNameKey(&tc.secret.ObjectMeta)
			dryRun := cnf.SecretPaths(key, tc.role)
			if dryRun.Path != tc.wantPath {
				t.Errorf("SecretPaths().Path = %q, want %q", dryRun.Path, tc.wantPath)
			}
		})
	}
}

func TestDualResolutionNoCollision(t *testing.T) {
	t.Parallel()

	cnf := createTestConfigurator(t)

	// Single secret holding both TLS and CA data
	secret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Namespace: "default",
			Name:      "dual-role-secret",
		},
		Data: map[string][]byte{
			api_v1.TLSCertKey:       []byte("tls-cert"),
			api_v1.TLSPrivateKeyKey: []byte("tls-key"),
			secrets.CAKey:           []byte("ca-cert"),
			secrets.CACrlKey:        []byte("ca-crl"),
		},
	}

	tlsMat := cnf.AddOrUpdateSecret(secret, secrets.RoleTLS)
	caMat := cnf.AddOrUpdateSecret(secret, secrets.RoleCA)

	wantTLSPath := "/etc/nginx/secrets/ssl_keypair_default_dual-role-secret.pem"
	wantCAPath := "/etc/nginx/secrets/cert_bundle_default_dual-role-secret.crt"
	wantCRLPath := "/etc/nginx/secrets/crl_bundle_default_dual-role-secret.pem"

	if tlsMat.Path != wantTLSPath {
		t.Errorf("TLS path = %q, want %q", tlsMat.Path, wantTLSPath)
	}
	if caMat.Path != wantCAPath {
		t.Errorf("CA cert path = %q, want %q", caMat.Path, wantCAPath)
	}
	if caMat.CRLPath != wantCRLPath {
		t.Errorf("CA CRL path = %q, want %q", caMat.CRLPath, wantCRLPath)
	}

	// Verify paths are completely distinct (no collisions)
	allPaths := []string{tlsMat.Path, caMat.Path, caMat.CRLPath}
	seen := make(map[string]bool)
	for _, p := range allPaths {
		if seen[p] {
			t.Errorf("collision detected on path %q", p)
		}
		seen[p] = true
	}
}

func TestGetWeightUpdates(t *testing.T) {
	t.Parallel()

	vs := &conf_v1.VirtualServer{ObjectMeta: meta_v1.ObjectMeta{Namespace: "default", Name: "cafe"}}
	splitClients := []version2.TwoWaySplitClients{
		{Key: "k1", ZoneName: "z1", Weights: []int{30, 70}, SplitClientsIndex: 0},
		{Key: "k2", ZoneName: "z2", Weights: []int{100}, SplitClientsIndex: 1}, // skipped: not two-way
	}

	cnf := createTestConfigurator(t)

	cnf.staticCfgParams.DynamicWeightChangesReload = false
	if got := cnf.getWeightUpdates(vs, splitClients); got != nil {
		t.Errorf("getWeightUpdates() with feature disabled = %v, want nil", got)
	}

	cnf.staticCfgParams.DynamicWeightChangesReload = true
	want := []WeightUpdate{{Zone: "z1", Key: "k1", Value: NewVSVariableNamer(vs).GetNameOfKeyOfMapForWeights(0, 30, 70)}}
	if got := cnf.getWeightUpdates(vs, splitClients); !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}
