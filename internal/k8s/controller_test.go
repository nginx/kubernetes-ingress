package k8s

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	nl "github.com/nginx/kubernetes-ingress/internal/logger"
	"github.com/nginx/kubernetes-ingress/internal/telemetry"

	discovery_v1 "k8s.io/api/discovery/v1"

	"github.com/google/go-cmp/cmp"
	"github.com/nginx/kubernetes-ingress/internal/configs"
	"github.com/nginx/kubernetes-ingress/internal/configs/version1"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	"github.com/nginx/kubernetes-ingress/internal/metrics/collectors"
	"github.com/nginx/kubernetes-ingress/internal/nginx"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	fake_versioned "github.com/nginx/kubernetes-ingress/pkg/client/clientset/versioned/fake"
	api_v1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/cert"
)

type testNginxManager struct {
	*nginx.FakeManager

	CreatedConfigNames []string
	CreatedSecretNames []string
	FailCreateForName  string
	FailCreateOnCall   int
	CreateCalls        int
	KeyValUpdates      []configs.WeightUpdate
}

func newTestNginxManager() *testNginxManager {
	return &testNginxManager{FakeManager: nginx.NewFakeManager("/etc/nginx")}
}

func (m *testNginxManager) CreateConfig(name string, content []byte) (bool, error) {
	m.CreateCalls++
	m.CreatedConfigNames = append(m.CreatedConfigNames, name)

	if m.FailCreateForName == name && m.FailCreateOnCall > 0 && m.FailCreateOnCall == m.CreateCalls {
		return false, fmt.Errorf("injected CreateConfig failure for %s at call %d", name, m.CreateCalls)
	}

	return m.FakeManager.CreateConfig(name, content)
}

func (m *testNginxManager) CreateSecret(name string, content []byte, mode os.FileMode) string {
	m.CreatedSecretNames = append(m.CreatedSecretNames, name)
	return m.FakeManager.CreateSecret(name, content, mode)
}

type secretReconciliationNginxManager struct {
	*testNginxManager
	reloadCalls int
	reloadErr   error
	onReload    func()
}

func newSecretReconciliationNginxManager() *secretReconciliationNginxManager {
	return &secretReconciliationNginxManager{
		testNginxManager: newTestNginxManager(),
	}
}

func (m *secretReconciliationNginxManager) Reload(isEndpointsUpdate bool) error {
	m.reloadCalls++
	if m.onReload != nil {
		m.onReload()
	}
	if m.reloadErr != nil {
		return m.reloadErr
	}
	return m.FakeManager.Reload(isEndpointsUpdate)
}

type fakeSecretFileManager struct{}

func (fakeSecretFileManager) AddOrUpdateSecret(secret *api_v1.Secret, role secrets.SecretRole) secrets.Materialized {
	return secrets.Materialized{Path: fmt.Sprintf("/etc/nginx/secrets/%s_%s_%s", role, secret.Namespace, secret.Name)}
}

func (fakeSecretFileManager) DeleteSecret(string, secrets.SecretRole) {}

func (fakeSecretFileManager) SecretPaths(key string, role secrets.SecretRole) secrets.Materialized {
	return secrets.Materialized{Path: fmt.Sprintf("/etc/nginx/secrets/%s_%s", role, key)}
}

// UpsertSplitClientsKeyVal records the keyval writes the weight-change fast
// lane makes, so tests can assert on them without a real NGINX process.
func (m *testNginxManager) UpsertSplitClientsKeyVal(zoneName, key, value string) {
	m.KeyValUpdates = append(m.KeyValUpdates, configs.WeightUpdate{Zone: zoneName, Key: key, Value: value})
	m.FakeManager.UpsertSplitClientsKeyVal(zoneName, key, value)
}

// fakeStore wraps FakeCustomStore to satisfy the cache.Store interface, which gained
// Bookmark and LastStoreSyncResourceVersion in k8s.io/client-go v0.36.
// FakeCustomStore was not updated upstream to implement these methods.
type fakeStore struct {
	cache.FakeCustomStore
}

// Bookmark tracks the latest resource version seen via bookmark events.
// Not needed in tests — resource version tracking is not exercised here.
func (f *fakeStore) Bookmark(_ string) {}

// LastStoreSyncResourceVersion returns the latest resource version the store has seen.
// Not needed in tests — returns empty string as a safe zero value.
func (f *fakeStore) LastStoreSyncResourceVersion() string {
	return ""
}

func createTestPolicySyncConfigurator(t *testing.T, manager nginx.Manager) *configs.Configurator {
	t.Helper()

	templateExecutor, err := version1.NewTemplateExecutor(
		filepath.Join("..", "configs", "version1", "nginx-plus.tmpl"),
		filepath.Join("..", "configs", "version1", "nginx-plus.ingress.tmpl"),
	)
	if err != nil {
		t.Fatalf("failed to create v1 template executor: %v", err)
	}

	templateExecutorV2, err := version2.NewTemplateExecutor(
		filepath.Join("..", "configs", "version2", "nginx-plus.virtualserver.tmpl"),
		filepath.Join("..", "configs", "version2", "nginx-plus.transportserver.tmpl"),
		filepath.Join("..", "configs", "version2", "oidc.tmpl"),
	)
	if err != nil {
		t.Fatalf("failed to create v2 template executor: %v", err)
	}

	return configs.NewConfigurator(configs.ConfiguratorParams{
		NginxManager:            manager,
		StaticCfgParams:         &configs.StaticConfigParams{NginxVersion: nginx.NewVersion("nginx version: nginx/1.25.3 (nginx-plus-r31)")},
		Config:                  configs.NewDefaultConfigParams(context.Background(), false),
		MGMTCfgParams:           configs.NewDefaultMGMTConfigParams(context.Background()),
		TemplateExecutor:        templateExecutor,
		TemplateExecutorV2:      templateExecutorV2,
		IsPlus:                  false,
		IsWildcardEnabled:       false,
		IsPrometheusEnabled:     false,
		IsLatencyMetricsEnabled: false,
	})
}

func createIngressProcessChangesController(t *testing.T, manager nginx.Manager) *LoadBalancerController {
	t.Helper()

	ingressStore := &cache.FakeCustomStore{
		GetByKeyFunc: func(_ string) (item interface{}, exists bool, err error) {
			return nil, false, nil
		},
	}

	return &LoadBalancerController{
		configurator: createTestPolicySyncConfigurator(t, manager),
		recorder:     record.NewFakeRecorder(100),
		secretStore:  secrets.NewEmptyFakeSecretsStore(),
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"default": {
				ingressLister: storeToIngressLister{Store: &fakeStore{FakeCustomStore: *ingressStore}},
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}
}

func newHostlessIngressChange(name string) *IngressConfiguration {
	ing := createTestIngress(name, "")
	ingCfg := NewRegularIngressConfiguration(ing)
	ingCfg.ValidHosts[""] = true
	return ingCfg
}

func TestHasCorrectIngressClass(t *testing.T) {
	t.Parallel()
	ingressClass := "ing-ctrl"
	incorrectIngressClass := "gce"
	emptyClass := ""

	tests := []struct {
		lbc      *LoadBalancerController
		ing      *networking.Ingress
		expected bool
	}{
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{
					Annotations: map[string]string{ingressClassKey: emptyClass},
				},
			},
			false,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{
					Annotations: map[string]string{ingressClassKey: incorrectIngressClass},
				},
			},
			false,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{
					Annotations: map[string]string{ingressClassKey: ingressClass},
				},
			},
			true,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{
					Annotations: map[string]string{},
				},
			},
			false,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				Spec: networking.IngressSpec{
					IngressClassName: &incorrectIngressClass,
				},
			},
			false,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				Spec: networking.IngressSpec{
					IngressClassName: &emptyClass,
				},
			},
			false,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				ObjectMeta: meta_v1.ObjectMeta{
					Annotations: map[string]string{ingressClassKey: incorrectIngressClass},
				},
				Spec: networking.IngressSpec{
					IngressClassName: &ingressClass,
				},
			},
			false,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				Spec: networking.IngressSpec{
					IngressClassName: &ingressClass,
				},
			},
			true,
		},
		{
			&LoadBalancerController{
				ingressClass:     ingressClass,
				metricsCollector: collectors.NewControllerFakeCollector(),
				Logger:           nl.LoggerFromContext(context.Background()),
			},
			&networking.Ingress{
				Spec: networking.IngressSpec{},
			},
			false,
		},
	}

	for _, test := range tests {
		if result := test.lbc.HasCorrectIngressClass(test.ing); result != test.expected {
			classAnnotation := "N/A"
			if class, exists := test.ing.Annotations[ingressClassKey]; exists {
				classAnnotation = class
			}
			t.Errorf("lbc.HasCorrectIngressClass(ing), lbc.ingressClass=%v, ing.Annotations['%v']=%v; got %v, expected %v",
				test.lbc.ingressClass, ingressClassKey, classAnnotation, result, test.expected)
		}
	}
}

func deepCopyWithIngressClass(obj interface{}, class string) interface{} {
	switch obj := obj.(type) {
	case *conf_v1.VirtualServer:
		objCopy := obj.DeepCopy()
		objCopy.Spec.IngressClass = class
		return objCopy
	case *conf_v1.VirtualServerRoute:
		objCopy := obj.DeepCopy()
		objCopy.Spec.IngressClass = class
		return objCopy
	case *conf_v1.TransportServer:
		objCopy := obj.DeepCopy()
		objCopy.Spec.IngressClass = class
		return objCopy
	default:
		panic(fmt.Sprintf("unknown type %T", obj))
	}
}

func TestIngressClassForCustomResources(t *testing.T) {
	t.Parallel()
	ctrl := &LoadBalancerController{
		ingressClass: "nginx",
		Logger:       nl.LoggerFromContext(context.Background()),
	}

	tests := []struct {
		lbc             *LoadBalancerController
		objIngressClass string
		expected        bool
		msg             string
	}{
		{
			lbc:             ctrl,
			objIngressClass: "nginx",
			expected:        true,
			msg:             "Ingress Controller handles a resource that matches its IngressClass",
		},
		{
			lbc:             ctrl,
			objIngressClass: "",
			expected:        true,
			msg:             "Ingress Controller handles a resource with an empty IngressClass",
		},
		{
			lbc:             ctrl,
			objIngressClass: "gce",
			expected:        false,
			msg:             "Ingress Controller doesn't handle a resource that doesn't match its IngressClass",
		},
	}

	resources := []interface{}{
		&conf_v1.VirtualServer{},
		&conf_v1.VirtualServerRoute{},
		&conf_v1.TransportServer{},
	}

	for _, r := range resources {
		for _, test := range tests {
			obj := deepCopyWithIngressClass(r, test.objIngressClass)

			result := test.lbc.HasCorrectIngressClass(obj)
			if result != test.expected {
				t.Errorf("HasCorrectIngressClass() returned %v but expected %v for the case of %q for %T", result, test.expected, test.msg, obj)
			}
		}
	}
}

func TestComparePorts(t *testing.T) {
	t.Parallel()
	scenarios := []struct {
		sp       api_v1.ServicePort
		cp       api_v1.ContainerPort
		expected bool
	}{
		{
			// match TargetPort.strval and Protocol
			api_v1.ServicePort{
				TargetPort: intstr.FromString("name"),
				Protocol:   api_v1.ProtocolTCP,
			},
			api_v1.ContainerPort{
				Name:          "name",
				Protocol:      api_v1.ProtocolTCP,
				ContainerPort: 80,
			},
			true,
		},
		{
			// don't match Name and Protocol
			api_v1.ServicePort{
				Name:     "name",
				Protocol: api_v1.ProtocolTCP,
			},
			api_v1.ContainerPort{
				Name:          "name",
				Protocol:      api_v1.ProtocolTCP,
				ContainerPort: 80,
			},
			false,
		},
		{
			// TargetPort intval mismatch, don't match by TargetPort.Name
			api_v1.ServicePort{
				Name:       "name",
				TargetPort: intstr.FromInt(80),
			},
			api_v1.ContainerPort{
				Name:          "name",
				ContainerPort: 81,
			},
			false,
		},
		{
			// match by TargetPort intval
			api_v1.ServicePort{
				TargetPort: intstr.IntOrString{
					IntVal: 80,
				},
			},
			api_v1.ContainerPort{
				ContainerPort: 80,
			},
			true,
		},
		{
			// Fall back on ServicePort.Port if TargetPort is empty
			api_v1.ServicePort{
				Name: "name",
				Port: 80,
			},
			api_v1.ContainerPort{
				Name:          "name",
				ContainerPort: 80,
			},
			true,
		},
		{
			// TargetPort intval mismatch
			api_v1.ServicePort{
				TargetPort: intstr.FromInt(80),
			},
			api_v1.ContainerPort{
				ContainerPort: 81,
			},
			false,
		},
		{
			// don't match empty ports
			api_v1.ServicePort{},
			api_v1.ContainerPort{},
			false,
		},
	}

	for _, scen := range scenarios {
		if scen.expected != compareContainerPortAndServicePort(scen.cp, scen.sp) {
			t.Errorf("Expected: %v, ContainerPort: %v, ServicePort: %v", scen.expected, scen.cp, scen.sp)
		}
	}
}

func TestFindProbeForPods(t *testing.T) {
	t.Parallel()
	pods := []*api_v1.Pod{
		{
			Spec: api_v1.PodSpec{
				Containers: []api_v1.Container{
					{
						ReadinessProbe: &api_v1.Probe{
							ProbeHandler: api_v1.ProbeHandler{
								HTTPGet: &api_v1.HTTPGetAction{
									Path: "/",
									Host: "asdf.com",
									Port: intstr.IntOrString{
										IntVal: 80,
									},
								},
							},
							PeriodSeconds: 42,
						},
						Ports: []api_v1.ContainerPort{
							{
								Name:          "name",
								ContainerPort: 80,
								Protocol:      api_v1.ProtocolTCP,
								HostIP:        "1.2.3.4",
							},
						},
					},
				},
			},
		},
	}
	svcPort := api_v1.ServicePort{
		TargetPort: intstr.FromInt(80),
	}
	probe := findProbeForPods(pods, &svcPort)
	if probe == nil || probe.PeriodSeconds != 42 {
		t.Errorf("ServicePort.TargetPort as int match failed: %+v", probe)
	}

	svcPort = api_v1.ServicePort{
		TargetPort: intstr.FromString("name"),
		Protocol:   api_v1.ProtocolTCP,
	}
	probe = findProbeForPods(pods, &svcPort)
	if probe == nil || probe.PeriodSeconds != 42 {
		t.Errorf("ServicePort.TargetPort as string failed: %+v", probe)
	}

	svcPort = api_v1.ServicePort{
		TargetPort: intstr.FromInt(80),
		Protocol:   api_v1.ProtocolTCP,
	}
	probe = findProbeForPods(pods, &svcPort)
	if probe == nil || probe.PeriodSeconds != 42 {
		t.Errorf("ServicePort.TargetPort as int failed: %+v", probe)
	}

	svcPort = api_v1.ServicePort{
		Port: 80,
	}
	probe = findProbeForPods(pods, &svcPort)
	if probe == nil || probe.PeriodSeconds != 42 {
		t.Errorf("ServicePort.Port should match if TargetPort is not set: %+v", probe)
	}

	svcPort = api_v1.ServicePort{
		TargetPort: intstr.FromString("wrong_name"),
	}
	probe = findProbeForPods(pods, &svcPort)
	if probe != nil {
		t.Errorf("ServicePort.TargetPort should not have matched string: %+v", probe)
	}

	svcPort = api_v1.ServicePort{
		TargetPort: intstr.FromInt(22),
	}
	probe = findProbeForPods(pods, &svcPort)
	if probe != nil {
		t.Errorf("ServicePort.TargetPort should not have matched int: %+v", probe)
	}

	svcPort = api_v1.ServicePort{
		Port: 22,
	}
	probe = findProbeForPods(pods, &svcPort)
	if probe != nil {
		t.Errorf("ServicePort.Port mismatch: %+v", probe)
	}
}

func TestGetServicePortForIngressPort(t *testing.T) {
	t.Parallel()
	fakeClient := fake.NewClientset()

	cnf := configs.NewConfigurator(configs.ConfiguratorParams{
		NginxManager:            &nginx.LocalManager{},
		StaticCfgParams:         &configs.StaticConfigParams{},
		Config:                  &configs.ConfigParams{},
		TemplateExecutor:        &version1.TemplateExecutor{},
		TemplateExecutorV2:      &version2.TemplateExecutor{},
		LatencyCollector:        nil,
		LabelUpdater:            nil,
		IsPlus:                  false,
		IsWildcardEnabled:       false,
		IsPrometheusEnabled:     false,
		IsLatencyMetricsEnabled: false,
	})
	lbc := LoadBalancerController{
		client:           fakeClient,
		ingressClass:     "nginx",
		configurator:     cnf,
		metricsCollector: collectors.NewControllerFakeCollector(),
		Logger:           nl.LoggerFromContext(context.Background()),
	}
	svc := api_v1.Service{
		TypeMeta: meta_v1.TypeMeta{},
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "coffee-svc",
			Namespace: "default",
		},
		Spec: api_v1.ServiceSpec{
			Ports: []api_v1.ServicePort{
				{
					Name:       "foo",
					Port:       80,
					TargetPort: intstr.FromInt(22),
				},
			},
		},
		Status: api_v1.ServiceStatus{},
	}
	backendPort := networking.ServiceBackendPort{
		Name: "foo",
	}
	svcPort := lbc.getServicePortForIngressPort(backendPort, &svc)
	if svcPort == nil || svcPort.Port != 80 {
		t.Errorf("TargetPort string match failed: %+v", svcPort)
	}

	backendPort = networking.ServiceBackendPort{
		Number: 80,
	}
	svcPort = lbc.getServicePortForIngressPort(backendPort, &svc)
	if svcPort == nil || svcPort.Port != 80 {
		t.Errorf("TargetPort int match failed: %+v", svcPort)
	}

	backendPort = networking.ServiceBackendPort{
		Number: 22,
	}
	svcPort = lbc.getServicePortForIngressPort(backendPort, &svc)
	if svcPort != nil {
		t.Errorf("Mismatched ints should not return port: %+v", svcPort)
	}
	backendPort = networking.ServiceBackendPort{
		Name: "bar",
	}
	svcPort = lbc.getServicePortForIngressPort(backendPort, &svc)
	if svcPort != nil {
		t.Errorf("Mismatched strings should not return port: %+v", svcPort)
	}
}

func TestFormatWarningsMessages(t *testing.T) {
	t.Parallel()
	warnings := []string{"Test warning", "Test warning 2"}

	expected := "Test warning; Test warning 2"
	result := formatWarningMessages(warnings)

	if result != expected {
		t.Errorf("formatWarningMessages(%v) returned %v but expected %v", warnings, result, expected)
	}
}

func TestGetEndpointsFromEndpointSlices_DuplicateEndpointsInOneEndpointSlice(t *testing.T) {
	t.Parallel()
	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}

	endpointReady := true

	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
		expectedEndpoints []podEndpoint
	}{
		{
			desc: "duplicate endpoints in an endpointslice",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       80,
							TargetPort: intstr.FromInt(8080),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err != nil {
				t.Fatal(err)
			}
			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("lbc.getEndpointsForPortFromEndpointSlices() got %v, want %v",
					gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointsFromEndpointSlices_TwoDifferentEndpointsInOnEndpointSlice(t *testing.T) {
	t.Parallel()
	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}
	endpointReady := true

	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
		expectedEndpoints []podEndpoint
	}{
		{
			desc: "two different endpoints in one endpoint slice",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       80,
							TargetPort: intstr.FromInt(8080),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
				},
				{
					Address: "5.6.7.8:8080",
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err != nil {
				t.Fatal(err)
			}
			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("lbc.getEndpointsForPortFromEndpointSlices() got %v, want %v",
					gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointsFromEndpointSlices_DuplicateEndpointsAcrossTwoEndpointSlices(t *testing.T) {
	t.Parallel()
	endpointPort := int32(8080)

	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}

	endpointReady := true

	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
		expectedEndpoints []podEndpoint
	}{
		{
			desc: "duplicate endpoints across two endpointslices",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       80,
							TargetPort: intstr.FromInt(8080),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
				},
				{
					Address: "5.6.7.8:8080",
				},
				{
					Address: "10.0.0.1:8080",
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
						{
							Addresses: []string{
								"10.0.0.1",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err != nil {
				t.Fatal(err)
			}
			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("lbc.getEndpointsForPortFromEndpointSlices() got %v, want %v",
					gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointsFromEndpointSlices_TwoDifferentEndpointsInOnEndpointSliceOneEndpointNotReady(t *testing.T) {
	t.Parallel()
	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}
	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
		expectedEndpoints []podEndpoint
	}{
		{
			desc: "two different endpoints in one endpoint slice",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       80,
							TargetPort: intstr.FromInt(8080),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(false),
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err != nil {
				t.Fatal(err)
			}
			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("lbc.getEndpointsForPortFromEndpointSlices() got %v, want %v",
					gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointsFromEndpointSlices_TwoDifferentEndpointsAcrossTwoEndpointSlicesOneEndpointNotReady(t *testing.T) {
	t.Parallel()
	endpointPort := int32(8080)

	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}

	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
		expectedEndpoints []podEndpoint
	}{
		{
			desc: "duplicate endpoints across two endpointslices",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       80,
							TargetPort: intstr.FromInt(8080),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
					},
				},
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"10.0.0.1",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(false),
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err != nil {
				t.Fatal(err)
			}
			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("lbc.getEndpointsForPortFromEndpointSlices() got %v, want %v",
					gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointsFromEndpointSlices_ErrorsOnInvalidTargetPort(t *testing.T) {
	t.Parallel()
	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}

	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
	}{
		{
			desc: "Target Port should be 0",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       0,
							TargetPort: intstr.FromInt(0),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
						},
						{
							Addresses: []string{
								"5.6.7.8",
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			_, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err == nil {
				t.Logf("%s but was %+v\n", test.desc, test.svc.Spec.Ports[0].TargetPort.IntVal)
				t.Fatal("want error, got nil")
			}
		})
	}
}

func TestGetEndpointsFromEndpointSlices_ErrorsOnNoEndpointSlicesFound(t *testing.T) {
	t.Parallel()
	lbc := LoadBalancerController{
		isNginxPlus: true,
		Logger:      nl.LoggerFromContext(context.Background()),
	}

	backendServicePort := networking.ServiceBackendPort{
		Number: 8080,
		Name:   "foo",
	}

	tests := []struct {
		desc              string
		svc               api_v1.Service
		svcEndpointSlices []discovery_v1.EndpointSlice
	}{
		{
			desc: "No EndpointSlices should be found",
			svc: api_v1.Service{
				TypeMeta: meta_v1.TypeMeta{},
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "coffee-svc",
					Namespace: "default",
				},
				Spec: api_v1.ServiceSpec{
					Ports: []api_v1.ServicePort{
						{
							Name:       "foo",
							Port:       80,
							TargetPort: intstr.FromInt(8080),
						},
					},
				},
				Status: api_v1.ServiceStatus{},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			_, err := lbc.getEndpointsForPortFromEndpointSlices(test.svcEndpointSlices, backendServicePort, &test.svc)
			if err == nil {
				t.Logf("%s but got %+v\n", test.desc, test.svcEndpointSlices)
				t.Fatal("want error, got nil")
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindOnePodInOneEndpointSlice(t *testing.T) {
	t.Parallel()
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "find one pod in one endpointslice",
			targetPort: 8080,
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_GetsEndpointsOnNilValues(t *testing.T) {
	t.Parallel()
	boolPointer := func(b bool) *bool { return &b }

	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		want              []podEndpoint
	}{
		{
			desc:       "no endpoints selected on nil endpoint port",
			targetPort: 8080,
			want:       nil,
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: nil,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
					},
				},
			},
		},
		{
			desc:       "no endpoints selected on nil endpoint condition",
			targetPort: 8080,
			want:       nil,
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: nil,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			got := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)
			if !cmp.Equal(got, test.want) {
				t.Error(cmp.Diff(got, test.want))
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindOnePodInTwoEndpointSlicesWithDuplicateEndpoints(t *testing.T) {
	t.Parallel()
	endpointPort := int32(8080)
	endpointReady := true
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "find one pod in two endpointslices with duplicate endpoints",
			targetPort: 8080,
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindTwoPodsInOneEndpointSlice(t *testing.T) {
	t.Parallel()
	endpointReady := true
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "find two pods in one endpointslice",
			targetPort: 8080,
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
				{
					Address: "5.6.7.8:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "5.6.7.8",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindTwoPodsInTwoEndpointSlices(t *testing.T) {
	t.Parallel()
	endpointPort := int32(8080)
	endpointReady := true
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "find two pods in two endpointslices",
			targetPort: 8080,
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
				{
					Address: "5.6.7.8:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "5.6.7.8",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: &endpointReady,
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindOnePodEndpointInOneEndpointSliceWithOneEndpointNotReady(t *testing.T) {
	t.Parallel()
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "find two pods in one endpointslice",
			targetPort: 8080,
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "5.6.7.8",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(false),
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindOnePodEndpointInTwoEndpointSlicesWithOneEndpointNotReady(t *testing.T) {
	t.Parallel()
	endpointPort := int32(8080)
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "find two pods in two endpointslices",
			targetPort: 8080,
			expectedEndpoints: []podEndpoint{
				{
					Address: "1.2.3.4:8080",
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: "deployment",
						OwnerName: "deploy-1",
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "5.6.7.8",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
					},
				},
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: &endpointPort,
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"5.6.7.8",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(false),
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_FindNoPods(t *testing.T) {
	t.Parallel()
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:              "find no pods",
			targetPort:        8080,
			expectedEndpoints: nil,
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
			},
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"5.4.3.2",
							},
							Conditions: discovery_v1.EndpointConditions{
								Ready: new(true),
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_TargetPortMismatch(t *testing.T) {
	t.Parallel()
	boolPointer := func(b bool) *bool { return &b }
	tests := []struct {
		desc              string
		targetPort        int32
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			desc:       "targetPort mismatch",
			targetPort: 21,
			svcEndpointSlices: []discovery_v1.EndpointSlice{
				{
					Ports: []discovery_v1.EndpointPort{
						{
							Port: new(int32(8080)),
						},
					},
					Endpoints: []discovery_v1.Endpoint{
						{
							Addresses: []string{
								"1.2.3.4",
							},
						},
					},
				},
			},
			pods: []*api_v1.Pod{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						OwnerReferences: []meta_v1.OwnerReference{
							{
								Kind:       "Deployment",
								Name:       "deploy-1",
								Controller: boolPointer(true),
							},
						},
					},
					Status: api_v1.PodStatus{
						PodIP: "1.2.3.4",
					},
				},
			},
			expectedEndpoints: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(test.targetPort, test.pods, test.svcEndpointSlices, nil)

			if result := unorderedEqual(gotEndpoints, test.expectedEndpoints); !result {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointSlicesBySubselectedPods_TopologyHints(t *testing.T) {
	t.Parallel()

	makePod := func(ip string) *api_v1.Pod {
		return &api_v1.Pod{Status: api_v1.PodStatus{PodIP: ip}}
	}
	makeEndpoint := func(ip, zone string) discovery_v1.Endpoint {
		return discovery_v1.Endpoint{
			Addresses:  []string{ip},
			Conditions: discovery_v1.EndpointConditions{Ready: new(true)},
			Hints:      &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: zone}}},
		}
	}
	makeSlices := func(endpoints ...discovery_v1.Endpoint) []discovery_v1.EndpointSlice {
		return []discovery_v1.EndpointSlice{
			{
				Ports:     []discovery_v1.EndpointPort{{Port: new(int32(8080))}},
				Endpoints: endpoints,
			},
		}
	}

	stable1 := makeEndpoint("10.0.0.1", "zone-a")
	stable2 := makeEndpoint("10.0.0.2", "zone-a")
	canaryB := makeEndpoint("10.0.0.3", "zone-b")
	canaryA := makeEndpoint("10.0.0.4", "zone-a")

	tests := []struct {
		desc              string
		svcEndpointSlices []discovery_v1.EndpointSlice
		pods              []*api_v1.Pod
		expectedEndpoints []podEndpoint
	}{
		{
			// The Service has same-zone endpoints, but none of them are
			// subselected. Topology must be evaluated against the subselected
			// set, so the fallback fires and the canary is used.
			desc:              "subselected pod only in another zone falls back to it",
			svcEndpointSlices: makeSlices(stable1, stable2, canaryB),
			pods:              []*api_v1.Pod{makePod("10.0.0.3")},
			expectedEndpoints: []podEndpoint{{Address: "10.0.0.3:8080"}},
		},
		{
			desc:              "subselected pods in multiple zones prefer the controller zone",
			svcEndpointSlices: makeSlices(stable1, stable2, canaryB, canaryA),
			pods:              []*api_v1.Pod{makePod("10.0.0.3"), makePod("10.0.0.4")},
			expectedEndpoints: []podEndpoint{{Address: "10.0.0.4:8080"}},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()
			applyHints := func(eps []discovery_v1.Endpoint) []discovery_v1.Endpoint {
				filtered, _ := filterEndpointsByTopologyHints(eps, "node-1", "zone-a")
				return filtered
			}
			gotEndpoints := getEndpointsFromEndpointSlicesForSubselectedPods(8080, test.pods, test.svcEndpointSlices, applyHints)
			if !unorderedEqual(gotEndpoints, test.expectedEndpoints) {
				t.Errorf("getEndpointsFromEndpointSlicesForSubselectedPods() = got %v, want %v", gotEndpoints, test.expectedEndpoints)
			}
		})
	}
}

func TestGetEndpointsForPortFromEndpointSlices_TopologyHints(t *testing.T) {
	t.Parallel()

	makeEndpoint := func(ip, zone string) discovery_v1.Endpoint {
		return discovery_v1.Endpoint{
			Addresses:  []string{ip},
			Conditions: discovery_v1.EndpointConditions{Ready: new(true)},
			Hints:      &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: zone}}},
		}
	}

	svc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "coffee-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Ports: []api_v1.ServicePort{{Name: "foo", Port: 80, TargetPort: intstr.FromInt(8080)}},
		},
	}
	endpointSlices := []discovery_v1.EndpointSlice{
		{
			Ports: []discovery_v1.EndpointPort{{Port: new(int32(8080))}},
			Endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", "zone-a"),
				makeEndpoint("10.0.0.2", "zone-b"),
			},
		},
	}

	tests := []struct {
		desc                 string
		topologyAwareRouting bool
		want                 []podEndpoint
	}{
		{
			desc:                 "topology-aware routing enabled uses same-zone endpoints",
			topologyAwareRouting: true,
			want:                 []podEndpoint{{Address: "10.0.0.1:8080"}},
		},
		{
			desc:                 "topology-aware routing disabled ignores hints",
			topologyAwareRouting: false,
			want:                 []podEndpoint{{Address: "10.0.0.1:8080"}, {Address: "10.0.0.2:8080"}},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()
			lbc := LoadBalancerController{
				Logger:               nl.LoggerFromContext(context.Background()),
				metadata:             controllerMetadata{nodeName: "node-1", zone: "zone-a"},
				topologyAwareRouting: test.topologyAwareRouting,
			}

			got, err := lbc.getEndpointsForPortFromEndpointSlices(endpointSlices, networking.ServiceBackendPort{Name: "foo"}, svc)
			if err != nil {
				t.Fatal(err)
			}
			if !unorderedEqual(got, test.want) {
				t.Errorf("lbc.getEndpointsForPortFromEndpointSlices() got %v, want %v", got, test.want)
			}
		})
	}
}

func TestApplyTopologyHints(t *testing.T) {
	t.Parallel()

	svc := &api_v1.Service{ObjectMeta: meta_v1.ObjectMeta{Name: "coffee-svc", Namespace: "default"}}
	endpoints := []discovery_v1.Endpoint{
		{
			Addresses:  []string{"10.0.0.1"},
			Conditions: discovery_v1.EndpointConditions{Ready: new(true)},
			Hints:      &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "zone-a"}}},
		},
		{
			Addresses:  []string{"10.0.0.2"},
			Conditions: discovery_v1.EndpointConditions{Ready: new(true)},
			Hints:      &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "zone-b"}}},
		},
	}

	tests := []struct {
		desc                 string
		topologyAwareRouting bool
		wantAddrs            []string
		wantLog              string
	}{
		{
			desc:                 "enabled filters and logs the chosen mode",
			topologyAwareRouting: true,
			wantAddrs:            []string{"10.0.0.1"},
			wantLog:              "PreferSameZone",
		},
		{
			desc:                 "disabled returns endpoints unchanged without logging",
			topologyAwareRouting: false,
			wantAddrs:            []string{"10.0.0.1", "10.0.0.2"},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			lbc := LoadBalancerController{
				Logger:               slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})),
				metadata:             controllerMetadata{nodeName: "node-1", zone: "zone-a"},
				topologyAwareRouting: test.topologyAwareRouting,
			}

			got := lbc.applyTopologyHints(svc, 8080, endpoints)
			gotAddrs := make([]string, 0, len(got))
			for _, ep := range got {
				gotAddrs = append(gotAddrs, ep.Addresses...)
			}
			if !slices.Equal(slices.Sorted(slices.Values(gotAddrs)), test.wantAddrs) {
				t.Errorf("applyTopologyHints() = %v, want %v", gotAddrs, test.wantAddrs)
			}
			if test.wantLog == "" && buf.Len() > 0 {
				t.Errorf("applyTopologyHints() logged %q, want no log output", buf.String())
			}
			if test.wantLog != "" && !strings.Contains(buf.String(), test.wantLog) {
				t.Errorf("applyTopologyHints() log %q does not contain %q", buf.String(), test.wantLog)
			}
		})
	}
}

func unorderedEqual(got, want []podEndpoint) bool {
	if len(got) != len(want) {
		return false
	}
	exists := make(map[string]bool)
	for _, value := range got {
		exists[value.Address] = true
	}
	for _, value := range want {
		if !exists[value.Address] {
			return false
		}
	}
	return true
}

func TestFilterEndpointsByTopologyHints(t *testing.T) {
	t.Parallel()

	ready := true
	makeEndpoint := func(addr string, hints *discovery_v1.EndpointHints) discovery_v1.Endpoint {
		return discovery_v1.Endpoint{
			Addresses:  []string{addr},
			Conditions: discovery_v1.EndpointConditions{Ready: &ready},
			Hints:      hints,
		}
	}

	tests := []struct {
		desc      string
		endpoints []discovery_v1.Endpoint
		nodeName  string
		zone      string
		expected  []string
		mode      string
	}{
		{
			desc: "empty node and zone returns all",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}}}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}}}),
			},
			nodeName: "",
			zone:     "",
			expected: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			desc: "no hints on any endpoint returns all",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", nil),
				makeEndpoint("10.0.0.2", nil),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			desc: "zone hints match our zone returns subset",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}}}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}}}),
				makeEndpoint("10.0.0.3", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}}}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.3"},
			mode:     "PreferSameZone",
		},
		{
			desc: "no zone hints match falls back to all",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}}}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2b"}}}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			desc: "multi-zone hint includes our zone",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}, {Name: "us-west-2a"}}}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}}}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1"},
			mode:     "PreferSameZone",
		},
		{
			desc: "node hints take priority over zone hints",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-1"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}},
				}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-2"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}},
				}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1"},
			mode:     "PreferSameNode",
		},
		{
			desc: "node hints present but no match falls back to zone hints",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-3"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}},
				}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-4"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}},
				}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2"},
			mode:     "PreferSameZone",
		},
		{
			desc: "neither node nor zone hints match falls back to all",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-3"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}},
				}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-4"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-west-2b"}},
				}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			desc: "empty ForZones treated as no hints",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			// Hints are written by the EndpointSlice controller, so during a
			// rollout some endpoints may not have them yet. Like kube-proxy, we
			// must not filter unless every endpoint is hinted.
			desc: "partially zone-hinted endpoints are not filtered",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", nil),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}}}),
				makeEndpoint("10.0.0.3", nil),
				makeEndpoint("10.0.0.4", nil),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"},
		},
		{
			desc: "partially node-hinted endpoints are not filtered",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", nil),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForNodes: []discovery_v1.ForNode{{Name: "node-1"}}}),
				makeEndpoint("10.0.0.3", nil),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"},
		},
		{
			desc: "partially hinted endpoints with no match are not filtered",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", nil),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}}}),
				makeEndpoint("10.0.0.3", nil),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"},
		},
		{
			desc: "node hints on only some endpoints fall through to zone hints present on all",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{
					ForNodes: []discovery_v1.ForNode{{Name: "node-1"}},
					ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}},
				}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{
					ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}},
				}),
				makeEndpoint("10.0.0.3", &discovery_v1.EndpointHints{
					ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}},
				}),
			},
			nodeName: "node-1",
			zone:     "us-east-1a",
			expected: []string{"10.0.0.1", "10.0.0.2"},
			mode:     "PreferSameZone",
		},
		{
			desc: "zone hints on all endpoints but controller zone unknown returns all",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-east-1a"}}}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForZones: []discovery_v1.ForZone{{Name: "us-west-2a"}}}),
			},
			nodeName: "node-1",
			zone:     "",
			expected: []string{"10.0.0.1", "10.0.0.2"},
		},
		{
			desc: "node hints on all endpoints with only node name known returns same-node subset",
			endpoints: []discovery_v1.Endpoint{
				makeEndpoint("10.0.0.1", &discovery_v1.EndpointHints{ForNodes: []discovery_v1.ForNode{{Name: "node-1"}}}),
				makeEndpoint("10.0.0.2", &discovery_v1.EndpointHints{ForNodes: []discovery_v1.ForNode{{Name: "node-2"}}}),
			},
			nodeName: "node-1",
			zone:     "",
			expected: []string{"10.0.0.1"},
			mode:     "PreferSameNode",
		},
		{
			desc:      "no endpoints returns none",
			endpoints: nil,
			nodeName:  "node-1",
			zone:      "us-east-1a",
			expected:  []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()
			got, mode := filterEndpointsByTopologyHints(test.endpoints, test.nodeName, test.zone)
			if mode != test.mode {
				t.Errorf("filterEndpointsByTopologyHints() mode = %q, want %q", mode, test.mode)
			}
			gotAddrs := make([]string, 0, len(got))
			for _, ep := range got {
				gotAddrs = append(gotAddrs, ep.Addresses...)
			}
			sort.Strings(gotAddrs)
			expected := slices.Sorted(slices.Values(test.expected))
			if !slices.Equal(gotAddrs, expected) {
				t.Errorf("filterEndpointsByTopologyHints() = %v, want %v", gotAddrs, test.expected)
			}
		})
	}
}

func TestGetStatusFromEventTitle(t *testing.T) {
	t.Parallel()
	tests := []struct {
		eventTitle string
		expected   string
	}{
		{
			eventTitle: "",
			expected:   "",
		},
		{
			eventTitle: "AddedOrUpdatedWithError",
			expected:   "Invalid",
		},
		{
			eventTitle: "Rejected",
			expected:   "Invalid",
		},
		{
			eventTitle: "NoVirtualServersFound",
			expected:   "Invalid",
		},
		{
			eventTitle: "Missing Secret",
			expected:   "Invalid",
		},
		{
			eventTitle: "UpdatedWithError",
			expected:   "Invalid",
		},
		{
			eventTitle: "AddedOrUpdatedWithWarning",
			expected:   "Warning",
		},
		{
			eventTitle: "UpdatedWithWarning",
			expected:   "Warning",
		},
		{
			eventTitle: "AddedOrUpdated",
			expected:   "Valid",
		},
		{
			eventTitle: "Updated",
			expected:   "Valid",
		},
		{
			eventTitle: "New State",
			expected:   "",
		},
	}

	for _, test := range tests {
		result := getStatusFromEventTitle(test.eventTitle)
		if result != test.expected {
			t.Errorf("getStatusFromEventTitle(%v) returned %v but expected %v", test.eventTitle, result, test.expected)
		}
	}
}

func TestLatestEventEmittedByIngressController(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	event := func(name string, reportingController string, created time.Time, lastSeen time.Time) api_v1.Event {
		return api_v1.Event{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:              name,
				CreationTimestamp: meta_v1.NewTime(created),
			},
			LastTimestamp:       meta_v1.NewTime(lastSeen),
			Reason:              "AddedOrUpdated",
			ReportingController: reportingController,
		}
	}

	tests := []struct {
		name          string
		events        []api_v1.Event
		expectedName  string
		expectedFound bool
	}{
		{
			name:          "no events",
			events:        nil,
			expectedFound: false,
		},
		{
			name:          "only third-party events",
			events:        []api_v1.Event{event("kyverno", "kyverno-admission", baseTime, baseTime)},
			expectedFound: false,
		},
		{
			name: "third-party event is the most recent",
			events: []api_v1.Event{
				event("nic", EventReporterName, baseTime.Add(-10*time.Hour), baseTime.Add(-10*time.Hour)),
				event("kyverno", "kyverno-admission", baseTime, baseTime),
			},
			expectedName:  "nic",
			expectedFound: true,
		},
		{
			name: "several NIC events",
			events: []api_v1.Event{
				event("nic-old", EventReporterName, baseTime.Add(-2*time.Minute), baseTime.Add(-2*time.Minute)),
				event("nic-new", EventReporterName, baseTime, baseTime),
				event("nic-mid", EventReporterName, baseTime.Add(-1*time.Minute), baseTime.Add(-1*time.Minute)),
			},
			expectedName:  "nic-new",
			expectedFound: true,
		},
		{
			name: "re-emitted NIC event created before a newer NIC event",
			events: []api_v1.Event{
				event("nic-valid", EventReporterName, baseTime.Add(-10*time.Minute), baseTime),
				event("nic-error", EventReporterName, baseTime.Add(-5*time.Minute), baseTime.Add(-5*time.Minute)),
			},
			expectedName:  "nic-valid",
			expectedFound: true,
		},
		{
			name: "two NIC events in the same second",
			events: []api_v1.Event{
				event("nic-warning", EventReporterName, baseTime, baseTime),
				event("nic-valid", EventReporterName, baseTime, baseTime),
			},
			expectedName:  "nic-valid",
			expectedFound: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			latestEvent, found := latestEventEmittedByIngressController(tc.events)
			if found != tc.expectedFound {
				t.Fatalf("expected found %v, got %v", tc.expectedFound, found)
			}
			if found && latestEvent.Name != tc.expectedName {
				t.Errorf("expected event %q, got %q", tc.expectedName, latestEvent.Name)
			}
		})
	}
}

func TestGetPoliciesGlobalWatch(t *testing.T) {
	t.Parallel()
	validPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-policy",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			AccessControl: &conf_v1.AccessControl{
				Allow: []string{"127.0.0.1"},
			},
		},
	}

	validPolicyIngressClass := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-policy-ingress-class",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			IngressClass: "test-class",
			AccessControl: &conf_v1.AccessControl{
				Allow: []string{"127.0.0.1"},
			},
		},
	}

	invalidPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-policy",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{},
	}

	// getPolicies reads Configuration.policies (a task-ordered store written by
	// syncPolicy), not the policy informer cache, so seeding happens via
	// AddOrUpdatePolicy rather than a fake lister GetByKeyFunc. nsi[""] is still
	// needed: getNamespacedInformer's nil check ("is this namespace watched?")
	// is independent of where the policy data itself comes from.
	conf := NewConfiguration(func(interface{}) bool { return true }, false, false, false, nil, nil, nil, false, false, false, false, false, false)
	conf.AddOrUpdatePolicy(validPolicy)
	conf.AddOrUpdatePolicy(validPolicyIngressClass)
	conf.AddOrUpdatePolicy(invalidPolicy)

	nsi := make(map[string]*namespacedInformer)
	nsi[""] = &namespacedInformer{}

	lbc := LoadBalancerController{
		isNginxPlus:         true,
		namespacedInformers: registryFrom(nsi),
		Logger:              nl.LoggerFromContext(context.Background()),
		configuration:       conf,
	}

	policyRefs := []conf_v1.PolicyReference{
		{
			Name: "valid-policy",
			// Namespace is implicit here
		},
		{
			Name:      "invalid-policy",
			Namespace: "default",
		},
		{
			Name:      "valid-policy", // doesn't exist
			Namespace: "nginx-ingress",
		},
		{
			Name:      "some-policy",   // doesn't exist either; Configuration.policies is a
			Namespace: "nginx-ingress", // plain map lookup, so there's no distinct lister-error path anymore
		},
		{
			Name:      "valid-policy-ingress-class",
			Namespace: "default",
		},
	}

	expectedPolicies := []*conf_v1.Policy{validPolicy}
	expectedErrors := []error{
		errors.New("policy default/invalid-policy is invalid: spec: Invalid value: \"\": must specify exactly one of: `accessControl`, `rateLimit`, `connectionLimit`, `ingressMTLS`, `egressMTLS`, `basicAuth`, `apiKey`, `cache`, `cors`, `externalAuth`, `hsts`, `jwt`, `oidc`, `oidcNative`, `waf`"),
		errors.New("policy nginx-ingress/valid-policy doesn't exist"),
		errors.New("policy nginx-ingress/some-policy doesn't exist"),
		errors.New("referenced policy default/valid-policy-ingress-class has incorrect ingress class: test-class (controller ingress class: )"),
	}

	result, errors := lbc.getPolicies(policyRefs, "default")
	if !reflect.DeepEqual(result, expectedPolicies) {
		t.Errorf("lbc.getPolicies() returned \n%v but \nexpected %v", result, expectedPolicies)
	}
	if diff := cmp.Diff(expectedErrors, errors, cmp.Comparer(errorComparer)); diff != "" {
		t.Errorf("lbc.getPolicies() mismatch (-want +got):\n%s", diff)
	}
}

func TestGetPoliciesNamespacedWatch(t *testing.T) {
	t.Parallel()
	validPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-policy",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			AccessControl: &conf_v1.AccessControl{
				Allow: []string{"127.0.0.1"},
			},
		},
	}

	validPolicyIngressClass := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-policy-ingress-class",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			IngressClass: "test-class",
			AccessControl: &conf_v1.AccessControl{
				Allow: []string{"127.0.0.1"},
			},
		},
	}

	invalidPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-policy",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{},
	}

	// getPolicies reads Configuration.policies (a task-ordered store written by
	// syncPolicy), not the policy informer cache — see the matching comment in
	// TestGetPoliciesGlobalWatch.
	conf := NewConfiguration(func(interface{}) bool { return true }, false, false, false, nil, nil, nil, false, false, false, false, false, false)
	conf.AddOrUpdatePolicy(validPolicy)
	conf.AddOrUpdatePolicy(validPolicyIngressClass)
	conf.AddOrUpdatePolicy(invalidPolicy)

	nsi := make(map[string]*namespacedInformer)
	// simulate a watch of the default namespace
	nsi["default"] = &namespacedInformer{}

	lbc := LoadBalancerController{
		isNginxPlus:         true,
		namespacedInformers: registryFrom(nsi),
		Logger:              nl.LoggerFromContext(context.Background()),
		configuration:       conf,
	}

	policyRefs := []conf_v1.PolicyReference{
		{
			Name: "valid-policy",
			// Namespace is implicit here
		},
		{
			Name:      "invalid-policy",
			Namespace: "default",
		},
		{
			Name:      "valid-policy",  // doesn't exist
			Namespace: "nginx-ingress", // not watched
		},
		{
			Name:      "valid-policy-ingress-class",
			Namespace: "default",
		},
	}

	expectedPolicies := []*conf_v1.Policy{validPolicy}
	expectedErrors := []error{
		errors.New("policy default/invalid-policy is invalid: spec: Invalid value: \"\": must specify exactly one of: `accessControl`, `rateLimit`, `connectionLimit`, `ingressMTLS`, `egressMTLS`, `basicAuth`, `apiKey`, `cache`, `cors`, `externalAuth`, `hsts`, `jwt`, `oidc`, `oidcNative`, `waf`"),
		errors.New("failed to get namespace nginx-ingress"),
		errors.New("referenced policy default/valid-policy-ingress-class has incorrect ingress class: test-class (controller ingress class: )"),
	}

	result, errors := lbc.getPolicies(policyRefs, "default")
	if !reflect.DeepEqual(result, expectedPolicies) {
		t.Errorf("lbc.getPolicies() returned \n%v but \nexpected %v", result, expectedPolicies)
	}
	if diff := cmp.Diff(expectedErrors, errors, cmp.Comparer(errorComparer)); diff != "" {
		t.Errorf("lbc.getPolicies() mismatch (-want +got):\n%s", diff)
	}
}

// noopServiceLister is a fakeStore that always reports "not found", used by the
// TestCreate{VirtualServer,Ingress}ExIgnoresUnprocessedPolicyChange tests below so
// generateExternalAuthEndpoints's Service lookup for the ExternalAuth policy fails
// gracefully (and is recorded as a warning) instead of nil-panicking on a namespacedInformer
// with no svcLister configured.
func noopServiceLister() cache.Store {
	return &fakeStore{cache.FakeCustomStore{
		GetByKeyFunc: func(_ string) (item interface{}, exists bool, err error) {
			return nil, false, nil
		},
	}}
}

// TestCreateVirtualServerExIgnoresUnprocessedPolicyChange pins the fix for the mixed
// VirtualServer/EndpointSlice hazard Copilot flagged on the PR introducing
// Configuration.policies (see its field doc): createVirtualServerEx must read a
// referenced Policy from the task-ordered Configuration.policies store, not the
// policy informer cache (policyLister) directly.
//
// Without that store, an EndpointSlice-triggered VirtualServer resync (via
// syncEndpointSlices -> UpdateEndpointsForVirtualServers -> createExtendedResources ->
// createVirtualServerEx) could observe a Policy edit the instant the watch delivered
// it — before the Policy's own syncPolicy task, possibly still queued behind this
// resync, has processed it. For an ExternalAuth policy that repoints AuthServiceName,
// that reproduces the same wrong-Service hazard as a VirtualServer upstream edit: the
// Plus upstream name (vs_exauth_<ns>_<pol>) doesn't encode the service, so a live API
// write computed from the new auth service would rebind an upstream still reachable
// under the old auth URI/TLS config.
//
// This simulates that race directly: the policy informer cache (policyLister) holds
// the new, not-yet-processed edit (auth-v2); Configuration.policies holds the value as
// of the last completed syncPolicy run (auth-v1). createVirtualServerEx must return
// auth-v1.
func TestCreateVirtualServerExIgnoresUnprocessedPolicyChange(t *testing.T) {
	t.Parallel()

	polApplied := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "auth-pol", Namespace: "default"},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/auth", AuthServiceName: "auth-v1"},
		},
	}
	polWatchedNotYetProcessed := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "auth-pol", Namespace: "default"},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/auth", AuthServiceName: "auth-v2"},
		},
	}

	policyLister := &fakeStore{cache.FakeCustomStore{
		GetByKeyFunc: func(key string) (item interface{}, exists bool, err error) {
			if key == "default/auth-pol" {
				return polWatchedNotYetProcessed, true, nil
			}
			return nil, false, nil
		},
	}}

	conf := NewConfiguration(func(interface{}) bool { return true }, false, false, false, nil, nil, nil, false, false, false, false, false, false)
	conf.AddOrUpdatePolicy(polApplied)

	lbc := LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"default": {policyLister: policyLister, svcLister: noopServiceLister()},
		}),
		areCustomResourcesEnabled: true,
		configuration:             conf,
		Logger:                    nl.LoggerFromContext(context.Background()),
	}

	vs := &conf_v1.VirtualServer{
		ObjectMeta: meta_v1.ObjectMeta{Name: "cafe", Namespace: "default"},
		Spec: conf_v1.VirtualServerSpec{
			Host:     "cafe.example.com",
			Policies: []conf_v1.PolicyReference{{Name: "auth-pol"}},
		},
	}

	vsEx := lbc.createVirtualServerEx(vs, nil, nil)

	got, ok := vsEx.Policies["default/auth-pol"]
	if !ok {
		t.Fatalf("VirtualServerEx.Policies missing default/auth-pol; got %+v", vsEx.Policies)
	}
	if want := "auth-v1"; got.Spec.ExternalAuth.AuthServiceName != want {
		t.Fatalf("createVirtualServerEx read an unprocessed Policy change from the informer cache: "+
			"AuthServiceName = %q, want %q (the last value applied by syncPolicy). A live Plus API write "+
			"computed from this would rebind vs_exauth_default_auth-pol to the new service while the "+
			"old route table is still live.", got.Spec.ExternalAuth.AuthServiceName, want)
	}
}

// TestCreateIngressExIgnoresUnprocessedPolicyChange is the Ingress counterpart to
// TestCreateVirtualServerExIgnoresUnprocessedPolicyChange — same hazard, same fix,
// via createIngressEx and the ing_<ns>_<ing>_exauth_<ns>_<pol> upstream name.
func TestCreateIngressExIgnoresUnprocessedPolicyChange(t *testing.T) {
	t.Parallel()

	polApplied := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "auth-pol", Namespace: "default"},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/auth", AuthServiceName: "auth-v1"},
		},
	}
	polWatchedNotYetProcessed := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "auth-pol", Namespace: "default"},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/auth", AuthServiceName: "auth-v2"},
		},
	}

	policyLister := &fakeStore{cache.FakeCustomStore{
		GetByKeyFunc: func(key string) (item interface{}, exists bool, err error) {
			if key == "default/auth-pol" {
				return polWatchedNotYetProcessed, true, nil
			}
			return nil, false, nil
		},
	}}

	conf := NewConfiguration(func(interface{}) bool { return true }, false, false, false, nil, nil, nil, false, false, false, false, false, false)
	conf.AddOrUpdatePolicy(polApplied)

	lbc := LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"default": {policyLister: policyLister, svcLister: noopServiceLister()},
		}),
		areCustomResourcesEnabled: true,
		configuration:             conf,
		Logger:                    nl.LoggerFromContext(context.Background()),
	}

	ing := createTestIngress("cafe-ingress", "cafe.example.com")
	ing.Annotations[configs.PoliciesAnnotation] = "auth-pol"

	ingEx := lbc.createIngressEx(ing, map[string]bool{"cafe.example.com": true}, nil)

	got, ok := ingEx.Policies["default/auth-pol"]
	if !ok {
		t.Fatalf("IngressEx.Policies missing default/auth-pol; got %+v", ingEx.Policies)
	}
	if want := "auth-v1"; got.Spec.ExternalAuth.AuthServiceName != want {
		t.Fatalf("createIngressEx read an unprocessed Policy change from the informer cache: "+
			"AuthServiceName = %q, want %q (the last value applied by syncPolicy). A live Plus API write "+
			"computed from this would rebind ing_default_cafe-ingress_exauth_default_auth-pol to the new "+
			"service while the old route table is still live.", got.Spec.ExternalAuth.AuthServiceName, want)
	}
}

func TestCreatePolicyMap(t *testing.T) {
	t.Parallel()
	policies := []*conf_v1.Policy{
		{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-1",
				Namespace: "default",
			},
		},
		{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-2",
				Namespace: "default",
			},
		},
		{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-1",
				Namespace: "default",
			},
		},
		{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-1",
				Namespace: "nginx-ingress",
			},
		},
	}

	expected := map[string]*conf_v1.Policy{
		"default/policy-1": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-1",
				Namespace: "default",
			},
		},
		"default/policy-2": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-2",
				Namespace: "default",
			},
		},
		"nginx-ingress/policy-1": {
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "policy-1",
				Namespace: "nginx-ingress",
			},
		},
	}

	result := createPolicyMap(policies)
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("createPolicyMap() returned \n%s but expected \n%s", policyMapToString(result), policyMapToString(expected))
	}
}

func TestCreateIngressEx_SetsWarningWhenReferencedPolicyMissing(t *testing.T) {
	t.Parallel()

	ing := createTestIngress("ing-with-missing-policy", "example.com")
	ing.Annotations[configs.PoliciesAnnotation] = "missing-policy"

	// getPolicies reads Configuration.policies, not the policy informer cache — see
	// TestGetPoliciesGlobalWatch. An empty store is enough: "missing-policy" was
	// never added, so GetPolicy returns nil and getPolicies reports "doesn't exist".
	lbc := LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"default": {},
		}),
		areCustomResourcesEnabled: true,
		configuration:             NewConfiguration(func(interface{}) bool { return true }, false, false, false, nil, nil, nil, false, false, false, false, false, false),
		Logger:                    nl.LoggerFromContext(context.Background()),
	}

	ingEx := lbc.createIngressEx(ing, map[string]bool{"example.com": true}, nil)
	if len(ingEx.PolicyWarnings) == 0 {
		t.Fatalf("expected policy warning when referenced policy is missing")
	}

	if !strings.Contains(ingEx.PolicyWarnings[0], "doesn't exist") {
		t.Fatalf("expected missing policy warning, got: %v", ingEx.PolicyWarnings[0])
	}

	ingConfig := NewRegularIngressConfiguration(ing)
	ingForEvent := mergeIngressPolicyWarnings(ingConfig, ingEx, nil)
	if len(ingForEvent.Warnings) == 0 {
		t.Fatalf("expected ingress warnings to include policy warning for event/status updates")
	}
}

func TestCreateIngressEx_SetsWarningWhenPoliciesAnnotationUsedWithoutCustomResources(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		annotation string
	}{
		{name: "nginx.org annotation", annotation: configs.PoliciesAnnotation},
		{name: "nginx.com annotation", annotation: configs.PoliciesAnnotationPlus},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ing := createTestIngress("ing-with-policy-no-crds", "example.com")
			ing.Annotations[tc.annotation] = "some-policy"

			lbc := LoadBalancerController{
				namespacedInformers: registryFrom(map[string]*namespacedInformer{
					"default": {},
				}),
				areCustomResourcesEnabled: false,
				Logger:                    nl.LoggerFromContext(context.Background()),
			}

			ingEx := lbc.createIngressEx(ing, map[string]bool{"example.com": true}, nil)
			if len(ingEx.PolicyWarnings) == 0 {
				t.Fatalf("expected warning when policies annotation is used without custom resources enabled")
			}

			if !strings.Contains(ingEx.PolicyWarnings[0], "custom resources are not enabled") {
				t.Fatalf("expected custom resources warning, got: %v", ingEx.PolicyWarnings[0])
			}

			ingConfig := NewRegularIngressConfiguration(ing)
			ingForEvent := mergeIngressPolicyWarnings(ingConfig, ingEx, nil)
			if len(ingForEvent.Warnings) == 0 {
				t.Fatalf("expected ingress warnings to surface for event/status updates")
			}
		})
	}
}

func TestCreateIngressEx_NoSpuriousWarningWhenTLSSecretNameEmpty(t *testing.T) {
	t.Parallel()

	// Ingress with a tls: block that has no secretName — relies on --wildcard-tls-secret.
	ing := createTestIngress("wildcard-tls-ingress", "example.com")
	ing.Spec.TLS = []networking.IngressTLS{
		{
			Hosts: []string{"example.com"},
			// SecretName intentionally absent — relying on wildcard TLS secret.
		},
	}

	tests := []struct {
		name              string
		wildcardTLSSecret string
	}{
		{
			name:              "wildcard TLS configured",
			wildcardTLSSecret: "default/wildcard-tls-secret",
		},
		{
			name:              "wildcard TLS not configured",
			wildcardTLSSecret: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			lbc := LoadBalancerController{
				namespacedInformers: registryFrom(map[string]*namespacedInformer{
					"default": {},
				}),
				secretStore: secrets.NewEmptyFakeSecretsStore(),
				specialSecrets: specialSecrets{
					wildcardTLSSecret: tc.wildcardTLSSecret,
				},
				Logger: nl.LoggerFromContext(context.Background()),
			}

			ingEx := lbc.createIngressEx(ing, map[string]bool{"example.com": true}, nil)

			// A tls: block with no secretName produces no SecretRefs entry at all:
			// createIngressEx skips the store lookup to avoid a spurious
			// "secret doesn't exist" warning on every sync. addSSLConfig only
			// looks the key up when tlsSecret != "", and otherwise falls through
			// to the wildcard path, so nothing downstream reads it.
			if len(ingEx.SecretRefs) != 0 {
				t.Errorf("expected no SecretRefs entries for an empty-secretName TLS block, got %d", len(ingEx.SecretRefs))
			}
		})
	}
}

func TestSyncPolicy_UpdatesMergeableIngressesWhenPolicyChanges(t *testing.T) {
	t.Parallel()

	master := createTestIngressMaster("master-ingress", "example.com")
	minion := createTestIngressMinion("minion-ingress", "example.com", "/")
	minion.Spec.Rules[0].IngressRuleValue.HTTP.Paths[0].Backend = networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: "svc",
			Port: networking.ServiceBackendPort{Number: 80},
		},
	}
	minion.Annotations[configs.PoliciesAnnotation] = "test-policy"

	configuration := createTestConfiguration()
	configuration.AddOrUpdateIngress(master)
	configuration.AddOrUpdateIngress(minion)

	pol := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "test-policy",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			IngressClass: "different-class",
			AccessControl: &conf_v1.AccessControl{
				Allow: []string{"127.0.0.1"},
			},
		},
	}

	policyLister := &fakeStore{cache.FakeCustomStore{
		GetByKeyFunc: func(key string) (item interface{}, exists bool, err error) {
			if key == "default/test-policy" {
				return pol, true, nil
			}
			return nil, false, nil
		},
	}}

	svcLister := &fakeStore{cache.FakeCustomStore{
		GetByKeyFunc: func(_ string) (item interface{}, exists bool, err error) {
			return nil, false, nil
		},
	}}

	manager := newTestNginxManager()
	cnf := createTestPolicySyncConfigurator(t, manager)

	lbc := LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"default": {
				policyLister: policyLister,
				svcLister:    svcLister,
			},
		}),
		configuration:             configuration,
		configurator:              cnf,
		recorder:                  record.NewFakeRecorder(100),
		ingressClass:              "nginx",
		areCustomResourcesEnabled: true,
		Logger:                    nl.LoggerFromContext(context.Background()),
	}

	lbc.syncPolicy(task{Key: "default/test-policy"})

	if len(manager.CreatedConfigNames) == 0 {
		t.Fatalf("expected mergeable ingress config to be created on policy update")
	}

	foundMasterConfig := false
	for _, name := range manager.CreatedConfigNames {
		if name == "default-master-ingress" {
			foundMasterConfig = true
			break
		}
	}

	if !foundMasterConfig {
		t.Fatalf("expected config for mergeable master ingress to be updated, got configs: %v", manager.CreatedConfigNames)
	}
}

func TestProcessChangesHostlessDeleteFailureStillProcessesNextAdd(t *testing.T) {
	t.Parallel()

	manager := newTestNginxManager()
	lbc := createIngressProcessChangesController(t, manager)

	oldCfg := newHostlessIngressChange("hostless-old")
	oldEx := lbc.createIngressEx(oldCfg.Ingress, oldCfg.ValidHosts, nil)
	_, err := lbc.configurator.AddOrUpdateIngress(oldEx)
	if err != nil {
		t.Fatalf("failed to seed old hostless ingress: %v", err)
	}

	manager.CreatedConfigNames = nil
	manager.CreateCalls = 0
	manager.FailCreateForName = "_default-server"
	manager.FailCreateOnCall = 1

	newCfg := newHostlessIngressChange("hostless-new")
	changes := []ResourceChange{
		{Op: Delete, Resource: oldCfg},
		{Op: AddOrUpdate, Resource: newCfg},
	}

	lbc.processChanges(changes)

	if lbc.configurator.HasIngress(oldCfg.Ingress) {
		t.Fatal("expected old hostless ingress to be removed")
	}
	if !lbc.configurator.HasIngress(newCfg.Ingress) {
		t.Fatal("expected new hostless ingress to be added even when delete step failed")
	}
	if manager.CreateCalls < 2 {
		t.Fatalf("expected both delete-sync and add steps to attempt default-server writes, got %d call(s)", manager.CreateCalls)
	}
}

func TestProcessChangesHostlessAddFailureAfterDeleteLeavesIntermediateState(t *testing.T) {
	t.Parallel()

	manager := newTestNginxManager()
	lbc := createIngressProcessChangesController(t, manager)

	oldCfg := newHostlessIngressChange("hostless-old")
	oldEx := lbc.createIngressEx(oldCfg.Ingress, oldCfg.ValidHosts, nil)
	_, err := lbc.configurator.AddOrUpdateIngress(oldEx)
	if err != nil {
		t.Fatalf("failed to seed old hostless ingress: %v", err)
	}

	manager.CreatedConfigNames = nil
	manager.CreateCalls = 0
	manager.FailCreateForName = "_default-server"
	manager.FailCreateOnCall = 2

	newCfg := newHostlessIngressChange("hostless-new")
	changes := []ResourceChange{
		{Op: Delete, Resource: oldCfg},
		{Op: AddOrUpdate, Resource: newCfg},
	}

	lbc.processChanges(changes)

	if lbc.configurator.HasIngress(oldCfg.Ingress) {
		t.Fatal("expected old hostless ingress to be removed")
	}
	if lbc.configurator.HasIngress(newCfg.Ingress) {
		t.Fatal("expected new hostless ingress not to be stored when add step fails")
	}
	if manager.CreateCalls < 2 {
		t.Fatalf("expected add step to be attempted after delete step, got %d call(s)", manager.CreateCalls)
	}
}

func TestProcessChangesDispatchesAddOrUpdate(t *testing.T) {
	t.Parallel()

	manager := nginx.NewFakeManager("/etc/nginx")
	lbc := createIngressProcessChangesController(t, manager)

	ing := createTestIngress("dispatch-test", "example.com")
	ingConfig := NewRegularIngressConfiguration(ing)

	changes := []ResourceChange{
		{
			Op:       AddOrUpdate,
			Resource: ingConfig,
		},
	}

	// Verify processChanges dispatches without error
	lbc.processChanges(changes)
}

func TestProcessChangesDispatchesDelete(t *testing.T) {
	t.Parallel()

	manager := nginx.NewFakeManager("/etc/nginx")
	lbc := createIngressProcessChangesController(t, manager)

	ing := createTestIngress("dispatch-delete-test", "example.com")
	ingConfig := NewRegularIngressConfiguration(ing)

	lbc.processChanges([]ResourceChange{
		{Op: Delete, Resource: ingConfig},
	})
}

func TestProcessChangesDispatchesUpdateStatusWithoutReload(t *testing.T) {
	t.Parallel()

	manager := newTestNginxManager()
	lbc := createIngressProcessChangesController(t, manager)
	// Skip status API writes; this test only asserts events and that NGINX is not reloaded.
	lbc.isLeaderElectionEnabled = true

	vs := createTestVirtualServer("cafe", "cafe.example.com")
	vsConfig := NewVirtualServerConfiguration(vs, nil, nil, []string{
		"path /coffee has conflicting subroutes on default/coffee-b and default/coffee-a",
	})

	lbc.processChanges([]ResourceChange{
		{Op: UpdateStatus, Resource: vsConfig},
	})

	if manager.CreateCalls != 0 {
		t.Fatalf("UpdateStatus must not write NGINX config, got %d CreateConfig call(s)", manager.CreateCalls)
	}

	recorder, ok := lbc.recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatal("expected FakeRecorder")
	}
	select {
	case e := <-recorder.Events:
		if !strings.Contains(e, nl.EventReasonAddedOrUpdatedWithWarning) {
			t.Errorf("expected warning event, got %q", e)
		}
		if !strings.Contains(e, "conflicting subroutes") {
			t.Errorf("expected conflict warning in event, got %q", e)
		}
	default:
		t.Fatal("expected a VirtualServer warning event")
	}
}

// The following tests guard against a nil pointer dereference panic (see
// getNamespacedInformer) when a resource for a namespace that is no longer watched
// (e.g. its watch-namespace-label was removed) is processed.

func TestProcessDeleteNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	newLBC := func(t *testing.T) *LoadBalancerController {
		t.Helper()
		manager := nginx.NewFakeManager("/etc/nginx")
		return &LoadBalancerController{
			configurator:        createTestPolicySyncConfigurator(t, manager),
			recorder:            record.NewFakeRecorder(100),
			secretStore:         secrets.NewEmptyFakeSecretsStore(),
			namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
			Logger:              nl.LoggerFromContext(context.Background()),
		}
	}

	t.Run("Ingress", func(t *testing.T) {
		t.Parallel()
		lbc := newLBC(t)
		ing := createTestIngress("not-watched-ingress", "example.com")
		lbc.processDelete(ResourceChange{Op: Delete, Resource: NewRegularIngressConfiguration(ing)})
	})

	t.Run("VirtualServer", func(t *testing.T) {
		t.Parallel()
		lbc := newLBC(t)
		vs := createTestVirtualServer("not-watched-vs", "example.com")
		lbc.processDelete(ResourceChange{
			Op: Delete,
			Resource: &VirtualServerConfiguration{
				VirtualServer:               vs,
				VirtualServerRouteSelectors: map[string][]string{},
			},
		})
	})

	t.Run("TransportServer", func(t *testing.T) {
		t.Parallel()
		lbc := newLBC(t)
		ts := createTestTLSPassthroughTransportServer("not-watched-ts", "example.com")
		lbc.processDelete(ResourceChange{
			Op:       Delete,
			Resource: &TransportServerConfiguration{TransportServer: ts},
		})
	})
}

func TestSyncVirtualServerNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}
	lbc.syncVirtualServer(task{Kind: virtualserver, Key: "not-watched/some-vs"})
}

func TestSyncVirtualServerRouteNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}
	lbc.syncVirtualServerRoute(task{Kind: virtualServerRoute, Key: "not-watched/some-vsr"})
}

func TestSyncIngressNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}
	lbc.syncIngress(task{Kind: ingress, Key: "not-watched/some-ingress"})
}

func TestSyncSecretNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}
	lbc.syncSecret(task{Kind: secret, Key: "not-watched/some-secret"})
}

func TestGetServiceForIngressBackendNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}

	backend := &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{Name: "some-service"},
	}
	svc, err := lbc.getServiceForIngressBackend(backend, "not-watched")
	if svc != nil {
		t.Errorf("getServiceForIngressBackend() returned %v, expected nil", svc)
	}
	if err == nil {
		t.Error("getServiceForIngressBackend() returned nil error, expected an error for an unwatched namespace")
	}
}

func TestGetExternalEndpointsForIngressBackend(t *testing.T) {
	t.Parallel()

	svcWithoutPorts := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "external-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Type:         api_v1.ServiceTypeExternalName,
			ExternalName: "my.service.example.com",
		},
	}
	svcWithPorts := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "external-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Type:         api_v1.ServiceTypeExternalName,
			ExternalName: "my.service.example.com",
			Ports: []api_v1.ServicePort{
				{Name: "http", Port: 8080},
			},
		},
	}

	tests := []struct {
		name        string
		backendPort networking.ServiceBackendPort
		svc         *api_v1.Service
		want        []podEndpoint
		wantErr     bool
	}{
		{
			name:        "numeric port with a Service without ports",
			backendPort: networking.ServiceBackendPort{Number: 80},
			svc:         svcWithoutPorts,
			want:        []podEndpoint{{Address: "my.service.example.com:80"}},
		},
		{
			name:        "numeric port with a Service with ports",
			backendPort: networking.ServiceBackendPort{Number: 80},
			svc:         svcWithPorts,
			want:        []podEndpoint{{Address: "my.service.example.com:80"}},
		},
		{
			name:        "named port found in the Service",
			backendPort: networking.ServiceBackendPort{Name: "http"},
			svc:         svcWithPorts,
			want:        []podEndpoint{{Address: "my.service.example.com:8080"}},
		},
		{
			name:        "named port missing in the Service",
			backendPort: networking.ServiceBackendPort{Name: "grpc"},
			svc:         svcWithPorts,
			wantErr:     true,
		},
		{
			name:        "named port with a Service without ports",
			backendPort: networking.ServiceBackendPort{Name: "http"},
			svc:         svcWithoutPorts,
			wantErr:     true,
		},
	}

	lbc := &LoadBalancerController{}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backend := &networking.IngressBackend{
				Service: &networking.IngressServiceBackend{Name: test.svc.Name, Port: test.backendPort},
			}
			got, err := lbc.getExternalEndpointsForIngressBackend(backend, test.svc)
			if test.wantErr {
				if err == nil {
					t.Fatalf("getExternalEndpointsForIngressBackend() returned %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("getExternalEndpointsForIngressBackend() returned an error: %v", err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("getExternalEndpointsForIngressBackend() returned %v, want %v", got, test.want)
			}
		})
	}
}

func TestGetEndpointsForIngressBackendExternalNameNamedPort(t *testing.T) {
	t.Parallel()

	svc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "ext-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Type:         api_v1.ServiceTypeExternalName,
			ExternalName: "ext.example.com",
			Ports:        []api_v1.ServicePort{{Name: "http", Port: 8080}},
		},
	}

	tests := []struct {
		name        string
		backendPort networking.ServiceBackendPort
		want        []podEndpoint
		wantErr     bool
	}{
		{
			name:        "numeric port",
			backendPort: networking.ServiceBackendPort{Number: 80},
			want:        []podEndpoint{{Address: "ext.example.com:80"}},
		},
		{
			name:        "named port",
			backendPort: networking.ServiceBackendPort{Name: "http"},
			want:        []podEndpoint{{Address: "ext.example.com:8080"}},
		},
		{
			name:        "missing named port",
			backendPort: networking.ServiceBackendPort{Name: "missing"},
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// An ExternalName Service has no EndpointSlices, which is what routes it to the external branch.
			nsi := &namespacedInformer{
				endpointSliceLister: storeToEndpointSliceLister{Store: cache.NewStore(cache.MetaNamespaceKeyFunc)},
			}
			lbc := &LoadBalancerController{
				isNginxPlus:         true,
				namespacedInformers: registryFrom(map[string]*namespacedInformer{"default": nsi}),
				Logger:              nl.LoggerFromContext(context.Background()),
			}
			backend := &networking.IngressBackend{
				Service: &networking.IngressServiceBackend{Name: svc.Name, Port: tc.backendPort},
			}

			got, isExternal, err := lbc.getEndpointsForIngressBackend(backend, svc)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("getEndpointsForIngressBackend() returned nil error, want an error")
				}
				if isExternal {
					t.Error("getEndpointsForIngressBackend() returned isExternal=true on error, want false")
				}
				return
			}
			if err != nil {
				t.Fatalf("getEndpointsForIngressBackend() returned error: %v", err)
			}
			if !isExternal {
				t.Error("getEndpointsForIngressBackend() returned isExternal=false, want true for an ExternalName Service")
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("getEndpointsForIngressBackend() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCreateIngressExUseClusterIPWithExternalNameService(t *testing.T) {
	t.Parallel()

	svc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "ext-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Type:         api_v1.ServiceTypeExternalName,
			ExternalName: "ext.example.com",
			Ports:        []api_v1.ServicePort{{Name: "http", Port: 8080}},
		},
	}

	tests := []struct {
		name        string
		backendPort networking.ServiceBackendPort
		wantKey     string
		want        []string
	}{
		{
			name:        "numeric port",
			backendPort: networking.ServiceBackendPort{Number: 80},
			wantKey:     "ext-svc80",
			want:        []string{"ext.example.com:80"},
		},
		{
			name:        "named port",
			backendPort: networking.ServiceBackendPort{Name: "http"},
			wantKey:     "ext-svchttp",
			want:        []string{"ext.example.com:8080"},
		},
		{
			// The Service has no ClusterIP, so the use-cluster-ip branch must not render ":0".
			name:        "missing named port",
			backendPort: networking.ServiceBackendPort{Name: "missing"},
			wantKey:     "ext-svcmissing",
		},
	}

	for _, tc := range tests {
		for _, defaultBackend := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/defaultBackend=%v", tc.name, defaultBackend), func(t *testing.T) {
				t.Parallel()

				svcStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
				if err := svcStore.Add(svc); err != nil {
					t.Fatalf("error adding service: %v", err)
				}
				// An ExternalName Service has no EndpointSlices, which is what routes it to the external branch.
				nsi := &namespacedInformer{
					svcLister:           svcStore,
					endpointSliceLister: storeToEndpointSliceLister{Store: cache.NewStore(cache.MetaNamespaceKeyFunc)},
				}
				lbc := LoadBalancerController{
					isNginxPlus:         true,
					namespacedInformers: registryFrom(map[string]*namespacedInformer{"default": nsi}),
					secretStore:         secrets.NewEmptyFakeSecretsStore(),
					Logger:              nl.LoggerFromContext(context.Background()),
				}

				backend := networking.IngressBackend{
					Service: &networking.IngressServiceBackend{Name: svc.Name, Port: tc.backendPort},
				}
				ing := createTestIngress("ext-ingress", "example.com")
				ing.Annotations[configs.UseClusterIPAnnotation] = "true"
				if defaultBackend {
					ing.Spec.DefaultBackend = &backend
				} else {
					ing.Spec.Rules[0].IngressRuleValue = networking.IngressRuleValue{
						HTTP: &networking.HTTPIngressRuleValue{
							Paths: []networking.HTTPIngressPath{{Path: "/", Backend: backend}},
						},
					}
				}

				ingEx := lbc.createIngressEx(ing, map[string]bool{"example.com": true}, nil)

				got, exists := ingEx.Endpoints[tc.wantKey]
				if !exists {
					t.Fatalf("no endpoints for key %q, got %v", tc.wantKey, ingEx.Endpoints)
				}
				if len(tc.want) == 0 {
					if len(got) != 0 {
						t.Errorf("Endpoints[%q] = %v, want none", tc.wantKey, got)
					}
					return
				}
				if diff := cmp.Diff(tc.want, got); diff != "" {
					t.Errorf("Endpoints[%q] mismatch (-want +got):\n%s", tc.wantKey, diff)
				}
			})
		}
	}
}

func TestGetEndpointsForIngressBackendNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}

	backend := &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{Name: "some-service"},
	}
	svc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "some-service", Namespace: "not-watched"},
	}
	result, isExternal, err := lbc.getEndpointsForIngressBackend(backend, svc)
	if result != nil {
		t.Errorf("getEndpointsForIngressBackend() returned %v, expected nil", result)
	}
	if isExternal {
		t.Error("getEndpointsForIngressBackend() returned isExternal=true, expected false for an unwatched namespace")
	}
	if err == nil {
		t.Error("getEndpointsForIngressBackend() returned nil error, expected an error for an unwatched namespace")
	}
}

func TestGetTargetPortNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}

	svcPort := api_v1.ServicePort{
		TargetPort: intstr.FromString("http"),
	}
	svc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "some-service", Namespace: "not-watched"},
	}
	port, err := lbc.getTargetPort(svcPort, svc)
	if port != 0 {
		t.Errorf("getTargetPort() returned port %v, expected 0", port)
	}
	if err == nil {
		t.Error("getTargetPort() returned nil error, expected an error for an unwatched namespace")
	}
}

func TestGetPodOwnerTypeAndNameFromAddressNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}

	parentType, parentName := lbc.getPodOwnerTypeAndNameFromAddress("not-watched", "some-pod")
	if parentType != "" || parentName != "" {
		t.Errorf("getPodOwnerTypeAndNameFromAddress() returned (%q, %q), expected (\"\", \"\") for an unwatched namespace", parentType, parentName)
	}
}

func TestGetPodOwnerTypeAndName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		desc    string
		expType string
		expName string
		pod     *api_v1.Pod
	}{
		{
			desc:    "deployment",
			expType: "deployment",
			expName: "deploy-name",
			pod:     &api_v1.Pod{ObjectMeta: createTestObjMeta("Deployment", "deploy-name", true)},
		},
		{
			desc:    "stateful set",
			expType: "statefulset",
			expName: "statefulset-name",
			pod:     &api_v1.Pod{ObjectMeta: createTestObjMeta("StatefulSet", "statefulset-name", true)},
		},
		{
			desc:    "daemon set",
			expType: "daemonset",
			expName: "daemonset-name",
			pod:     &api_v1.Pod{ObjectMeta: createTestObjMeta("DaemonSet", "daemonset-name", true)},
		},
		{
			desc:    "replica set with no pod hash",
			expType: "deployment",
			expName: "replicaset-name",
			pod:     &api_v1.Pod{ObjectMeta: createTestObjMeta("ReplicaSet", "replicaset-name", false)},
		},
		{
			desc:    "replica set with pod hash",
			expType: "deployment",
			expName: "replicaset-name",
			pod: &api_v1.Pod{
				ObjectMeta: createTestObjMeta("ReplicaSet", "replicaset-name-67c6f7c5fd", true),
			},
		},
		{
			desc:    "nil controller should use default values",
			expType: "deployment",
			expName: "deploy-name",
			pod: &api_v1.Pod{
				ObjectMeta: meta_v1.ObjectMeta{
					OwnerReferences: []meta_v1.OwnerReference{
						{
							Name:       "deploy-name",
							Controller: nil,
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			actualType, actualName := getPodOwnerTypeAndName(test.pod)
			if actualType != test.expType {
				t.Errorf("getPodOwnerTypeAndName() returned %s for owner type but expected %s", actualType, test.expType)
			}
			if actualName != test.expName {
				t.Errorf("getPodOwnerTypeAndName() returned %s for owner name but expected %s", actualName, test.expName)
			}
		})
	}
}

func createTestObjMeta(kind, name string, podHashLabel bool) meta_v1.ObjectMeta {
	meta := meta_v1.ObjectMeta{
		OwnerReferences: []meta_v1.OwnerReference{
			{
				Kind:       kind,
				Name:       name,
				Controller: new(true),
			},
		},
	}
	if podHashLabel {
		meta.Labels = map[string]string{
			"pod-template-hash": "67c6f7c5fd",
		}
	}
	return meta
}

func policyMapToString(policies map[string]*conf_v1.Policy) string {
	var keys []string
	for k := range policies {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder

	b.WriteString("[ ")
	for _, k := range keys {
		fmt.Fprintf(&b, "%q: '%s/%s', ", k, policies[k].Namespace, policies[k].Name)
	}
	b.WriteString("]")

	return b.String()
}

type testResource struct {
	keyWithKind string
}

func (*testResource) GetObjectMeta() *meta_v1.ObjectMeta {
	return nil
}

func (t *testResource) GetKeyWithKind() string {
	return t.keyWithKind
}

func (*testResource) AcquireHost(string) {
}

func (*testResource) ReleaseHost(string) {
}

func (*testResource) Wins(Resource) bool {
	return false
}

func (*testResource) IsSame(Resource) bool {
	return false
}

func (*testResource) AddWarning(string) {
}

func (*testResource) IsEqual(Resource) bool {
	return false
}

func (t *testResource) String() string {
	return t.keyWithKind
}

func TestUpdateEndpointSliceWarningState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		initialWarnings  map[string]bool
		cfgWarnings      configs.Warnings
		expectStatusCall bool
		expectedWarnings map[string]bool
	}{
		{
			name:             "clean_to_clean_skips_update",
			initialWarnings:  map[string]bool{},
			cfgWarnings:      configs.Warnings{},
			expectStatusCall: false,
			expectedWarnings: map[string]bool{},
		},
		{
			name:             "clean_to_warning_triggers_update",
			initialWarnings:  map[string]bool{},
			cfgWarnings:      configs.Warnings{&networking.Ingress{}: {"no endpoints"}},
			expectStatusCall: true,
			expectedWarnings: map[string]bool{"Ingress/test-ns/test-ingress": true},
		},
		{
			name:             "warning_to_warning_triggers_update",
			initialWarnings:  map[string]bool{"Ingress/test-ns/test-ingress": true},
			cfgWarnings:      configs.Warnings{&networking.Ingress{}: {"no endpoints"}},
			expectStatusCall: true,
			expectedWarnings: map[string]bool{"Ingress/test-ns/test-ingress": true},
		},
		{
			name:             "warning_to_clean_triggers_update",
			initialWarnings:  map[string]bool{"Ingress/test-ns/test-ingress": true},
			cfgWarnings:      configs.Warnings{},
			expectStatusCall: false, // updateResourcesStatusAndEvents is called but testResource has no type match
			expectedWarnings: map[string]bool{},
		},
		{
			name:             "clean_after_recovery_skips_update",
			initialWarnings:  map[string]bool{},
			cfgWarnings:      configs.Warnings{},
			expectStatusCall: false,
			expectedWarnings: map[string]bool{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			lbc := &LoadBalancerController{
				endpointSliceWarnings: tc.initialWarnings,
				recorder:              record.NewFakeRecorder(10),
				Logger:                nl.LoggerFromContext(context.Background()),
			}

			resource := &testResource{keyWithKind: "Ingress/test-ns/test-ingress"}
			svcResources := []Resource{resource}
			resourceExes := configs.ExtendedResources{}

			lbc.updateEndpointSliceWarningState(svcResources, resourceExes, tc.cfgWarnings)

			if len(lbc.endpointSliceWarnings) != len(tc.expectedWarnings) {
				t.Errorf("expected %d warning entries, got %d", len(tc.expectedWarnings), len(lbc.endpointSliceWarnings))
			}
			for key, expected := range tc.expectedWarnings {
				if lbc.endpointSliceWarnings[key] != expected {
					t.Errorf("expected endpointSliceWarnings[%q] = %v, got %v", key, expected, lbc.endpointSliceWarnings[key])
				}
			}
		})
	}
}

func TestUpdateEndpointSliceWarningState_WarningToClearTransition(t *testing.T) {
	t.Parallel()

	// Verifies the full lifecycle: clean -> warning -> clean
	lbc := &LoadBalancerController{
		endpointSliceWarnings: make(map[string]bool),
		recorder:              record.NewFakeRecorder(10),
		Logger:                nl.LoggerFromContext(context.Background()),
	}

	resource := &testResource{keyWithKind: "Ingress/default/my-ingress"}
	svcResources := []Resource{resource}
	resourceExes := configs.ExtendedResources{}

	// Step 1: clean -> clean (no-op)
	lbc.updateEndpointSliceWarningState(svcResources, resourceExes, configs.Warnings{})
	if len(lbc.endpointSliceWarnings) != 0 {
		t.Fatalf("step 1: expected empty map, got %v", lbc.endpointSliceWarnings)
	}

	// Step 2: clean -> warning
	warningCfg := configs.Warnings{&networking.Ingress{}: {"no endpoints for auth service"}}
	lbc.updateEndpointSliceWarningState(svcResources, resourceExes, warningCfg)
	if !lbc.endpointSliceWarnings["Ingress/default/my-ingress"] {
		t.Fatalf("step 2: expected warning tracked, got %v", lbc.endpointSliceWarnings)
	}

	// Step 3: warning -> clean (recovery)
	lbc.updateEndpointSliceWarningState(svcResources, resourceExes, configs.Warnings{})
	if len(lbc.endpointSliceWarnings) != 0 {
		t.Fatalf("step 3: expected empty map after recovery, got %v", lbc.endpointSliceWarnings)
	}

	// Step 4: clean -> clean again (should be silent)
	lbc.updateEndpointSliceWarningState(svcResources, resourceExes, configs.Warnings{})
	if len(lbc.endpointSliceWarnings) != 0 {
		t.Fatalf("step 4: expected empty map, got %v", lbc.endpointSliceWarnings)
	}
}

func TestRemoveDuplicateResources(t *testing.T) {
	t.Parallel()
	tests := []struct {
		resources []Resource
		expected  []Resource
	}{
		{
			resources: []Resource{
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-1"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-2"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-2"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-3"},
			},
			expected: []Resource{
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-1"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-2"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-3"},
			},
		},
		{
			resources: []Resource{
				&testResource{keyWithKind: "VirtualServer/ns-2/vs-3"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-3"},
			},
			expected: []Resource{
				&testResource{keyWithKind: "VirtualServer/ns-2/vs-3"},
				&testResource{keyWithKind: "VirtualServer/ns-1/vs-3"},
			},
		},
	}

	for _, test := range tests {
		result := removeDuplicateResources(test.resources)
		if !reflect.DeepEqual(result, test.expected) {
			t.Errorf("removeDuplicateResources() returned \n%v but expected \n%v", result, test.expected)
		}
	}
}

func TestPolicySecretIndexFunc(t *testing.T) {
	t.Parallel()

	policy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "policy",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			IngressMTLS: &conf_v1.IngressMTLS{
				ClientCertSecret: "shared-secret",
			},
			JWTAuth: &conf_v1.JWTAuth{
				Secret:            "shared-secret",
				TrustedCertSecret: "jwt-ca",
			},
			BasicAuth: &conf_v1.BasicAuth{
				Secret: "shared-secret",
			},
			EgressMTLS: &conf_v1.EgressMTLS{
				TLSSecret:         "egress-tls",
				TrustedCertSecret: "egress-ca",
			},
			OIDC: &conf_v1.OIDC{
				ClientSecret:      "oidc-client",
				TrustedCertSecret: "oidc-ca",
			},
			OIDCNative: &conf_v1.OIDCNative{
				ClientSecret:      "native-client",
				TrustedCertSecret: "native-ca",
			},
			APIKey: &conf_v1.APIKey{
				ClientSecret: "api-key",
			},
			ExternalAuth: &conf_v1.ExternalAuth{
				TrustedCertSecret: "other-ns/external-ca",
			},
			WAF: &conf_v1.WAF{
				ApBundleSource: &conf_v1.BundleSource{
					Secret:            "waf-client",
					TrustedCertSecret: "waf-ca",
				},
				SecurityLog: &conf_v1.SecurityLog{
					ApLogBundleSource: &conf_v1.BundleSource{
						Secret:            "legacy-log-client",
						TrustedCertSecret: "legacy-log-ca",
					},
				},
				SecurityLogs: []*conf_v1.SecurityLog{
					nil,
					{
						ApLogBundleSource: &conf_v1.BundleSource{
							Secret:            "log-client",
							TrustedCertSecret: "log-ca",
						},
					},
					{
						// Duplicate reference must only produce one index key.
						ApLogBundleSource: &conf_v1.BundleSource{
							Secret: "shared-secret",
						},
					},
				},
			},
		},
	}

	want := []string{
		"default/api-key",
		"default/egress-ca",
		"default/egress-tls",
		"default/jwt-ca",
		"default/legacy-log-ca",
		"default/legacy-log-client",
		"default/log-ca",
		"default/log-client",
		"default/native-ca",
		"default/native-client",
		"default/oidc-ca",
		"default/oidc-client",
		"default/shared-secret",
		"default/waf-ca",
		"default/waf-client",
		"other-ns/external-ca",
	}
	slices.Sort(want)

	got, err := policySecretIndexFunc(policy)
	if err != nil {
		t.Fatalf("policySecretIndexFunc() returned error: %v", err)
	}
	slices.Sort(got)

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Policy Secret index keys mismatch (-want +got):\n%s", diff)
	}

	if _, err := policySecretIndexFunc(&api_v1.Secret{}); err == nil {
		t.Error("policySecretIndexFunc() expected an error for a non-Policy object")
	}
}

func TestGetPoliciesForSecret(t *testing.T) {
	t.Parallel()

	newIndexer := func(t *testing.T, policies ...*conf_v1.Policy) cache.Indexer {
		t.Helper()

		indexer := cache.NewIndexer(
			cache.MetaNamespaceKeyFunc,
			cache.Indexers{
				policySecretIndex: policySecretIndexFunc,
			},
		)

		for _, policy := range policies {
			if err := indexer.Add(policy); err != nil {
				t.Fatalf("failed to add Policy %s/%s: %v", policy.Namespace, policy.Name, err)
			}
		}

		return indexer
	}

	validPolicyA := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "external-auth",
			Namespace: "team-a",
		},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-service",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "shared-ns/ca-secret",
			},
		},
	}

	validPolicyB := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "external-auth",
			Namespace: "team-b",
		},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{
				AuthURI:           "/auth",
				AuthServiceName:   "auth-service",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "shared-ns/ca-secret",
			},
		},
	}

	invalidPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-external-auth",
			Namespace: "team-a",
		},
		Spec: conf_v1.PolicySpec{
			ExternalAuth: &conf_v1.ExternalAuth{
				// Missing AuthServiceName makes the Policy invalid.
				AuthURI:           "/auth",
				SSLEnabled:        true,
				SSLVerify:         true,
				TrustedCertSecret: "shared-ns/ca-secret",
			},
		},
	}

	unrelatedPolicy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "unrelated",
			Namespace: "team-b",
		},
		Spec: conf_v1.PolicySpec{
			IngressMTLS: &conf_v1.IngressMTLS{
				ClientCertSecret: "another-secret",
			},
		},
	}

	teamAIndexer := newIndexer(t, validPolicyA, invalidPolicy)
	teamBIndexer := newIndexer(t, validPolicyA, validPolicyB, unrelatedPolicy)

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"team-a": {
				policySecretIndexer: teamAIndexer,
			},
			"team-b": {
				policySecretIndexer: teamBIndexer,
			},
			"secrets-only": {
				// A Secret-only informer legitimately has no Policy indexer.
				policySecretIndexer: nil,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	got, err := lbc.getPoliciesForSecret("shared-ns", "ca-secret")
	if err != nil {
		t.Fatalf("getPoliciesForSecret() returned error: %v", err)
	}

	// validPolicy appears in two indexers but must only be returned once.
	want := []*conf_v1.Policy{validPolicyA, validPolicyB}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("getPoliciesForSecret() mismatch (-want +got):\n%s", diff)
	}

	got, err = lbc.getPoliciesForSecret("shared-ns", "unrelated")
	if err != nil {
		t.Fatalf("getPoliciesForSecret() returned error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("getPoliciesForSecret() returned %v for an unrelated Secret", got)
	}
}

func TestPolicySecretIndexerLifecycle(t *testing.T) {
	t.Parallel()

	indexer := cache.NewIndexer(
		cache.MetaNamespaceKeyFunc,
		cache.Indexers{
			policySecretIndex: policySecretIndexFunc,
		},
	)

	policy := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "mtls",
			Namespace: "default",
		},
		Spec: conf_v1.PolicySpec{
			IngressMTLS: &conf_v1.IngressMTLS{
				ClientCertSecret: "secret-a",
			},
		},
	}

	if err := indexer.Add(policy); err != nil {
		t.Fatalf("failed to add Policy: %v", err)
	}

	got, err := indexer.ByIndex(policySecretIndex, "default/secret-a")
	if err != nil {
		t.Fatalf("failed to query secret-a: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("secret-a matches = %d, want 1", len(got))
	}

	updated := policy.DeepCopy()
	updated.Spec.IngressMTLS.ClientCertSecret = "secret-b"

	if err := indexer.Update(updated); err != nil {
		t.Fatalf("failed to update Policy: %v", err)
	}

	got, err = indexer.ByIndex(policySecretIndex, "default/secret-a")
	if err != nil {
		t.Fatalf("failed to query old Secret: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("secret-a matches after update = %d, want 0", len(got))
	}

	got, err = indexer.ByIndex(policySecretIndex, "default/secret-b")
	if err != nil {
		t.Fatalf("failed to query new Secret: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("secret-b matches after update = %d, want 1", len(got))
	}

	if err := indexer.Delete(updated); err != nil {
		t.Fatalf("failed to delete Policy: %v", err)
	}

	got, err = indexer.ByIndex(policySecretIndex, "default/secret-b")
	if err != nil {
		t.Fatalf("failed to query deleted Policy: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("secret-b matches after deletion = %d, want 0", len(got))
	}
}

func errorComparer(e1, e2 error) bool {
	if e1 == nil || e2 == nil {
		return errors.Is(e1, e2)
	}

	return e1.Error() == e2.Error()
}

func TestAddJWTSecrets(t *testing.T) {
	t.Parallel()
	invalidErr := errors.New("invalid")
	validJWKSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-jwk-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeJWK,
	}
	invalidJWKSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-jwk-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeJWK,
	}

	tests := []struct {
		policies           []*conf_v1.Policy
		expectedSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		wantErr            bool
		msg                string
	}{
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Secret: "valid-jwk-secret",
							Realm:  "My API",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-jwk-secret", secrets.RoleJWK): {
					Secret: validJWKSecret,
					Path:   "/etc/nginx/secrets/default-valid-jwk-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Realm:    "My API",
							JwksURI:  "https://idp.com/token",
							KeyCache: "1h",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid policy using JwksUri",
		},
		{
			policies:           []*conf_v1.Policy{},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with no policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting invalid secret with wrong policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Secret: "invalid-jwk-secret",
							Realm:  "My API",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-jwk-secret", secrets.RoleJWK): {
					Secret: invalidJWKSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "test getting invalid secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-invalid",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Secret: "invalid-jwk-secret",
							Realm:  "My API",
						},
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "jwt-policy-valid",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						JWTAuth: &conf_v1.JWTAuth{
							Secret: "valid-jwk-secret",
							Realm:  "My API",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-jwk-secret", secrets.RoleJWK): {
					Secret: invalidJWKSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "earlier invalid same-type policy stops reference collection",
		},
	}

	lbc := LoadBalancerController{
		secretStore: secrets.NewFakeSecretsStore(map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/valid-jwk-secret", secrets.RoleJWK): {
				Secret: validJWKSecret,
				Path:   "/etc/nginx/secrets/default-valid-jwk-secret",
			},
			secrets.RefKey("default/invalid-jwk-secret", secrets.RoleJWK): {
				Secret: invalidJWKSecret,
				Error:  invalidErr,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	for _, test := range tests {
		result := make(map[secrets.SecretRefKey]*secrets.SecretReference)

		err := lbc.addJWTSecretRefs(result, test.policies)
		if (err != nil) != test.wantErr {
			t.Errorf("addJWTSecretRefs() returned %v, for the case of %v", err, test.msg)
		}

		if diff := cmp.Diff(test.expectedSecretRefs, result, cmp.Comparer(errorComparer)); diff != "" {
			t.Errorf("addJWTSecretRefs() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestAddBasicSecrets(t *testing.T) {
	t.Parallel()
	invalidErr := errors.New("invalid")
	validBasicSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-basic-auth-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeJWK,
	}
	invalidBasicSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-basic-auth-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeJWK,
	}

	tests := []struct {
		policies           []*conf_v1.Policy
		expectedSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		wantErr            bool
		msg                string
	}{
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Secret: "valid-basic-auth-secret",
							Realm:  "My API",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-basic-auth-secret", secrets.RoleHtpasswd): {
					Secret: validBasicSecret,
					Path:   "/etc/nginx/secrets/default-valid-basic-auth-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid secret",
		},
		{
			policies:           []*conf_v1.Policy{},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with no policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting invalid secret with wrong policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Secret: "invalid-basic-auth-secret",
							Realm:  "My API",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-basic-auth-secret", secrets.RoleHtpasswd): {
					Secret: invalidBasicSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "test getting invalid secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy-invalid",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Secret: "invalid-basic-auth-secret",
							Realm:  "My API",
						},
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "basic-auth-policy-valid",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						BasicAuth: &conf_v1.BasicAuth{
							Secret: "valid-basic-auth-secret",
							Realm:  "My API",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-basic-auth-secret", secrets.RoleHtpasswd): {
					Secret: invalidBasicSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "earlier invalid same-type policy stops reference collection",
		},
	}

	lbc := LoadBalancerController{
		secretStore: secrets.NewFakeSecretsStore(map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/valid-basic-auth-secret", secrets.RoleHtpasswd): {
				Secret: validBasicSecret,
				Path:   "/etc/nginx/secrets/default-valid-basic-auth-secret",
			},
			secrets.RefKey("default/invalid-basic-auth-secret", secrets.RoleHtpasswd): {
				Secret: invalidBasicSecret,
				Error:  invalidErr,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	for _, test := range tests {
		result := make(map[secrets.SecretRefKey]*secrets.SecretReference)

		err := lbc.addBasicSecretRefs(result, test.policies)
		if (err != nil) != test.wantErr {
			t.Errorf("addBasicSecretRefs() returned %v, for the case of %v", err, test.msg)
		}

		if diff := cmp.Diff(test.expectedSecretRefs, result, cmp.Comparer(errorComparer)); diff != "" {
			t.Errorf("addBasicSecretRefs() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestAddAPIKeySecrets(t *testing.T) {
	t.Parallel()
	invalidErr := errors.New("invalid")
	validAPIKeySecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-api-key-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client": []byte("key"),
		},
	}
	invalidAPIKeySecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-api-key-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{},
	}

	tests := []struct {
		policies           []*conf_v1.Policy
		expectedSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		wantErr            bool
		msg                string
	}{
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							ClientSecret: "valid-api-key-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-api-key-secret", secrets.RoleAPIKey): {
					Secret: validAPIKeySecret,
					Path:   "/etc/nginx/secrets/default-valid-api-key-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy-invalid",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							ClientSecret: "invalid-api-key-secret",
						},
					},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "api-key-policy-valid",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						APIKey: &conf_v1.APIKey{
							ClientSecret: "valid-api-key-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-api-key-secret", secrets.RoleAPIKey): {
					Secret: invalidAPIKeySecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "earlier invalid same-type policy stops reference collection",
		},
	}

	lbc := LoadBalancerController{
		secretStore: secrets.NewFakeSecretsStore(map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/valid-api-key-secret", secrets.RoleAPIKey): {
				Secret: validAPIKeySecret,
				Path:   "/etc/nginx/secrets/default-valid-api-key-secret",
			},
			secrets.RefKey("default/invalid-api-key-secret", secrets.RoleAPIKey): {
				Secret: invalidAPIKeySecret,
				Error:  invalidErr,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	for _, test := range tests {
		result := make(map[secrets.SecretRefKey]*secrets.SecretReference)

		err := lbc.addAPIKeySecretRefs(result, test.policies)
		if (err != nil) != test.wantErr {
			t.Errorf("addAPIKeySecretRefs() returned %v, for the case of %v", err, test.msg)
		}

		if diff := cmp.Diff(test.expectedSecretRefs, result, cmp.Comparer(errorComparer)); diff != "" {
			t.Errorf("addAPIKeySecretRefs() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestAddIngressMTLSSecret(t *testing.T) {
	t.Parallel()
	invalidErr := errors.New("invalid")
	validSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-ingress-mtls-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeCA,
	}
	invalidSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-ingress-mtls-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeCA,
	}

	tests := []struct {
		policies           []*conf_v1.Policy
		expectedSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		wantErr            bool
		msg                string
	}{
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "valid-ingress-mtls-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-ingress-mtls-secret", secrets.RoleCA): {
					Secret: validSecret,
					Path:   "/etc/nginx/secrets/default-valid-ingress-mtls-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid secret",
		},
		{
			policies:           []*conf_v1.Policy{},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with no policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with wrong policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						IngressMTLS: &conf_v1.IngressMTLS{
							ClientCertSecret: "invalid-ingress-mtls-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-ingress-mtls-secret", secrets.RoleCA): {
					Secret: invalidSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "test getting invalid secret",
		},
	}

	lbc := LoadBalancerController{
		secretStore: secrets.NewFakeSecretsStore(map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/valid-ingress-mtls-secret", secrets.RoleCA): {
				Secret: validSecret,
				Path:   "/etc/nginx/secrets/default-valid-ingress-mtls-secret",
			},
			secrets.RefKey("default/invalid-ingress-mtls-secret", secrets.RoleCA): {
				Secret: invalidSecret,
				Error:  invalidErr,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	for _, test := range tests {
		result := make(map[secrets.SecretRefKey]*secrets.SecretReference)

		err := lbc.addIngressMTLSSecretRefs(result, test.policies)
		if (err != nil) != test.wantErr {
			t.Errorf("addIngressMTLSSecretRefs() returned %v, for the case of %v", err, test.msg)
		}

		if diff := cmp.Diff(test.expectedSecretRefs, result, cmp.Comparer(errorComparer)); diff != "" {
			t.Errorf("addIngressMTLSSecretRefs() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestAddEgressMTLSSecrets(t *testing.T) {
	t.Parallel()
	invalidErr := errors.New("invalid")
	validMTLSSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-egress-mtls-secret",
			Namespace: "default",
		},
		Type: api_v1.SecretTypeTLS,
	}
	validTrustedSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-egress-trusted-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeCA,
	}
	invalidMTLSSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-egress-mtls-secret",
			Namespace: "default",
		},
		Type: api_v1.SecretTypeTLS,
	}
	invalidTrustedSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-egress-trusted-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeCA,
	}

	tests := []struct {
		policies           []*conf_v1.Policy
		expectedSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		wantErr            bool
		msg                string
	}{
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "valid-egress-mtls-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-egress-mtls-secret", secrets.RoleTLS): {
					Secret: validMTLSSecret,
					Path:   "/etc/nginx/secrets/default-valid-egress-mtls-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid TLS secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-egress-trusted-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TrustedCertSecret: "valid-egress-trusted-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-egress-trusted-secret", secrets.RoleCA): {
					Secret: validTrustedSecret,
					Path:   "/etc/nginx/secrets/default-valid-egress-trusted-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid TrustedCA secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret:         "valid-egress-mtls-secret",
							TrustedCertSecret: "valid-egress-trusted-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-egress-mtls-secret", secrets.RoleTLS): {
					Secret: validMTLSSecret,
					Path:   "/etc/nginx/secrets/default-valid-egress-mtls-secret",
				},
				secrets.RefKey("default/valid-egress-trusted-secret", secrets.RoleCA): {
					Secret: validTrustedSecret,
					Path:   "/etc/nginx/secrets/default-valid-egress-trusted-secret",
				},
			},
			wantErr: false,
			msg:     "test getting valid secrets",
		},
		{
			policies:           []*conf_v1.Policy{},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with no policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "ingress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with wrong policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TLSSecret: "invalid-egress-mtls-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-egress-mtls-secret", secrets.RoleTLS): {
					Secret: invalidMTLSSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "test getting invalid TLS secret",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "egress-mtls-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						EgressMTLS: &conf_v1.EgressMTLS{
							TrustedCertSecret: "invalid-egress-trusted-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-egress-trusted-secret", secrets.RoleCA): {
					Secret: invalidTrustedSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "test getting invalid TrustedCA secret",
		},
	}

	lbc := LoadBalancerController{
		secretStore: secrets.NewFakeSecretsStore(map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/valid-egress-mtls-secret", secrets.RoleTLS): {
				Secret: validMTLSSecret,
				Path:   "/etc/nginx/secrets/default-valid-egress-mtls-secret",
			},
			secrets.RefKey("default/valid-egress-trusted-secret", secrets.RoleCA): {
				Secret: validTrustedSecret,
				Path:   "/etc/nginx/secrets/default-valid-egress-trusted-secret",
			},
			secrets.RefKey("default/invalid-egress-mtls-secret", secrets.RoleTLS): {
				Secret: invalidMTLSSecret,
				Error:  invalidErr,
			},
			secrets.RefKey("default/invalid-egress-trusted-secret", secrets.RoleCA): {
				Secret: invalidTrustedSecret,
				Error:  invalidErr,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	for _, test := range tests {
		result := make(map[secrets.SecretRefKey]*secrets.SecretReference)

		err := lbc.addEgressMTLSSecretRefs(result, test.policies)
		if (err != nil) != test.wantErr {
			t.Errorf("addEgressMTLSSecretRefs() returned %v, for the case of %v", err, test.msg)
		}
		if diff := cmp.Diff(test.expectedSecretRefs, result, cmp.Comparer(errorComparer)); diff != "" {
			t.Errorf("addEgressMTLSSecretRefs() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestAddOidcSecret(t *testing.T) {
	t.Parallel()
	invalidErr := errors.New("invalid")
	validSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "valid-oidc-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": nil,
		},
		Type: secrets.SecretTypeOIDC,
	}
	invalidSecret := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "invalid-oidc-secret",
			Namespace: "default",
		},
		Type: secrets.SecretTypeOIDC,
	}

	tests := []struct {
		policies           []*conf_v1.Policy
		expectedSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		wantErr            bool
		msg                string
	}{
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret: "valid-oidc-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/valid-oidc-secret", secrets.RoleOIDC): {
					Secret: validSecret,
				},
			},
			wantErr: false,
			msg:     "test getting valid secret",
		},
		{
			policies:           []*conf_v1.Policy{},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with no policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						AccessControl: &conf_v1.AccessControl{
							Allow: []string{"127.0.0.1"},
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			wantErr:            false,
			msg:                "test getting valid secret with wrong policy",
		},
		{
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "oidc-policy",
						Namespace: "default",
					},
					Spec: conf_v1.PolicySpec{
						OIDC: &conf_v1.OIDC{
							ClientSecret: "invalid-oidc-secret",
						},
					},
				},
			},
			expectedSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/invalid-oidc-secret", secrets.RoleOIDC): {
					Secret: invalidSecret,
					Error:  invalidErr,
				},
			},
			wantErr: true,
			msg:     "test getting invalid secret",
		},
	}

	lbc := LoadBalancerController{
		secretStore: secrets.NewFakeSecretsStore(map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/valid-oidc-secret", secrets.RoleOIDC): {
				Secret: validSecret,
			},
			secrets.RefKey("default/invalid-oidc-secret", secrets.RoleOIDC): {
				Secret: invalidSecret,
				Error:  invalidErr,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	for _, test := range tests {
		result := make(map[secrets.SecretRefKey]*secrets.SecretReference)

		err := lbc.addOIDCSecretRefs(result, test.policies)
		if (err != nil) != test.wantErr {
			t.Errorf("addOIDCSecretRefs() returned %v, for the case of %v", err, test.msg)
		}

		if diff := cmp.Diff(test.expectedSecretRefs, result, cmp.Comparer(errorComparer)); diff != "" {
			t.Errorf("addOIDCSecretRefs() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestPreSyncSecrets(t *testing.T) {
	t.Parallel()

	newSecretLister := func(secret *api_v1.Secret) cache.Store {
		return &fakeStore{
			FakeCustomStore: cache.FakeCustomStore{
				ListFunc: func() []interface{} {
					return []interface{}{secret}
				},
			},
		}
	}

	secretA := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "jwk-a",
			Namespace: "namespace-a",
		},
		Type: api_v1.SecretTypeOpaque,
		Data: map[string][]byte{
			secrets.JWTKeyKey: []byte("{}"),
		},
	}

	secretB := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "jwk-b",
			Namespace: "namespace-b",
		},
		Type: api_v1.SecretTypeOpaque,
		Data: map[string][]byte{
			secrets.JWTKeyKey: []byte("{}"),
		},
	}

	disabledLister := &fakeStore{
		FakeCustomStore: cache.FakeCustomStore{
			ListFunc: func() []interface{} {
				panic("disabled Secret lister must not be called")
			},
		},
	}

	secretStore := secrets.NewLocalSecretStore(fakeSecretFileManager{})

	lbc := LoadBalancerController{
		secretStore: secretStore,
		namespacedInformers: registryFrom(map[string]*namespacedInformer{
			"namespace-a": {
				secretLister:              newSecretLister(secretA),
				isSecretsEnabledNamespace: true,
			},
			"disabled": {
				secretLister:              disabledLister,
				isSecretsEnabledNamespace: false,
			},
			"namespace-b": {
				secretLister:              newSecretLister(secretB),
				isSecretsEnabledNamespace: true,
			},
		}),
		Logger: nl.LoggerFromContext(context.Background()),
	}

	lbc.preSyncSecrets()

	if got := secretStore.SecretCount(); got != 0 {
		t.Errorf("SecretCount() before resolution = %d, want 0", got)
	}

	tests := []struct {
		key string
	}{
		{key: "namespace-a/jwk-a"},
		{key: "namespace-b/jwk-b"},
	}

	for _, test := range tests {
		ref := secretStore.GetSecret(test.key, secrets.RoleJWK)
		if ref.Error != nil {
			t.Errorf("GetSecret(%q, RoleJWK) returned error: %v", test.key, ref.Error)
		}
	}

	if ref := secretStore.GetSecret("disabled/sentinel", secrets.RoleJWK); ref.Error == nil {
		t.Error("disabled namespace Secret unexpectedly existed in the store")
	}

	if got := secretStore.SecretCount(); got != 2 {
		t.Errorf("SecretCount() after resolving enabled Secrets = %d, want 2", got)
	}
}

func TestSyncSecretUnreferencedDoesNotMaterializeOrReload(t *testing.T) {
	t.Parallel()

	manager := newSecretReconciliationNginxManager()
	lbc := newBatchTestLBC(t, manager)

	secretCache := cache.NewStore(cache.MetaNamespaceKeyFunc)
	secretObj := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "unreferenced",
			Namespace: "default",
		},
		Type: api_v1.SecretTypeOpaque,
		Data: map[string][]byte{
			secrets.JWTKeyKey: []byte("{}"),
		},
	}

	if err := secretCache.Add(secretObj); err != nil {
		t.Fatalf("failed to add Secret to cache: %v", err)
	}

	lbc.namespacedInformers.Get("default").secretLister = secretCache
	lbc.secretStore = secrets.NewLocalSecretStore(lbc.configurator, secrets.WithSecretResolver(lbc.getSecret))
	lbc.areCustomResourcesEnabled = false
	lbc.plmEnabled = false

	key := "default/unreferenced"

	assertInert := func(stage string) {
		t.Helper()

		if got := lbc.secretStore.SecretCount(); got != 0 {
			t.Errorf("%s: SecretCount() = %d, want 0", stage, got)
		}
		if lbc.secretStore.(*secrets.LocalSecretStore).HoldsSecret(key) {
			t.Errorf("%s: unreferenced Secret unexpectedly held in memory", stage)
		}
		if got := len(manager.CreatedSecretNames); got != 0 {
			t.Errorf("%s: created %d Secret files, want 0", stage, got)
		}
		if got := len(manager.CreatedConfigNames); got != 0 {
			t.Errorf("%s: created %d configuration files, want 0", stage, got)
		}
		if manager.reloadCalls != 0 {
			t.Errorf("%s: reload count = %d, want 0", stage, manager.reloadCalls)
		}
	}

	lbc.syncSecret(task{
		Kind: secret,
		Key:  key,
	})
	assertInert("initial sync")

	updatedSecret := secretObj.DeepCopy()
	updatedSecret.Data[secrets.JWTKeyKey] = []byte(`{"keys":[]}`)

	if err := secretCache.Update(updatedSecret); err != nil {
		t.Fatalf("failed to update Secret in cache: %v", err)
	}

	lbc.syncSecret(task{
		Kind: secret,
		Key:  key,
	})
	assertInert("updated sync")

	ref := lbc.secretStore.GetSecret(key, secrets.RoleJWK)
	if ref.Error != nil {
		t.Fatalf("cached Secret could not be resolved: %v", ref.Error)
	}
	if !lbc.secretStore.(*secrets.LocalSecretStore).HoldsSecret(key) {
		t.Errorf("Secret should be held in memory after resolution")
	}
	if got := string(ref.Secret.Data[secrets.JWTKeyKey]); got != `{"keys":[]}` {
		t.Errorf("cached JWK = %q, want updated value", got)
	}
}

func TestSyncSecretReferencedLifecycle(t *testing.T) {
	t.Parallel()

	manager := newSecretReconciliationNginxManager()
	lbc := newBatchTestLBC(t, manager)

	secretCache := cache.NewStore(cache.MetaNamespaceKeyFunc)
	secretObj := &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "test-secret",
			Namespace: "default",
		},
		Type: api_v1.SecretTypeOpaque,
		Data: map[string][]byte{
			secrets.JWTKeyKey: []byte(`{"keys":[]}`),
		},
	}
	if err := secretCache.Add(secretObj); err != nil {
		t.Fatalf("failed to add Secret to cache: %v", err)
	}

	lbc.namespacedInformers.Get("default").secretLister = secretCache
	localStore := secrets.NewLocalSecretStore(lbc.configurator, secrets.WithSecretResolver(lbc.getSecret))
	lbc.secretStore = localStore
	lbc.areCustomResourcesEnabled = false
	lbc.plmEnabled = false
	lbc.configuration.CompleteStartup()

	key := "default/test-secret"

	// 1. Unreferenced secret sync does NOT retain the secret in LocalSecretStore.
	lbc.syncSecret(task{Kind: secret, Key: key})
	if localStore.HoldsSecret(key) {
		t.Fatalf("HoldsSecret(%q) = true after unreferenced sync, want false", key)
	}

	// 2. An Ingress arrives and references the secret. GetSecret lazily resolves from Informer.
	ref := lbc.secretStore.GetSecret(key, secrets.RoleJWK)
	if ref.Error != nil {
		t.Fatalf("GetSecret(%q, RoleJWK) error = %v, want nil", key, ref.Error)
	}
	if !localStore.HoldsSecret(key) {
		t.Fatalf("HoldsSecret(%q) = false after lazy resolution, want true", key)
	}

	// 3. Simulate Ingress added to configuration so the secret is now referenced.
	ing := &networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:              "test-ing",
			Namespace:         "default",
			CreationTimestamp: meta_v1.Now(),
			Annotations: map[string]string{
				"kubernetes.io/ingress.class": "nginx",
			},
		},
		Spec: networking.IngressSpec{
			TLS: []networking.IngressTLS{
				{
					Hosts:      []string{"example.com"},
					SecretName: "test-secret",
				},
			},
			Rules: []networking.IngressRule{
				{
					Host: "example.com",
				},
			},
		},
	}
	_, problems := lbc.configuration.AddOrUpdateIngress(ing)
	if len(problems) > 0 {
		t.Fatalf("AddOrUpdateIngress() problems = %v", problems)
	}

	// 4. Update the secret in informer cache.
	updatedSecret := secretObj.DeepCopy()
	updatedSecret.Data[secrets.JWTKeyKey] = []byte(`{"keys":[{"kty":"oct"}]}`)
	if err := secretCache.Update(updatedSecret); err != nil {
		t.Fatalf("failed to update Secret in cache: %v", err)
	}

	// 5. syncSecret now sees the secret is referenced and updates it in LocalSecretStore.
	lbc.syncSecret(task{Kind: secret, Key: key})
	if !localStore.HoldsSecret(key) {
		t.Fatalf("HoldsSecret(%q) = false after referenced sync, want true", key)
	}

	// 6. Remove Ingress from configuration. Now the secret is unreferenced again.
	lbc.configuration.DeleteIngress("default/test-ing")

	// 7. syncSecret now evicts the unreferenced secret from LocalSecretStore.
	lbc.syncSecret(task{Kind: secret, Key: key})
	if localStore.HoldsSecret(key) {
		t.Fatalf("HoldsSecret(%q) = true after dereferencing, want false", key)
	}

	// 8. Delete the secret from cache to simulate secret deletion in K8s.
	if err := secretCache.Delete(secretObj); err != nil {
		t.Fatalf("failed to delete Secret from cache: %v", err)
	}

	// 9. Query the deleted secret: returns error, but does NOT poison refs with negative cache.
	missingRef := lbc.secretStore.GetSecret(key, secrets.RoleJWK)
	if missingRef.Error == nil {
		t.Fatal("expected error on deleted secret, got nil")
	}

	// 10. Re-create the secret in K8s cache BEFORE the referencing Ingress is created.
	if err := secretCache.Add(secretObj); err != nil {
		t.Fatalf("failed to add recreated Secret to cache: %v", err)
	}
	// syncSecret runs while still unreferenced -> evicts, but does NOT leave stale negative refs.
	lbc.syncSecret(task{Kind: secret, Key: key})
	if localStore.HoldsSecret(key) {
		t.Fatalf("HoldsSecret(%q) = true after unreferenced sync, want false", key)
	}

	// 11. Now Ingress arrives and requests the secret. GetSecret lazily resolves from Informer.
	refAfterRecreate := lbc.secretStore.GetSecret(key, secrets.RoleJWK)
	if refAfterRecreate.Error != nil {
		t.Fatalf("GetSecret(%q, RoleJWK) error after recreation = %v, want nil", key, refAfterRecreate.Error)
	}
	if !localStore.HoldsSecret(key) {
		t.Fatalf("HoldsSecret(%q) = false after lazy resolution of recreated secret, want true", key)
	}
}

func TestWriteSpecialSecretsDispatch(t *testing.T) {
	t.Parallel()

	special := specialSecrets{
		defaultServerSecret: "nginx-ingress/default-server-secret",
		wildcardTLSSecret:   "nginx-ingress/wildcard-secret",
		licenseSecret:       "nginx-ingress/license-secret",
		clientAuthSecret:    "nginx-ingress/client-auth-secret",
		trustedCertSecret:   "nginx-ingress/trusted-cert-secret",
	}

	tlsData := map[string][]byte{
		"tls.crt": []byte("cert"),
		"tls.key": []byte("key"),
	}

	tests := []struct {
		name               string
		secretNsName       string
		special            *specialSecrets
		data               map[string][]byte
		specialTLSSecrets  []string
		wantCreatedSecrets []string
		wantOK             bool
	}{
		{
			name:               "license secret",
			secretNsName:       special.licenseSecret,
			data:               map[string][]byte{configs.LicenseSecretFileName: []byte("license-data")},
			wantCreatedSecrets: []string{"license.jwt"},
			wantOK:             true,
		},
		{
			name:         "trusted cert secret writes the fixed mgmt CA paths",
			secretNsName: special.trustedCertSecret,
			data: map[string][]byte{
				configs.CACrtKey: []byte("cert"),
				configs.CACrlKey: []byte("crl"),
			},
			wantCreatedSecrets: []string{"mgmt/ca.crt", "mgmt/ca.crl"},
			wantOK:             true,
		},
		{
			name:               "client auth secret",
			secretNsName:       special.clientAuthSecret,
			data:               tlsData,
			wantCreatedSecrets: []string{"mgmt/client"},
			wantOK:             true,
		},
		{
			name:               "default server secret",
			secretNsName:       special.defaultServerSecret,
			data:               tlsData,
			specialTLSSecrets:  []string{configs.DefaultServerSecretFileName},
			wantCreatedSecrets: []string{"default"},
			wantOK:             true,
		},
		{
			name:               "wildcard TLS secret",
			secretNsName:       special.wildcardTLSSecret,
			data:               tlsData,
			specialTLSSecrets:  []string{configs.WildcardSecretFileName},
			wantCreatedSecrets: []string{"wildcard"},
			wantOK:             true,
		},
		{
			name:         "overlapping default server TLS and management client auth writes both representations",
			secretNsName: "nginx-ingress/shared-secret",
			special: &specialSecrets{
				defaultServerSecret: "nginx-ingress/shared-secret",
				clientAuthSecret:    "nginx-ingress/shared-secret",
			},
			data: tlsData,
			wantCreatedSecrets: []string{
				"default",
				"mgmt/client",
			},
			wantOK: true,
		},
		{
			name:         "overlapping TLS and trusted cert writes all representations",
			secretNsName: "nginx-ingress/shared-secret",
			special: &specialSecrets{
				defaultServerSecret: "nginx-ingress/shared-secret",
				trustedCertSecret:   "nginx-ingress/shared-secret",
			},
			data: map[string][]byte{
				"tls.crt":        []byte("cert"),
				"tls.key":        []byte("key"),
				secrets.CAKey:    []byte("ca-cert"),
				secrets.CACrlKey: []byte("ca-crl"),
			},
			wantCreatedSecrets: []string{
				"default",
				"mgmt/ca.crt",
				"mgmt/ca.crl",
			},
			wantOK: true,
		},
		{
			name:         "overlapping TLS and wildcard TLS writes both representations",
			secretNsName: "nginx-ingress/shared-secret",
			special: &specialSecrets{
				defaultServerSecret: "nginx-ingress/shared-secret",
				wildcardTLSSecret:   "nginx-ingress/shared-secret",
			},
			data: tlsData,
			wantCreatedSecrets: []string{
				"default",
				"wildcard",
			},
			wantOK: true,
		},
		{
			name:               "secret that is not special writes nothing",
			secretNsName:       "default/some-other-secret",
			data:               tlsData,
			wantCreatedSecrets: nil,
			wantOK:             true,
		},
		{
			name:               "license secret missing its key is rejected",
			secretNsName:       special.licenseSecret,
			data:               map[string][]byte{},
			wantCreatedSecrets: nil,
			wantOK:             false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			secCfg := special
			if test.special != nil {
				secCfg = *test.special
			}

			ns, name, found := strings.Cut(test.secretNsName, "/")
			if !found {
				t.Fatalf("malformed test fixture %q, want <namespace>/<name>", test.secretNsName)
			}

			manager := newTestNginxManager()
			lbc := LoadBalancerController{
				configurator:   createTestPolicySyncConfigurator(t, manager),
				recorder:       record.NewFakeRecorder(100),
				specialSecrets: secCfg,
				metadata: controllerMetadata{
					pod: &api_v1.Pod{
						ObjectMeta: meta_v1.ObjectMeta{Name: "nginx-ingress", Namespace: "nginx-ingress"},
					},
				},
				Logger: nl.LoggerFromContext(context.Background()),
			}

			secret := &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Name: name, Namespace: ns},
				Data:       test.data,
			}

			update := lbc.specialSecrets.updateFor(
				test.secretNsName,
				lbc.configurator.DynamicSSLReloadEnabled(),
			)

			got := lbc.writeSpecialSecrets(lbc.Logger, secret, update)

			if got != test.wantOK {
				t.Errorf("writeSpecialSecrets() = %v, want %v", got, test.wantOK)
			}
			if diff := cmp.Diff(test.wantCreatedSecrets, manager.CreatedSecretNames); diff != "" {
				t.Errorf("writeSpecialSecrets() secret files (-want +got):\n%s", diff)
			}
		})
	}
}

func TestValidateSpecialSecretMultiRole(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		roles   []specialSecretRole
		data    map[string][]byte
		wantErr bool
	}{
		{
			name:  "valid license with invalid TLS faild",
			roles: []specialSecretRole{specialLicense, specialDefaultTLS},
			data: map[string][]byte{
				configs.LicenseSecretFileName: []byte("jwt-token"),
				"tls.crt":                     []byte("invalid"),
			},
			wantErr: true,
		},
		{
			name:  "trusted CA missing ca.crt fails even if other roles pass",
			roles: []specialSecretRole{specialDefaultTLS, specialMGMTTrustedCA},
			data: map[string][]byte{
				"tls.crt": []byte("cert"),
				"tls.key": []byte("key"),
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			secret := &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{Name: "shared", Namespace: "nginx-ingress"},
				Data:       tc.data,
			}
			err := validateSpecialSecret(secret, tc.roles)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateSpecialSecret() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestSpecialSecretAllRoles(t *testing.T) {
	t.Parallel()

	secret := newSharedMGMTSecret(t, true)
	key := secret.Namespace + "/" + secret.Name

	manager := newTestNginxManager()
	lbc := &LoadBalancerController{
		configurator: createTestPolicySyncConfigurator(t, manager),
		recorder:     record.NewFakeRecorder(100),
		specialSecrets: specialSecrets{
			defaultServerSecret: key,
			wildcardTLSSecret:   key,
			licenseSecret:       key,
			clientAuthSecret:    key,
			trustedCertSecret:   key,
		},
		metadata: controllerMetadata{
			pod: &api_v1.Pod{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "nginx-ingress",
					Namespace: "nginx-ingress",
				},
			},
		},
		Logger: nl.LoggerFromContext(context.Background()),
	}

	update, ok := lbc.prepareSpecialSecretUpdate(lbc.Logger, secret)
	if !ok {
		t.Fatal("prepareSpecialSecretUpdate() rejected a valid all-role Secret")
	}

	if update.reload != specialReloadAllConfigs {
		t.Errorf("reload action = %v, want specialReloadAllConfigs", update.reload)
	}

	wantRoles := []specialSecretRole{
		specialDefaultTLS,
		specialWildcardTLS,
		specialLicense,
		specialMGMTClientAuth,
		specialMGMTTrustedCA,
	}
	if diff := cmp.Diff(wantRoles, update.roles); diff != "" {
		t.Errorf("special roles mismatch (-want +got):\n%s", diff)
	}

	wantFiles := []string{
		configs.LicenseSecretFileName,
		configs.DefaultServerSecretFileName,
		configs.WildcardSecretFileName,
		fmt.Sprintf("mgmt/%s", configs.ClientAuthCertSecretFileName),
		fmt.Sprintf("mgmt/%s", configs.CACrtKey),
		fmt.Sprintf("mgmt/%s", configs.CACrlKey),
	}
	if diff := cmp.Diff(wantFiles, manager.CreatedSecretNames); diff != "" {
		t.Errorf("created Secret files mismatch (-want +got):\n%s", diff)
	}
}

func TestSyncMGMTSecretsSharedSecret(t *testing.T) {
	t.Parallel()

	secret := newSharedMGMTSecret(t, true)
	client := fake.NewClientset(secret)
	lbc, manager, _ := newMGMTTestController(t, client)

	params := configs.NewDefaultMGMTConfigParams(context.Background())
	params.Secrets.License = secret.Name
	params.Secrets.ClientAuth = secret.Name
	params.Secrets.TrustedCert = secret.Name

	prepared := lbc.syncMGMTSecrets(params)

	if got := countSecretGetActions(client); got != 1 {
		t.Errorf("Secret GET count = %d, want 1", got)
	}

	wantFiles := []string{
		configs.LicenseSecretFileName,
		fmt.Sprintf("mgmt/%s", configs.ClientAuthCertSecretFileName),
		fmt.Sprintf("mgmt/%s", configs.CACrtKey),
		fmt.Sprintf("mgmt/%s", configs.CACrlKey),
	}
	if diff := cmp.Diff(wantFiles, manager.CreatedSecretNames); diff != "" {
		t.Errorf("created Secret files mismatch (-want +got):\n%s", diff)
	}

	if len(prepared) != 1 || prepared[0].Name != secret.Name {
		t.Errorf("prepared Secrets = %v, want one shared Secret", prepared)
	}

	if params.Secrets.TrustedCRL != secret.Name {
		t.Errorf(
			"TrustedCRL = %q, want %q",
			params.Secrets.TrustedCRL,
			secret.Name,
		)
	}

	key := secret.Namespace + "/" + secret.Name
	if lbc.specialSecrets.licenseSecret != key {
		t.Errorf("license Secret key = %q, want %q", lbc.specialSecrets.licenseSecret, key)
	}
	if lbc.specialSecrets.clientAuthSecret != key {
		t.Errorf("client-auth Secret key = %q, want %q", lbc.specialSecrets.clientAuthSecret, key)
	}
	if lbc.specialSecrets.trustedCertSecret != key {
		t.Errorf("trusted-CA Secret key = %q, want %q", lbc.specialSecrets.trustedCertSecret, key)
	}
}

func TestSyncMGMTSecretsClearsStaleCRL(t *testing.T) {
	t.Parallel()

	secret := newSharedMGMTSecret(t, false)
	client := fake.NewClientset(secret)
	lbc, _, _ := newMGMTTestController(t, client)

	params := configs.NewDefaultMGMTConfigParams(context.Background())
	params.Secrets.TrustedCert = secret.Name
	params.Secrets.TrustedCRL = "old-crl"

	prepared := lbc.syncMGMTSecrets(params)

	if params.Secrets.TrustedCRL != "" {
		t.Errorf("TrustedCRL = %q, want empty", params.Secrets.TrustedCRL)
	}
	if len(prepared) != 1 {
		t.Errorf("prepared Secret count = %d, want 1", len(prepared))
	}
}

func TestSyncMGMTSecretsMissingSecret(t *testing.T) {
	t.Parallel()

	client := fake.NewClientset()
	lbc, manager, recorder := newMGMTTestController(t, client)

	params := configs.NewDefaultMGMTConfigParams(context.Background())
	params.Secrets.License = "missing"
	params.Secrets.ClientAuth = "missing"
	params.Secrets.TrustedCert = "missing"

	prepared := lbc.syncMGMTSecrets(params)

	if got := countSecretGetActions(client); got != 1 {
		t.Errorf("Secret GET count = %d, want 1", got)
	}
	if len(prepared) != 0 {
		t.Errorf("prepared Secret count = %d, want 0", len(prepared))
	}
	if len(manager.CreatedSecretNames) != 0 {
		t.Errorf("created Secret files = %v, want none", manager.CreatedSecretNames)
	}
	if events := drainRecorderEvents(recorder); len(events) != 0 {
		t.Errorf("events = %v, want none", events)
	}

	key := "nginx-ingress/missing"
	if lbc.specialSecrets.licenseSecret != key ||
		lbc.specialSecrets.clientAuthSecret != key ||
		lbc.specialSecrets.trustedCertSecret != key {
		t.Error("configured missing Secret names were not retained")
	}
}

func TestSyncMGMTSecretsRejectsInvalidSharedSecret(t *testing.T) {
	t.Parallel()

	secret := newSharedMGMTSecret(t, true)
	delete(secret.Data, secrets.LicenseKey)

	client := fake.NewClientset(secret)
	lbc, manager, recorder := newMGMTTestController(t, client)

	params := configs.NewDefaultMGMTConfigParams(context.Background())
	params.Secrets.License = secret.Name
	params.Secrets.ClientAuth = secret.Name
	params.Secrets.TrustedCert = secret.Name

	prepared := lbc.syncMGMTSecrets(params)

	if got := countSecretGetActions(client); got != 1 {
		t.Errorf("Secret GET count = %d, want 1", got)
	}
	if len(prepared) != 0 {
		t.Errorf("prepared Secret count = %d, want 0", len(prepared))
	}
	if len(manager.CreatedSecretNames) != 0 {
		t.Errorf("created Secret files = %v, want none", manager.CreatedSecretNames)
	}

	events := drainRecorderEvents(recorder)
	rejected := 0
	updated := 0
	for _, event := range events {
		if strings.Contains(event, nl.EventReasonRejected) {
			rejected++
		}
		if strings.Contains(event, nl.EventReasonSecretUpdated) {
			updated++
		}
	}
	if rejected != 1 {
		t.Errorf("Rejected event count = %d, want 1; events=%v", rejected, events)
	}
	if updated != 0 {
		t.Errorf("SecretUpdated event count = %d, want 0; events=%v", updated, events)
	}
}

func TestSyncMGMTSecretsClearsOldNames(t *testing.T) {
	t.Parallel()

	client := fake.NewClientset()
	lbc, _, _ := newMGMTTestController(t, client)

	lbc.specialSecrets.licenseSecret = "nginx-ingress/old-license"
	lbc.specialSecrets.clientAuthSecret = "nginx-ingress/old-client"
	lbc.specialSecrets.trustedCertSecret = "nginx-ingress/old-ca"

	params := configs.NewDefaultMGMTConfigParams(context.Background())
	prepared := lbc.syncMGMTSecrets(params)

	if len(prepared) != 0 {
		t.Errorf("prepared Secret count = %d, want 0", len(prepared))
	}
	if got := countSecretGetActions(client); got != 0 {
		t.Errorf("Secret GET count = %d, want 0", got)
	}
	if lbc.specialSecrets.licenseSecret != "" {
		t.Errorf("license Secret = %q, want empty", lbc.specialSecrets.licenseSecret)
	}
	if lbc.specialSecrets.clientAuthSecret != "" {
		t.Errorf("client-auth Secret = %q, want empty", lbc.specialSecrets.clientAuthSecret)
	}
	if lbc.specialSecrets.trustedCertSecret != "" {
		t.Errorf("trusted-CA Secret = %q, want empty", lbc.specialSecrets.trustedCertSecret)
	}
}

func newMGMTTestController(
	t *testing.T,
	client *fake.Clientset,
) (*LoadBalancerController, *testNginxManager, *record.FakeRecorder) {
	t.Helper()

	manager := newTestNginxManager()
	recorder := record.NewFakeRecorder(100)

	lbc := &LoadBalancerController{
		client:       client,
		configurator: createTestPolicySyncConfigurator(t, manager),
		recorder:     recorder,
		metadata: controllerMetadata{
			namespace: "nginx-ingress",
			pod: &api_v1.Pod{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "nginx-ingress",
					Namespace: "nginx-ingress",
				},
			},
		},
		Logger: nl.LoggerFromContext(context.Background()),
	}

	return lbc, manager, recorder
}

func runMGMTSecretReloadTest(t *testing.T, reloadErr error) (eventsAtReload []string, events []string, reloadCalls int, filesAtReload int) {
	t.Helper()

	secret := newSharedMGMTSecret(t, true)
	manager := newSecretReconciliationNginxManager()
	manager.reloadErr = reloadErr

	lbc := newBatchTestLBC(t, manager)
	recorder := record.NewFakeRecorder(100)

	lbc.recorder = recorder
	lbc.isNginxPlus = true
	lbc.client = fake.NewClientset(secret)
	lbc.metadata.namespace = "nginx-ingress"
	lbc.metadata.pod.Name = "nginx-ingress"
	lbc.metadata.pod.Namespace = "nginx-ingress"
	lbc.mgmtConfigMap = &api_v1.ConfigMap{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "mgmt",
			Namespace: "nginx-ingress",
		},
		Data: map[string]string{
			"license-token-secret-name":           secret.Name,
			"ssl-certificate-secret-name":         secret.Name,
			"ssl-trusted-certificate-secret-name": secret.Name,
		},
	}

	manager.onReload = func() {
		eventsAtReload = drainRecorderEvents(recorder)
		filesAtReload = len(manager.CreatedSecretNames)
	}

	lbc.configurator.EnableReloads()
	lbc.updateAllConfigs()

	reloadCalls = manager.reloadCalls
	events = append(
		eventsAtReload,
		drainRecorderEvents(recorder)...,
	)

	return eventsAtReload, events, reloadCalls, filesAtReload
}

func TestUpdateAllConfigsClearsMGMTSecretNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		mgmtConfigMap *api_v1.ConfigMap
	}{
		{
			name:          "deleted MGMT ConfigMap",
			mgmtConfigMap: nil,
		},
		{
			name: "invalid empty MGMT ConfigMap",
			mgmtConfigMap: &api_v1.ConfigMap{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "mgmt",
					Namespace: "nginx-ingress",
				},
				Data: map[string]string{},
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			manager := newSecretReconciliationNginxManager()
			lbc := newBatchTestLBC(t, manager)

			lbc.isNginxPlus = true
			lbc.client = fake.NewClientset()
			lbc.mgmtConfigMap = test.mgmtConfigMap
			lbc.metadata.namespace = "nginx-ingress"

			lbc.specialSecrets = specialSecrets{
				defaultServerSecret: "nginx-ingress/default",
				wildcardTLSSecret:   "nginx-ingress/wildcard",
				licenseSecret:       "nginx-ingress/old-license",
				clientAuthSecret:    "nginx-ingress/old-client",
				trustedCertSecret:   "nginx-ingress/old-ca",
			}

			lbc.updateAllConfigs()

			if lbc.specialSecrets.licenseSecret != "" {
				t.Errorf("license Secret = %q, want empty", lbc.specialSecrets.licenseSecret)
			}
			if lbc.specialSecrets.clientAuthSecret != "" {
				t.Errorf("client-auth Secret = %q, want empty", lbc.specialSecrets.clientAuthSecret)
			}
			if lbc.specialSecrets.trustedCertSecret != "" {
				t.Errorf("trusted-CA Secret = %q, want empty", lbc.specialSecrets.trustedCertSecret)
			}

			if got := lbc.specialSecrets.defaultServerSecret; got != "nginx-ingress/default" {
				t.Errorf("default-server Secret = %q, want unchanged", got)
			}
			if got := lbc.specialSecrets.wildcardTLSSecret; got != "nginx-ingress/wildcard" {
				t.Errorf("wildcard Secret = %q, want unchanged", got)
			}

			if lbc.configurator.MgmtCfgParams == nil {
				t.Error("Configurator MGMT parameters must not be nil")
			}
		})
	}
}

// mainConfigCountingManager counts CreateMainConfig calls, which only updateAllConfigs reaches.
type mainConfigCountingManager struct {
	*testNginxManager
	mainConfigs int
}

func (m *mainConfigCountingManager) CreateMainConfig(content []byte) (bool, error) {
	m.mainConfigs++
	return m.FakeManager.CreateMainConfig(content)
}

// A full regeneration before ready would consume the config-safety startup batch,
// leaving the real startup sync to validate every file with its own nginx -t.
func TestSyncSecretTrustedCADefersFullUpdateUntilReady(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		isNginxReady    bool
		wantMainConfigs int
	}{
		{name: "before ready skips full update", isNginxReady: false, wantMainConfigs: 0},
		{name: "after ready runs full update", isNginxReady: true, wantMainConfigs: 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			trustedSecret := newSharedMGMTSecret(t, false)
			key := trustedSecret.Namespace + "/" + trustedSecret.Name

			manager := &mainConfigCountingManager{testNginxManager: newTestNginxManager()}
			lbc := newBatchTestLBC(t, manager)
			lbc.isNginxReady = test.isNginxReady
			lbc.specialSecrets = specialSecrets{trustedCertSecret: key}

			secretCache := cache.NewStore(cache.MetaNamespaceKeyFunc)
			if err := secretCache.Add(trustedSecret); err != nil {
				t.Fatalf("failed to add Secret to cache: %v", err)
			}
			lbc.namespacedInformers = registryFrom(map[string]*namespacedInformer{
				trustedSecret.Namespace: {secretLister: secretCache, isSecretsEnabledNamespace: true},
			})
			lbc.secretStore = secrets.NewLocalSecretStore(lbc.configurator, secrets.WithSecretResolver(lbc.getSecret))

			lbc.syncSecret(task{Kind: secret, Key: key})

			if manager.mainConfigs != test.wantMainConfigs {
				t.Errorf("CreateMainConfig calls = %d, want %d", manager.mainConfigs, test.wantMainConfigs)
			}
			wantCA := fmt.Sprintf("mgmt/%s", configs.CACrtKey)
			if !slices.Contains(manager.CreatedSecretNames, wantCA) {
				t.Errorf("created Secret files = %v, want %q", manager.CreatedSecretNames, wantCA)
			}
		})
	}
}

func TestUpdateAllConfigsMGMTSecretEventsAfterSuccessfulReload(t *testing.T) {
	t.Parallel()

	eventsAtReload, events, reloadCalls, filesAtReload := runMGMTSecretReloadTest(t, nil)

	got := map[string]int{
		"reloads":       reloadCalls,
		"filesAtReload": filesAtReload,
		"earlyEvents": countEventsContaining(
			eventsAtReload,
			"the special Secret",
		),
		"specialNormal": countEventsContaining(
			events,
			"the special Secret",
			api_v1.EventTypeNormal+" "+nl.EventReasonSecretUpdated,
		),
		"specialFailed": countEventsContaining(
			events,
			"the special Secret",
			api_v1.EventTypeWarning+" "+nl.EventReasonUpdatedWithError,
		),
		"mgmtNormal": countEventsContaining(
			events,
			"MGMT ConfigMap",
			api_v1.EventTypeNormal+" "+nl.EventReasonUpdated,
		),
		"mgmtFailed": countEventsContaining(
			events,
			"MGMT ConfigMap",
			api_v1.EventTypeWarning+" "+nl.EventReasonUpdatedWithError,
		),
		"earlyMGMTEvents": countEventsContaining(
			eventsAtReload,
			"MGMT ConfigMap",
		),
	}

	want := map[string]int{
		"reloads":         1,
		"filesAtReload":   4,
		"earlyEvents":     0,
		"specialNormal":   1,
		"specialFailed":   0,
		"mgmtNormal":      1,
		"mgmtFailed":      0,
		"earlyMGMTEvents": 0,
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("reload result mismatch (-want +got):\n%s", diff)
	}
}

func TestUpdateAllConfigsMGMTSecretEventsAfterFailedReload(t *testing.T) {
	t.Parallel()

	reloadErr := errors.New("injected reload failure")
	eventsAtReload, events, reloadCalls, filesAtReload := runMGMTSecretReloadTest(t, reloadErr)

	got := map[string]int{
		"reloads":       reloadCalls,
		"filesAtReload": filesAtReload,
		"earlyEvents": countEventsContaining(
			eventsAtReload,
			"the special Secret",
		),
		"specialNormal": countEventsContaining(
			events,
			"the special Secret",
			api_v1.EventTypeNormal+" "+nl.EventReasonSecretUpdated,
		),
		"specialFailed": countEventsContaining(
			events,
			"the special Secret",
			api_v1.EventTypeWarning+" "+nl.EventReasonUpdatedWithError,
		),
		"mgmtNormal": countEventsContaining(
			events,
			"MGMT ConfigMap",
			api_v1.EventTypeNormal+" "+nl.EventReasonUpdated,
		),
		"mgmtFailed": countEventsContaining(
			events,
			"MGMT ConfigMap",
			api_v1.EventTypeWarning+" "+nl.EventReasonUpdatedWithError,
		),
		"errorEvents": countEventsContaining(
			events,
			reloadErr.Error(),
		),
		"earlyMGMTEvents": countEventsContaining(
			eventsAtReload,
			"MGMT ConfigMap",
		),
	}

	want := map[string]int{
		"reloads":         1,
		"filesAtReload":   4,
		"earlyEvents":     0,
		"specialNormal":   0,
		"specialFailed":   1,
		"mgmtNormal":      0,
		"mgmtFailed":      1,
		"errorEvents":     2,
		"earlyMGMTEvents": 0,
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("reload result mismatch (-want +got):\n%s", diff)
	}
}

func newSharedMGMTSecret(t *testing.T, withCRL bool) *api_v1.Secret {
	t.Helper()

	certPEM, keyPEM, err := cert.GenerateSelfSignedCertKey(
		"localhost",
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("failed to generate certificate: %v", err)
	}

	data := map[string][]byte{
		api_v1.TLSCertKey:       certPEM,
		api_v1.TLSPrivateKeyKey: keyPEM,
		secrets.CAKey:           certPEM,
		secrets.LicenseKey:      []byte("license"),
	}
	if withCRL {
		data[secrets.CACrlKey] = []byte("crl")
	}

	return &api_v1.Secret{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "shared",
			Namespace: "nginx-ingress",
		},
		Type: api_v1.SecretTypeOpaque,
		Data: data,
	}
}

func countSecretGetActions(client *fake.Clientset) int {
	count := 0
	for _, action := range client.Actions() {
		if action.GetVerb() == "get" &&
			action.GetResource().Resource == "secrets" {
			count++
		}
	}
	return count
}

func drainRecorderEvents(recorder *record.FakeRecorder) []string {
	var events []string

	for {
		select {
		case event := <-recorder.Events:
			events = append(events, event)
		default:
			return events
		}
	}
}

func countEventsContaining(events []string, values ...string) int {
	count := 0

	for _, event := range events {
		matches := true
		for _, value := range values {
			if !strings.Contains(event, value) {
				matches = false
				break
			}
		}
		if matches {
			count++
		}
	}

	return count
}

func TestNewTelemetryCollector(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		testCase          string
		input             NewLoadBalancerControllerInput
		collectorConfig   telemetry.CollectorConfig
		expectedCollector telemetry.Collector
	}{
		{
			testCase: "New Telemetry Collector with default values",
			input: NewLoadBalancerControllerInput{
				KubeClient:               fake.NewClientset(),
				EnableTelemetryReporting: true,
				LoggerContext:            context.Background(),
			},
			expectedCollector: telemetry.Collector{
				Config: telemetry.CollectorConfig{
					Period: 24 * time.Hour,
				},
				Exporter: &telemetry.StdoutExporter{},
			},
		},
		{
			testCase: "New Telemetry Collector with Telemetry Reporting set to false",
			input: NewLoadBalancerControllerInput{
				KubeClient:               fake.NewClientset(),
				EnableTelemetryReporting: false,
				LoggerContext:            context.Background(),
			},
			expectedCollector: telemetry.Collector{},
		},
	}

	for _, tc := range testCases {
		lbc := NewLoadBalancerController(tc.input)
		if reflect.DeepEqual(tc.expectedCollector, lbc.telemetryCollector) {
			t.Fatalf("Expected %v, but got %v", tc.expectedCollector, lbc.telemetryCollector)
		}
	}
}

func TestGenerateSecretNSName(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name     string
		secret   *api_v1.Secret
		expected string
	}{
		{
			name: "Valid secret",
			secret: &api_v1.Secret{
				ObjectMeta: meta_v1.ObjectMeta{
					Namespace: "testns",
					Name:      "test-secret",
				},
			},
			expected: "testns/test-secret",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := generateSecretNSName(tc.secret)
			if result != tc.expected {
				t.Fatalf("Expected %v, but got %v", tc.expected, result)
			}
		})
	}
}

func TestShouldForceReloadOnSecretUpdate(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name                    string
		roles                   []secrets.SecretRole
		dynamicSSLReloadEnabled bool
		expected                bool
	}{
		{
			name:                    "TLS server secret with dynamic SSL reload enabled skips forced reload",
			roles:                   []secrets.SecretRole{secrets.RoleTLS},
			dynamicSSLReloadEnabled: true,
			expected:                false,
		},
		{
			name:                    "TLS server secret with dynamic SSL reload disabled forces reload",
			roles:                   []secrets.SecretRole{secrets.RoleTLS},
			dynamicSSLReloadEnabled: false,
			expected:                true,
		},
		{
			name:                    "CA secret forces reload even when dynamic SSL reload is enabled",
			roles:                   []secrets.SecretRole{secrets.RoleCA},
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
		{
			name:                    "JWK secret forces reload even when dynamic SSL reload is enabled",
			roles:                   []secrets.SecretRole{secrets.RoleJWK},
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
		{
			name:                    "Htpasswd secret forces reload even when dynamic SSL reload is enabled",
			roles:                   []secrets.SecretRole{secrets.RoleHtpasswd},
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
		{
			name:                    "OIDC secret forces reload even when dynamic SSL reload is enabled",
			roles:                   []secrets.SecretRole{secrets.RoleOIDC},
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
		{
			name:                    "APIKey secret forces reload even when dynamic SSL reload is enabled",
			roles:                   []secrets.SecretRole{secrets.RoleAPIKey},
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
		{
			name:                    "CA secret forces reload when dynamic SSL reload is disabled",
			roles:                   []secrets.SecretRole{secrets.RoleCA},
			dynamicSSLReloadEnabled: false,
			expected:                true,
		},
		{
			name:                    "JWK secret forces reload when dynamic SSL reload is disabled",
			roles:                   []secrets.SecretRole{secrets.RoleJWK},
			dynamicSSLReloadEnabled: false,
			expected:                true,
		},
		{
			name:                    "Htpasswd secret forces reload when dynamic SSL reload is disabled",
			roles:                   []secrets.SecretRole{secrets.RoleHtpasswd},
			dynamicSSLReloadEnabled: false,
			expected:                true,
		},
		{
			name:                    "OIDC secret forces reload when dynamic SSL reload is disabled",
			roles:                   []secrets.SecretRole{secrets.RoleOIDC},
			dynamicSSLReloadEnabled: false,
			expected:                true,
		},
		{
			name:                    "APIKey secret forces reload when dynamic SSL reload is disabled",
			roles:                   []secrets.SecretRole{secrets.RoleAPIKey},
			dynamicSSLReloadEnabled: false,
			expected:                true,
		},
		{
			name:                    "TLS and CA roles force reload even when dynamic SSL reload is enabled",
			roles:                   []secrets.SecretRole{secrets.RoleTLS, secrets.RoleCA},
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
		{
			name:                    "Multiple TLS-only roles still skip forced reload",
			roles:                   []secrets.SecretRole{secrets.RoleTLS, secrets.RoleTLS},
			dynamicSSLReloadEnabled: true,
			expected:                false,
		},
		{
			name:                    "No resolved roles forces reload",
			roles:                   nil,
			dynamicSSLReloadEnabled: true,
			expected:                true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := shouldForceReloadOnSecretUpdate(tc.roles, tc.dynamicSSLReloadEnabled)
			if got != tc.expected {
				t.Fatalf("shouldForceReloadOnSecretUpdate(%q, %v) = %v, want %v",
					tc.roles, tc.dynamicSSLReloadEnabled, got, tc.expected)
			}
		})
	}
}

func TestCreateVirtualServerExWithZoneSync(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		testCase string
		input    NewLoadBalancerControllerInput
		vs       conf_v1.VirtualServer
		vsr      []*conf_v1.VirtualServerRoute
		expected configs.VirtualServerEx
	}{
		{
			testCase: "VirtualServerEx without Zone sync",
			input: NewLoadBalancerControllerInput{
				KubeClient:               fake.NewClientset(),
				EnableTelemetryReporting: false,
				LoggerContext:            context.Background(),
			},
			vs:  conf_v1.VirtualServer{},
			vsr: []*conf_v1.VirtualServerRoute{{}},
			expected: configs.VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{},
				VirtualServerRoutes: []*conf_v1.VirtualServerRoute{
					{},
				},
			},
		},
		{
			testCase: "VirtualServerEx with Zone sync",
			input: NewLoadBalancerControllerInput{
				KubeClient:               fake.NewClientset(),
				EnableTelemetryReporting: false,
				LoggerContext:            context.Background(),
				NginxConfigurator: &configs.Configurator{
					CfgParams: &configs.ConfigParams{
						ZoneSync: configs.ZoneSync{
							Enable: true,
						},
					},
				},
			},
			vs:  conf_v1.VirtualServer{},
			vsr: []*conf_v1.VirtualServerRoute{{}},
			expected: configs.VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{},
				VirtualServerRoutes: []*conf_v1.VirtualServerRoute{
					{},
				},
			},
		},
	}

	for _, tc := range testCases {
		lbc := NewLoadBalancerController(tc.input)
		vsEx := lbc.createVirtualServerEx(&tc.vs, tc.vsr, nil)
		if reflect.DeepEqual(vsEx, tc.expected) {
			t.Fatalf("Expected %v, but got %v", tc.expected, vsEx)
		}
	}
}

func TestVirtualServerRequiresEndpointsUpdate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		vsEx         *configs.VirtualServerEx
		svcNamespace string
		svcName      string
		expected     bool
	}{
		{
			name: "matches cross-namespace service in VirtualServer upstream",
			vsEx: &configs.VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default"},
					Spec: conf_v1.VirtualServerSpec{
						Upstreams: []conf_v1.Upstream{{Service: "backend-ns/backend-svc"}},
					},
				},
			},
			svcNamespace: "backend-ns",
			svcName:      "backend-svc",
			expected:     true,
		},
		{
			name: "does not match useClusterIP upstream",
			vsEx: &configs.VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default"},
					Spec: conf_v1.VirtualServerSpec{
						Upstreams: []conf_v1.Upstream{{Service: "backend-svc", Backup: "backup-svc", UseClusterIP: true}},
					},
				},
			},
			svcNamespace: "default",
			svcName:      "backup-svc",
			expected:     false,
		},
		{
			name: "does not match unrelated service",
			vsEx: &configs.VirtualServerEx{
				VirtualServer: &conf_v1.VirtualServer{
					ObjectMeta: meta_v1.ObjectMeta{Namespace: "default"},
					Spec: conf_v1.VirtualServerSpec{
						Upstreams: []conf_v1.Upstream{{Service: "backend-svc", Backup: "backup-svc"}},
					},
				},
				VirtualServerRoutes: []*conf_v1.VirtualServerRoute{
					{
						ObjectMeta: meta_v1.ObjectMeta{Namespace: "default"},
						Spec: conf_v1.VirtualServerRouteSpec{
							Upstreams: []conf_v1.Upstream{{Service: "backend-svc", Backup: "backup-svc"}},
						},
					},
				},
			},
			svcNamespace: "default",
			svcName:      "other-svc",
			expected:     false,
		},
	}

	lbc := &LoadBalancerController{}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := lbc.virtualServerRequiresEndpointsUpdate(test.vsEx, test.svcNamespace, test.svcName)
			if result != test.expected {
				t.Fatalf("virtualServerRequiresEndpointsUpdate() returned %v, expected %v", result, test.expected)
			}
		})
	}
}

func TestCreateIngressExWithZoneSync(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		testCase string
		input    NewLoadBalancerControllerInput
		ingress  *networking.Ingress
		expected configs.IngressEx
	}{
		{
			testCase: "IngressEx without Zone sync",
			input: NewLoadBalancerControllerInput{
				KubeClient:               fake.NewClientset(),
				EnableTelemetryReporting: false,
				LoggerContext:            context.Background(),
			},
			ingress: &networking.Ingress{},
			expected: configs.IngressEx{
				Ingress: &networking.Ingress{},
			},
		},
		{
			testCase: "IngressEx with Zone sync",
			input: NewLoadBalancerControllerInput{
				KubeClient:               fake.NewClientset(),
				EnableTelemetryReporting: false,
				LoggerContext:            context.Background(),
			},
			ingress: &networking.Ingress{},
			expected: configs.IngressEx{
				Ingress:  &networking.Ingress{},
				ZoneSync: true,
			},
		},
	}

	for _, tc := range testCases {
		lbc := NewLoadBalancerController(tc.input)
		ingressEx := lbc.createIngressEx(tc.ingress, nil, nil)
		if reflect.DeepEqual(ingressEx, tc.expected) {
			t.Fatalf("Expected %v, but got %v", tc.expected, ingressEx)
		}
	}
}

func TestIsPodMarkedForDeletion(t *testing.T) {
	t.Parallel()

	logger := nl.LoggerFromContext(context.Background())

	tests := []struct {
		name            string
		shutdownFlag    bool
		envPodName      string
		envPodNamespace string
		podExists       bool
		podHasTimestamp bool
		expectedResult  bool
	}{
		{
			name:           "controller is shutting down",
			shutdownFlag:   true,
			expectedResult: true,
		},
		{
			name:            "pod exists with deletion timestamp",
			envPodName:      "test-pod",
			envPodNamespace: "test-namespace",
			podExists:       true,
			podHasTimestamp: true,
			expectedResult:  true,
		},
		{
			name:            "pod exists without deletion timestamp",
			envPodName:      "test-pod",
			envPodNamespace: "test-namespace",
			podExists:       true,
			podHasTimestamp: false,
			expectedResult:  false,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			client := fake.NewClientset()
			if test.podExists {
				pod := &api_v1.Pod{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      test.envPodName,
						Namespace: test.envPodNamespace,
					},
				}

				if test.podHasTimestamp {
					pod.DeletionTimestamp = new(meta_v1.Now())
				}

				_, err := client.CoreV1().Pods(test.envPodNamespace).Create(context.Background(), pod, meta_v1.CreateOptions{})
				if err != nil {
					t.Fatalf("Error creating pod: %v", err)
				}
			}

			lbc := &LoadBalancerController{
				client: client,
				metadata: controllerMetadata{
					pod: &api_v1.Pod{
						ObjectMeta: meta_v1.ObjectMeta{
							Name:      test.envPodName,
							Namespace: test.envPodNamespace,
						},
					},
				},
				ShuttingDown: test.shutdownFlag,
				Logger:       logger,
			}

			// Call the function and verify result
			result := lbc.isPodMarkedForDeletion()
			if result != test.expectedResult {
				t.Errorf("Returned %v but expected %v", result, test.expectedResult)
			}
		})
	}
}

func TestGenerateExternalAuthEndpoints(t *testing.T) {
	t.Parallel()

	endpointPort80 := int32(8080)
	endpointPort9000 := int32(9000)
	endpointReady := true

	// buildLBC creates a LoadBalancerController wired with the given services and endpoint slices
	// in the specified namespace. Passing nil slices creates an empty cache.
	buildLBC := func(t *testing.T, namespace string, svcs []*api_v1.Service, endpointSlices []*discovery_v1.EndpointSlice) *LoadBalancerController {
		t.Helper()
		svcStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
		for _, svc := range svcs {
			if err := svcStore.Add(svc); err != nil {
				t.Fatalf("error adding service: %v", err)
			}
		}
		esStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
		for _, es := range endpointSlices {
			if err := esStore.Add(es); err != nil {
				t.Fatalf("error adding endpoint slice: %v", err)
			}
		}
		nsi := &namespacedInformer{
			svcLister:           svcStore,
			endpointSliceLister: storeToEndpointSliceLister{Store: esStore},
			podLister:           indexerToPodLister{Indexer: cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})},
		}
		objs := make([]runtime.Object, 0, len(svcs))
		for _, svc := range svcs {
			objs = append(objs, svc)
		}
		return &LoadBalancerController{
			client:              fake.NewClientset(objs...),
			isNginxPlus:         false,
			Logger:              nl.LoggerFromContext(context.Background()),
			metricsCollector:    collectors.NewControllerFakeCollector(),
			namespacedInformers: registryFrom(map[string]*namespacedInformer{namespace: nsi}),
		}
	}

	// Shared fixtures
	authSvc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "auth-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Ports: []api_v1.ServicePort{
				{Name: "http", Port: 80, TargetPort: intstr.FromInt(8080)},
			},
			Selector: map[string]string{"app": "auth"},
		},
	}

	authES80 := &discovery_v1.EndpointSlice{
		ObjectMeta: meta_v1.ObjectMeta{
			Name: "auth-svc-abc", Namespace: "default",
			Labels: map[string]string{discovery_v1.LabelServiceName: "auth-svc"},
		},
		Ports: []discovery_v1.EndpointPort{{Port: &endpointPort80}},
		Endpoints: []discovery_v1.Endpoint{
			{Addresses: []string{"10.0.0.1"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
			{Addresses: []string{"10.0.0.2"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
		},
	}

	multiPortSvc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "multi-port-svc", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Ports: []api_v1.ServicePort{
				{Name: "http", Port: 80, TargetPort: intstr.FromInt(8080)},
				{Name: "custom", Port: 9000, TargetPort: intstr.FromInt(9000)},
			},
			Selector: map[string]string{"app": "multi"},
		},
	}

	multiPortES80 := &discovery_v1.EndpointSlice{
		ObjectMeta: meta_v1.ObjectMeta{
			Name: "multi-port-svc-http", Namespace: "default",
			Labels: map[string]string{discovery_v1.LabelServiceName: "multi-port-svc"},
		},
		Ports: []discovery_v1.EndpointPort{{Port: &endpointPort80}},
		Endpoints: []discovery_v1.Endpoint{
			{Addresses: []string{"10.0.0.10"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
		},
	}

	multiPortES9000 := &discovery_v1.EndpointSlice{
		ObjectMeta: meta_v1.ObjectMeta{
			Name: "multi-port-svc-custom", Namespace: "default",
			Labels: map[string]string{discovery_v1.LabelServiceName: "multi-port-svc"},
		},
		Ports: []discovery_v1.EndpointPort{{Port: &endpointPort9000}},
		Endpoints: []discovery_v1.Endpoint{
			{Addresses: []string{"10.0.0.11"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
		},
	}

	tests := []struct {
		name              string
		setupLBC          func(t *testing.T) *LoadBalancerController
		policies          []*conf_v1.Policy
		initialEndpoints  map[string][]string
		expectedEndpoints map[string][]string
	}{
		{
			name:              "nil policies produces no endpoints",
			setupLBC:          func(t *testing.T) *LoadBalancerController { return buildLBC(t, "default", nil, nil) },
			policies:          nil,
			expectedEndpoints: map[string][]string{},
		},
		{
			name:              "empty policies slice produces no endpoints",
			setupLBC:          func(t *testing.T) *LoadBalancerController { return buildLBC(t, "default", nil, nil) },
			policies:          []*conf_v1.Policy{},
			expectedEndpoints: map[string][]string{},
		},
		{
			name:     "policy with nil ExternalAuth is skipped",
			setupLBC: func(t *testing.T) *LoadBalancerController { return buildLBC(t, "default", nil, nil) },
			policies: []*conf_v1.Policy{
				{ObjectMeta: meta_v1.ObjectMeta{Name: "p1", Namespace: "default"}, Spec: conf_v1.PolicySpec{}},
			},
			expectedEndpoints: map[string][]string{},
		},
		{
			name:     "policy with empty AuthServiceName is skipped",
			setupLBC: func(t *testing.T) *LoadBalancerController { return buildLBC(t, "default", nil, nil) },
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "p1", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: ""}},
				},
			},
			expectedEndpoints: map[string][]string{},
		},
		{
			name: "AuthServiceName resolves service endpoints",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-svc:80": {"10.0.0.1:8080", "10.0.0.2:8080"},
			},
		},
		{
			name: "multi-port service resolves endpoints for all ports",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{multiPortSvc}, []*discovery_v1.EndpointSlice{multiPortES80, multiPortES9000})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "multi-port-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/multi-port-svc:80":   {"10.0.0.10:8080"},
				"default/multi-port-svc:9000": {"10.0.0.11:9000"},
			},
		},
		{
			name:     "service not found is handled gracefully",
			setupLBC: func(t *testing.T) *LoadBalancerController { return buildLBC(t, "default", nil, nil) },
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/auth", AuthServiceName: "nonexistent-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/nonexistent-svc:80": {},
			},
		},
		{
			name: "multiple policies with mixed configurations",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{ObjectMeta: meta_v1.ObjectMeta{Name: "p-nil", Namespace: "default"}, Spec: conf_v1.PolicySpec{}},
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "p-empty", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: ""}},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "p-valid", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-svc:80": {"10.0.0.1:8080", "10.0.0.2:8080"},
			},
		},
		{
			name: "duplicate policies with same AuthServiceName produce single endpoint set",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-1", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-2", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/verify", AuthServiceName: "auth-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-svc:80": {"10.0.0.1:8080", "10.0.0.2:8080"},
			},
		},
		{
			name: "existing endpoints in map are preserved",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
			},
			initialEndpoints: map[string][]string{
				"default/existing-svc:8080": {"192.168.1.1:8080"},
			},
			expectedEndpoints: map[string][]string{
				"default/existing-svc:8080": {"192.168.1.1:8080"},
				"default/auth-svc:80":       {"10.0.0.1:8080", "10.0.0.2:8080"},
			},
		},
		{
			name: "endpoint key uses VirtualServer namespace for ParseServiceReference",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				svc := &api_v1.Service{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-svc", Namespace: "custom-ns"},
					Spec: api_v1.ServiceSpec{
						Ports:    []api_v1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt(8080)}},
						Selector: map[string]string{"app": "auth"},
					},
				}
				es := &discovery_v1.EndpointSlice{
					ObjectMeta: meta_v1.ObjectMeta{
						Name: "auth-svc-ns", Namespace: "custom-ns",
						Labels: map[string]string{discovery_v1.LabelServiceName: "auth-svc"},
					},
					Ports: []discovery_v1.EndpointPort{{Port: &endpointPort80}},
					Endpoints: []discovery_v1.Endpoint{
						{Addresses: []string{"10.1.0.1"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
					},
				}
				return buildLBC(t, "custom-ns", []*api_v1.Service{svc}, []*discovery_v1.EndpointSlice{es})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "custom-ns"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"custom-ns/auth-svc:80": {"10.1.0.1:8080"},
			},
		},
		{
			name: "two policies with different services produce separate endpoint keys",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				svcA := &api_v1.Service{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-a", Namespace: "default"},
					Spec: api_v1.ServiceSpec{
						Ports:    []api_v1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt(8080)}},
						Selector: map[string]string{"app": "auth-a"},
					},
				}
				svcB := &api_v1.Service{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-b", Namespace: "default"},
					Spec: api_v1.ServiceSpec{
						Ports:    []api_v1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt(8080)}},
						Selector: map[string]string{"app": "auth-b"},
					},
				}
				esA := &discovery_v1.EndpointSlice{
					ObjectMeta: meta_v1.ObjectMeta{
						Name: "auth-a-es", Namespace: "default",
						Labels: map[string]string{discovery_v1.LabelServiceName: "auth-a"},
					},
					Ports: []discovery_v1.EndpointPort{{Port: &endpointPort80}},
					Endpoints: []discovery_v1.Endpoint{
						{Addresses: []string{"10.0.1.1"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
					},
				}
				esB := &discovery_v1.EndpointSlice{
					ObjectMeta: meta_v1.ObjectMeta{
						Name: "auth-b-es", Namespace: "default",
						Labels: map[string]string{discovery_v1.LabelServiceName: "auth-b"},
					},
					Ports: []discovery_v1.EndpointPort{{Port: &endpointPort80}},
					Endpoints: []discovery_v1.Endpoint{
						{Addresses: []string{"10.0.2.1"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
					},
				}
				return buildLBC(t, "default", []*api_v1.Service{svcA, svcB}, []*discovery_v1.EndpointSlice{esA, esB})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-a-pol", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-a"}},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-b-pol", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-b"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-a:80": {"10.0.1.1:8080"},
				"default/auth-b:80": {"10.0.2.1:8080"},
			},
		},
		{
			name: "valid policy followed by error policy still adds valid entries",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "good", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "bad", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/auth", AuthServiceName: "nonexistent-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-svc:80":        {"10.0.0.1:8080", "10.0.0.2:8080"},
				"default/nonexistent-svc:80": {},
			},
		},
		{
			name: "AuthServicePorts uses policy-specified port instead of service ports",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{multiPortSvc}, []*discovery_v1.EndpointSlice{multiPortES80, multiPortES9000})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/check",
						AuthServiceName:  "multi-port-svc",
						AuthServicePorts: []int{9000},
					}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/multi-port-svc:9000": {"10.0.0.11:9000"},
			},
		},
		{
			name: "AuthServicePorts with multiple ports resolves each specified port",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{multiPortSvc}, []*discovery_v1.EndpointSlice{multiPortES80, multiPortES9000})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/check",
						AuthServiceName:  "multi-port-svc",
						AuthServicePorts: []int{80, 9000},
					}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/multi-port-svc:80":   {"10.0.0.10:8080"},
				"default/multi-port-svc:9000": {"10.0.0.11:9000"},
			},
		},
		{
			name: "AuthServicePorts with single port on single-port service",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/check",
						AuthServiceName:  "auth-svc",
						AuthServicePorts: []int{80},
					}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-svc:80": {"10.0.0.1:8080", "10.0.0.2:8080"},
			},
		},
		{
			name: "AuthServicePorts with nonexistent port is handled gracefully",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc}, []*discovery_v1.EndpointSlice{authES80})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/check",
						AuthServiceName:  "auth-svc",
						AuthServicePorts: []int{9999},
					}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/auth-svc:9999": {},
			},
		},
		{
			name: "AuthServicePorts mixed with policy without AuthServicePorts",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{authSvc, multiPortSvc}, []*discovery_v1.EndpointSlice{authES80, multiPortES80, multiPortES9000})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "policy-with-ports", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/check",
						AuthServiceName:  "multi-port-svc",
						AuthServicePorts: []int{9000},
					}},
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "policy-without-ports", Namespace: "default"},
					Spec:       conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{AuthURI: "/check", AuthServiceName: "auth-svc"}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/multi-port-svc:9000": {"10.0.0.11:9000"},
				"default/auth-svc:80":         {"10.0.0.1:8080", "10.0.0.2:8080"},
			},
		},
		{
			name: "empty AuthServicePorts slice falls back to service ports",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				return buildLBC(t, "default", []*api_v1.Service{multiPortSvc}, []*discovery_v1.EndpointSlice{multiPortES80, multiPortES9000})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "auth-policy", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/check",
						AuthServiceName:  "multi-port-svc",
						AuthServicePorts: []int{},
					}},
				},
			},
			expectedEndpoints: map[string][]string{
				"default/multi-port-svc:80":   {"10.0.0.10:8080"},
				"default/multi-port-svc:9000": {"10.0.0.11:9000"},
			},
		},
		{
			name: "cross-namespace AuthServiceName with namespace prefix resolves endpoints",
			setupLBC: func(t *testing.T) *LoadBalancerController {
				t.Helper()
				crossNsSvc := &api_v1.Service{
					ObjectMeta: meta_v1.ObjectMeta{Name: "basic-auth-svc", Namespace: "my-namespace"},
					Spec: api_v1.ServiceSpec{
						Ports: []api_v1.ServicePort{
							{Name: "http", Port: 8080, TargetPort: intstr.FromInt(8080)},
							{Name: "https", Port: 8443, TargetPort: intstr.FromInt(8443)},
						},
						Selector: map[string]string{"app": "basic-auth"},
					},
				}
				crossNsES := &discovery_v1.EndpointSlice{
					ObjectMeta: meta_v1.ObjectMeta{
						Name: "basic-auth-svc-abc", Namespace: "my-namespace",
						Labels: map[string]string{discovery_v1.LabelServiceName: "basic-auth-svc"},
					},
					Ports: []discovery_v1.EndpointPort{{Port: &endpointPort80}},
					Endpoints: []discovery_v1.Endpoint{
						{Addresses: []string{"10.2.0.1"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
					},
				}
				// Use "" as namespace key to simulate watching all namespaces (global informer)
				return buildLBC(t, "", []*api_v1.Service{crossNsSvc}, []*discovery_v1.EndpointSlice{crossNsES})
			},
			policies: []*conf_v1.Policy{
				{
					ObjectMeta: meta_v1.ObjectMeta{Name: "ext-auth-policy", Namespace: "default"},
					Spec: conf_v1.PolicySpec{ExternalAuth: &conf_v1.ExternalAuth{
						AuthURI:          "/auth",
						AuthServiceName:  "my-namespace/basic-auth-svc",
						AuthServicePorts: []int{8080},
					}},
				},
			},
			expectedEndpoints: map[string][]string{
				"my-namespace/basic-auth-svc:8080": {"10.2.0.1:8080"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lbc := tc.setupLBC(t)

			endpoints := make(map[string][]string)
			for k, v := range tc.initialEndpoints {
				endpoints[k] = v
			}

			lbc.generateExternalAuthEndpoints(tc.policies, endpoints)

			if len(endpoints) != len(tc.expectedEndpoints) {
				t.Fatalf("expected %d endpoint entries, got %d: %v", len(tc.expectedEndpoints), len(endpoints), endpoints)
			}
			for key, expectedEps := range tc.expectedEndpoints {
				gotEps, exists := endpoints[key]
				if !exists {
					t.Errorf("expected key %q in endpoints map, got: %v", key, endpoints)
					continue
				}
				sort.Strings(gotEps)
				sort.Strings(expectedEps)
				if !reflect.DeepEqual(gotEps, expectedEps) {
					t.Errorf("key %q: expected %v, got %v", key, expectedEps, gotEps)
				}
			}
		})
	}
}

func TestGetAppProtocolForServiceBackend(t *testing.T) {
	t.Parallel()

	lbc := LoadBalancerController{
		Logger: nl.LoggerFromContext(context.Background()),
	}

	svc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "coffee-svc",
			Namespace: "default",
		},
		Spec: api_v1.ServiceSpec{
			Ports: []api_v1.ServicePort{
				{
					Name:        "h2c",
					Port:        80,
					AppProtocol: new("kubernetes.io/h2c"),
				},
				{
					Name: "plain",
					Port: 8080,
				},
				{
					Name:        "named-only",
					Port:        9090,
					AppProtocol: new("http"),
				},
			},
		},
	}

	tests := []struct {
		name        string
		svc         *api_v1.Service
		backendPort networking.ServiceBackendPort
		want        string
	}{
		{
			name:        "port number match returns appProtocol",
			svc:         svc,
			backendPort: networking.ServiceBackendPort{Number: 80},
			want:        "kubernetes.io/h2c",
		},
		{
			name:        "port name match returns appProtocol",
			svc:         svc,
			backendPort: networking.ServiceBackendPort{Name: "h2c"},
			want:        "kubernetes.io/h2c",
		},
		{
			name:        "port without appProtocol returns empty",
			svc:         svc,
			backendPort: networking.ServiceBackendPort{Number: 8080},
			want:        "",
		},
		{
			name:        "non-h2c appProtocol is returned verbatim",
			svc:         svc,
			backendPort: networking.ServiceBackendPort{Number: 9090},
			want:        "http",
		},
		{
			name:        "unknown port returns empty",
			svc:         svc,
			backendPort: networking.ServiceBackendPort{Number: 1234},
			want:        "",
		},
		{
			name:        "nil service returns empty",
			svc:         nil,
			backendPort: networking.ServiceBackendPort{Number: 80},
			want:        "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := lbc.getAppProtocolForServiceBackend(test.svc, test.backendPort)
			if got != test.want {
				t.Errorf("getAppProtocolForServiceBackend() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUpdateVirtualServersStatusFromEvents_FiltersEventsByReportingController(t *testing.T) {
	t.Parallel()

	vsName := "test-vs"
	vsNamespace := "default"

	baseTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		events         []api_v1.Event
		expectedState  string
		expectedReason string
	}{
		{
			name: "only NIC event - should use NIC event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServer was added or updated",
					ReportingController: EventReporterName,
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
		{
			name: "third-party event newer than NIC event - should ignore third-party and use NIC event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-1 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime.Add(-1 * time.Minute)),
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServer was added or updated",
					ReportingController: EventReporterName,
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-kyverno",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "PolicyViolation",
					Message:             "policy ns-policy/require-labels: validation error",
					ReportingController: "kyverno-admission",
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
		{
			name: "only third-party events - should leave the existing status untouched",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-kyverno",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "PolicyViolation",
					Message:             "policy ns-policy/require-labels: validation error",
					ReportingController: "kyverno-admission",
				},
			},
			expectedState:  conf_v1.StateWarning,
			expectedReason: "AddedOrUpdatedWithWarning",
		},
		{
			name: "multiple NIC events - should use latest NIC event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-old",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-2 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime.Add(-2 * time.Minute)),
					Reason:              "AddedOrUpdatedWithError",
					Message:             "Configuration was rejected",
					ReportingController: EventReporterName,
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-new",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServer was added or updated",
					ReportingController: EventReporterName,
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
		{
			name: "NIC event re-emitted after a newer NIC event - should use the re-emitted event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-valid",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-10 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Count:               2,
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServer was added or updated",
					ReportingController: EventReporterName,
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-error",
						Namespace:         vsNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-5 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsName,
						UID:  "test-vs-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime.Add(-5 * time.Minute)),
					Reason:              "AddedOrUpdatedWithError",
					Message:             "Configuration was rejected",
					ReportingController: EventReporterName,
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			vs := &conf_v1.VirtualServer{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      vsName,
					Namespace: vsNamespace,
					UID:       "test-vs-uid",
				},
				Spec: conf_v1.VirtualServerSpec{
					Host: "test.example.com",
				},
				Status: conf_v1.VirtualServerStatus{
					State:   conf_v1.StateWarning,
					Reason:  "AddedOrUpdatedWithWarning",
					Message: "Configuration for VirtualServer was added or updated with warning",
				},
			}

			var runtimeObjects []runtime.Object
			for i := range tc.events {
				runtimeObjects = append(runtimeObjects, &tc.events[i])
			}
			fakeK8sClient := fake.NewClientset(runtimeObjects...)

			fakeConfClient := fake_versioned.NewSimpleClientset(
				&conf_v1.VirtualServerList{
					Items: []conf_v1.VirtualServer{*vs},
				},
			)

			vsLister := cache.NewStore(cache.DeletionHandlingMetaNamespaceKeyFunc)
			err := vsLister.Add(vs)
			if err != nil {
				t.Fatalf("Error adding VirtualServer to lister: %v", err)
			}

			nsi := map[string]*namespacedInformer{
				vsNamespace: {
					virtualServerLister:       vsLister,
					areCustomResourcesEnabled: true,
				},
			}

			su := &statusUpdater{
				namespacedInformers: registryFrom(nsi),
				confClient:          fakeConfClient,
				keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
				logger:              nl.LoggerFromContext(context.Background()),
			}

			lbc := &LoadBalancerController{
				client:              fakeK8sClient,
				ingressClass:        "nginx",
				namespacedInformers: registryFrom(nsi),
				statusUpdater:       su,
				Logger:              nl.LoggerFromContext(context.Background()),
			}

			err = lbc.updateVirtualServersStatusFromEvents()
			if err != nil {
				t.Fatalf("updateVirtualServersStatusFromEvents() returned error: %v", err)
			}

			updatedVs, err := fakeConfClient.K8sV1().VirtualServers(vsNamespace).Get(context.TODO(), vsName, meta_v1.GetOptions{})
			if err != nil {
				t.Fatalf("Error getting VirtualServer: %v", err)
			}

			if updatedVs.Status.State != tc.expectedState {
				t.Errorf("expected state %q, got %q", tc.expectedState, updatedVs.Status.State)
			}
			if updatedVs.Status.Reason != tc.expectedReason {
				t.Errorf("expected reason %q, got %q", tc.expectedReason, updatedVs.Status.Reason)
			}
		})
	}
}

func TestUpdateVirtualServerRoutesStatusFromEvents_FiltersEventsByReportingController(t *testing.T) {
	t.Parallel()

	vsrName := "test-vsr"
	vsrNamespace := "default"

	baseTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		events         []api_v1.Event
		expectedState  string
		expectedReason string
	}{
		{
			name: "only NIC event - should use NIC event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServerRoute was added or updated",
					ReportingController: EventReporterName,
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
		{
			name: "third-party event newer than NIC event - should ignore third-party and use NIC event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-1 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime.Add(-1 * time.Minute)),
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServerRoute was added or updated",
					ReportingController: EventReporterName,
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-kyverno",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "PolicyViolation",
					Message:             "policy ns-policy/require-labels: validation error",
					ReportingController: "kyverno-admission",
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
		{
			name: "only third-party events - should leave the existing status untouched",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-kyverno",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "PolicyViolation",
					Message:             "policy ns-policy/require-labels: validation error",
					ReportingController: "kyverno-admission",
				},
			},
			expectedState:  conf_v1.StateWarning,
			expectedReason: "AddedOrUpdatedWithWarning",
		},
		{
			name: "multiple NIC events - should use latest NIC event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-old",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-2 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime.Add(-2 * time.Minute)),
					Reason:              "AddedOrUpdatedWithError",
					Message:             "Configuration was rejected",
					ReportingController: EventReporterName,
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-new",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServerRoute was added or updated",
					ReportingController: EventReporterName,
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
		{
			name: "NIC event re-emitted after a newer NIC event - should use the re-emitted event",
			events: []api_v1.Event{
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-valid",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-10 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime),
					Count:               2,
					Reason:              "AddedOrUpdated",
					Message:             "Configuration for VirtualServerRoute was added or updated",
					ReportingController: EventReporterName,
				},
				{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:              "event-nic-error",
						Namespace:         vsrNamespace,
						CreationTimestamp: meta_v1.NewTime(baseTime.Add(-5 * time.Minute)),
					},
					InvolvedObject: api_v1.ObjectReference{
						Name: vsrName,
						UID:  "test-vsr-uid",
					},
					LastTimestamp:       meta_v1.NewTime(baseTime.Add(-5 * time.Minute)),
					Reason:              "AddedOrUpdatedWithError",
					Message:             "Configuration was rejected",
					ReportingController: EventReporterName,
				},
			},
			expectedState:  conf_v1.StateValid,
			expectedReason: "AddedOrUpdated",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			vsr := &conf_v1.VirtualServerRoute{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      vsrName,
					Namespace: vsrNamespace,
					UID:       "test-vsr-uid",
				},
				Spec: conf_v1.VirtualServerRouteSpec{
					Host: "test.example.com",
				},
				Status: conf_v1.VirtualServerRouteStatus{
					State:   conf_v1.StateWarning,
					Reason:  "AddedOrUpdatedWithWarning",
					Message: "Configuration for VirtualServerRoute was added or updated with warning",
				},
			}

			var runtimeObjects []runtime.Object
			for i := range tc.events {
				runtimeObjects = append(runtimeObjects, &tc.events[i])
			}
			fakeK8sClient := fake.NewClientset(runtimeObjects...)

			fakeConfClient := fake_versioned.NewSimpleClientset(
				&conf_v1.VirtualServerRouteList{
					Items: []conf_v1.VirtualServerRoute{*vsr},
				},
			)

			vsrLister := cache.NewStore(cache.DeletionHandlingMetaNamespaceKeyFunc)
			err := vsrLister.Add(vsr)
			if err != nil {
				t.Fatalf("Error adding VirtualServerRoute to lister: %v", err)
			}

			nsi := map[string]*namespacedInformer{
				vsrNamespace: {
					virtualServerRouteLister:  vsrLister,
					areCustomResourcesEnabled: true,
				},
			}

			su := &statusUpdater{
				namespacedInformers: registryFrom(nsi),
				confClient:          fakeConfClient,
				keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
				logger:              nl.LoggerFromContext(context.Background()),
			}

			lbc := &LoadBalancerController{
				client:              fakeK8sClient,
				ingressClass:        "nginx",
				namespacedInformers: registryFrom(nsi),
				statusUpdater:       su,
				Logger:              nl.LoggerFromContext(context.Background()),
			}

			err = lbc.updateVirtualServerRoutesStatusFromEvents()
			if err != nil {
				t.Fatalf("updateVirtualServerRoutesStatusFromEvents() returned error: %v", err)
			}

			updatedVsr, err := fakeConfClient.K8sV1().VirtualServerRoutes(vsrNamespace).Get(context.TODO(), vsrName, meta_v1.GetOptions{})
			if err != nil {
				t.Fatalf("Error getting VirtualServerRoute: %v", err)
			}

			if updatedVsr.Status.State != tc.expectedState {
				t.Errorf("expected state %q, got %q", tc.expectedState, updatedVsr.Status.State)
			}
			if updatedVsr.Status.Reason != tc.expectedReason {
				t.Errorf("expected reason %q, got %q", tc.expectedReason, updatedVsr.Status.Reason)
			}
		})
	}
}

func TestProcessProblems_VirtualServerRoutePreservesReferencedBy(t *testing.T) {
	t.Parallel()

	vs := &conf_v1.VirtualServer{
		Name:      "parent-vs",
		Namespace: "default",
	}
	vsr := &conf_v1.VirtualServerRoute{
		Name:      "test-vsr",
		Namespace: "default",
	}

	conf := &Configuration{
		vsrToVSConfigs: map[string][]*conf_v1.VirtualServer{
			"default/test-vsr": {vs},
		},
	}

	fakeConfClient := fake_versioned.NewSimpleClientset(
		&conf_v1.VirtualServerRouteList{
			Items: []conf_v1.VirtualServerRoute{*vsr},
		},
	)

	vsrLister := cache.NewStore(cache.DeletionHandlingMetaNamespaceKeyFunc)
	err := vsrLister.Add(vsr)
	if err != nil {
		t.Fatalf("failed to add VSR to lister: %v", err)
	}

	nsi := map[string]*namespacedInformer{
		"default": {
			virtualServerRouteLister:  vsrLister,
			areCustomResourcesEnabled: true,
		},
	}

	su := &statusUpdater{
		namespacedInformers: registryFrom(nsi),
		confClient:          fakeConfClient,
		keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
		logger:              nl.LoggerFromContext(context.Background()),
	}

	fakeRecorder := record.NewFakeRecorder(10)
	lbc := &LoadBalancerController{
		recorder:                fakeRecorder,
		isLeaderElectionEnabled: false,
		Logger:                  nl.LoggerFromContext(context.Background()),
		configuration:           conf,
		statusUpdater:           su,
	}

	problems := []ConfigurationProblem{
		{
			Object:  vsr,
			IsError: false,
			Reason:  nl.EventReasonIgnored,
			Message: "VirtualServer default/parent-vs ignores VirtualServerRoute",
		},
	}

	lbc.processProblems(problems)

	updatedVsr, err := fakeConfClient.K8sV1().VirtualServerRoutes("default").Get(context.TODO(), "test-vsr", meta_v1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get VSR: %v", err)
	}

	if updatedVsr.Status.ReferencedBy != "default/parent-vs" {
		t.Errorf("expected referencedBy %q, got %q", "default/parent-vs", updatedVsr.Status.ReferencedBy)
	}
}

func TestCreateVirtualServerExCopiesChallengeRoutes(t *testing.T) {
	t.Parallel()

	endpointPort := int32(8089)
	endpointReady := true

	solverSvc := &api_v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Name: "cm-acme-http-solver-abcde", Namespace: "default"},
		Spec: api_v1.ServiceSpec{
			Ports: []api_v1.ServicePort{
				{Name: "http", Port: 8089, TargetPort: intstr.FromInt(8089)},
			},
			Selector: map[string]string{"acme.cert-manager.io/http01-solver": "true"},
		},
	}
	solverES := &discovery_v1.EndpointSlice{
		ObjectMeta: meta_v1.ObjectMeta{
			Name: "cm-acme-http-solver-abcde-xyz", Namespace: "default",
			Labels: map[string]string{discovery_v1.LabelServiceName: "cm-acme-http-solver-abcde"},
		},
		Ports: []discovery_v1.EndpointPort{{Port: &endpointPort}},
		Endpoints: []discovery_v1.Endpoint{
			{Addresses: []string{"10.0.0.99"}, Conditions: discovery_v1.EndpointConditions{Ready: &endpointReady}},
		},
	}

	svcStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
	if err := svcStore.Add(solverSvc); err != nil {
		t.Fatalf("error adding service: %v", err)
	}
	esStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
	if err := esStore.Add(solverES); err != nil {
		t.Fatalf("error adding endpoint slice: %v", err)
	}
	nsi := &namespacedInformer{
		svcLister:           svcStore,
		endpointSliceLister: storeToEndpointSliceLister{Store: esStore},
		podLister:           indexerToPodLister{Indexer: cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})},
	}

	vs := &conf_v1.VirtualServer{
		ObjectMeta: meta_v1.ObjectMeta{Name: "cafe", Namespace: "default"},
		Spec:       conf_v1.VirtualServerSpec{Host: "cafe.example.com"},
	}
	challengeRoute := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "cm-acme-http-solver-xyz12", Namespace: "default"},
		Spec: conf_v1.VirtualServerRouteSpec{
			Host:      "cafe.example.com",
			Upstreams: []conf_v1.Upstream{{Name: "challenge", Service: "cm-acme-http-solver-abcde", Port: 8089}},
			Subroutes: []conf_v1.Route{{
				Path:   "/.well-known/acme-challenge/tok",
				Action: &conf_v1.Action{Pass: "challenge"},
			}},
		},
	}

	lbc := &LoadBalancerController{
		client:              fake.NewClientset(solverSvc),
		Logger:              nl.LoggerFromContext(context.Background()),
		metricsCollector:    collectors.NewControllerFakeCollector(),
		namespacedInformers: registryFrom(map[string]*namespacedInformer{"default": nsi}),
		configuration: &Configuration{
			hosts: map[string]Resource{
				"cafe.example.com": &VirtualServerConfiguration{
					VirtualServer:   vs,
					ChallengeRoutes: []*conf_v1.VirtualServerRoute{challengeRoute},
				},
			},
		},
	}

	vsEx := lbc.createVirtualServerEx(vs, nil, nil)

	if len(vsEx.ChallengeRoutes) != 1 {
		t.Fatalf("want 1 ChallengeRoute, got %d", len(vsEx.ChallengeRoutes))
	}
	if vsEx.ChallengeRoutes[0] != challengeRoute {
		t.Errorf("want ChallengeRoutes[0] to be the configured challenge route, got %+v", vsEx.ChallengeRoutes[0])
	}
	if len(vsEx.VirtualServerRoutes) != 0 {
		t.Errorf("want no VirtualServerRoutes, got %d", len(vsEx.VirtualServerRoutes))
	}

	key := "default/cm-acme-http-solver-abcde:8089"
	want := []string{"10.0.0.99:8089"}
	if diff := cmp.Diff(want, vsEx.Endpoints[key]); diff != "" {
		t.Errorf("Endpoints[%q] mismatch (-want +got):\n%s", key, diff)
	}
}

func TestVirtualServerRequiresEndpointsUpdateChallengeRoute(t *testing.T) {
	t.Parallel()

	vsEx := &configs.VirtualServerEx{
		VirtualServer: &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{Name: "cafe", Namespace: "default"},
			Spec: conf_v1.VirtualServerSpec{
				Upstreams: []conf_v1.Upstream{{Name: "tea", Service: "tea-svc", Port: 80}},
			},
		},
		ChallengeRoutes: []*conf_v1.VirtualServerRoute{
			{
				ObjectMeta: meta_v1.ObjectMeta{Name: "cm-acme-http-solver-xyz12", Namespace: "default"},
				Spec: conf_v1.VirtualServerRouteSpec{
					Upstreams: []conf_v1.Upstream{{Name: "challenge", Service: "cm-acme-http-solver-abcde", Port: 8089}},
				},
			},
		},
	}

	lbc := &LoadBalancerController{}
	if !lbc.virtualServerRequiresEndpointsUpdate(vsEx, "default", "cm-acme-http-solver-abcde") {
		t.Error("want virtualServerRequiresEndpointsUpdate true for the solver Service, got false")
	}
	if lbc.virtualServerRequiresEndpointsUpdate(vsEx, "other", "cm-acme-http-solver-abcde") {
		t.Error("want virtualServerRequiresEndpointsUpdate false for a Service in another namespace, got true")
	}
}

func TestFindResourcesUsingPolicyScaling(t *testing.T) {
	t.Parallel()

	store := cache.NewStore(cache.MetaNamespaceKeyFunc)
	for _, policy := range []*conf_v1.Policy{
		{
			ObjectMeta: meta_v1.ObjectMeta{Name: "scaled-cl", Namespace: "default"},
			Spec:       conf_v1.PolicySpec{ConnectionLimit: &conf_v1.ConnectionLimit{Connections: 10, Scale: true}},
		},
		{
			ObjectMeta: meta_v1.ObjectMeta{Name: "unscaled-cl", Namespace: "default"},
			Spec:       conf_v1.PolicySpec{ConnectionLimit: &conf_v1.ConnectionLimit{Connections: 10}},
		},
		{
			ObjectMeta: meta_v1.ObjectMeta{Name: "scaled-rl", Namespace: "default"},
			Spec:       conf_v1.PolicySpec{RateLimit: &conf_v1.RateLimit{Rate: "10r/s", Key: "${binary_remote_addr}", ZoneSize: "10M", Scale: true}},
		},
	} {
		if err := store.Add(policy); err != nil {
			t.Fatal(err)
		}
	}

	configuration := createTestConfiguration()
	for name, policies := range map[string][]string{
		"vs-scaled-cl":   {"scaled-cl"},
		"vs-unscaled-cl": {"unscaled-cl"},
		"vs-scaled-rl":   {"scaled-rl"},
		"vs-scaled-both": {"scaled-cl", "scaled-rl"},
	} {
		vs := createTestVirtualServer(name, name+".example.com")
		for _, policy := range policies {
			vs.Spec.Policies = append(vs.Spec.Policies, conf_v1.PolicyReference{Name: policy})
		}
		configuration.AddOrUpdateVirtualServer(vs)
	}

	ing := createTestIngress("ing-scaled-cl", "ing-scaled-cl.example.com")
	ing.Annotations[configs.PoliciesAnnotation] = "scaled-cl"
	configuration.AddOrUpdateIngress(ing)

	ing = createTestIngress("ing-unscaled-cl", "ing-unscaled-cl.example.com")
	ing.Annotations[configs.PoliciesAnnotation] = "unscaled-cl"
	configuration.AddOrUpdateIngress(ing)

	// A minion that references a scaled Policy makes its master's configuration need an update.
	configuration.AddOrUpdateIngress(createTestIngressMaster("master", "master.example.com"))
	minion := createTestIngressMinion("minion-scaled-cl", "master.example.com", "/coffee")
	minion.Annotations[configs.PoliciesAnnotation] = "scaled-cl"
	configuration.AddOrUpdateIngress(minion)

	lbc := &LoadBalancerController{
		configuration:       configuration,
		namespacedInformers: registryFrom(map[string]*namespacedInformer{"default": {policyLister: store}}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}

	var got []string
	for _, r := range lbc.findResourcesUsingPolicyScaling() {
		got = append(got, r.GetKeyWithKind())
	}
	sort.Strings(got)
	want := []string{
		"Ingress/default/ing-scaled-cl",
		"Ingress/default/master",
		"VirtualServer/default/vs-scaled-both",
		"VirtualServer/default/vs-scaled-cl",
		"VirtualServer/default/vs-scaled-rl",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("findResourcesUsingPolicyScaling() mismatch (-want +got):\n%s", diff)
	}
}

func TestUpdateNumberOfIngressControllerReplicasReportsScaleWarnings(t *testing.T) {
	t.Parallel()

	lbc, confClient := newVSRStatusTestLBC(t)
	policies := cache.NewStore(cache.MetaNamespaceKeyFunc)
	lbc.getNamespacedInformer("default").policyLister = policies
	pol := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "cl", Namespace: "default"},
		Spec: conf_v1.PolicySpec{ConnectionLimit: &conf_v1.ConnectionLimit{
			Connections: 2, Key: "${binary_remote_addr}", ZoneSize: "10m", RejectCode: new(503), LogLevel: "error", Scale: true,
		}},
	}
	if err := policies.Add(pol); err != nil {
		t.Fatal(err)
	}
	lbc.configuration.AddOrUpdatePolicy(pol)
	vs := createTestVirtualServer("cafe", "cafe.example.com")
	vs.Spec.Policies = []conf_v1.PolicyReference{{Name: "cl"}}
	addVSStatusTest(t, lbc, confClient, vs, nil, nil)

	for _, tc := range []struct {
		replicas    int
		wantState   string
		wantWarning bool
	}{
		{replicas: 3, wantState: conf_v1.StateWarning, wantWarning: true},
		{replicas: 2, wantState: conf_v1.StateValid},
	} {
		var slice discovery_v1.EndpointSlice
		for range tc.replicas {
			slice.Endpoints = append(slice.Endpoints, discovery_v1.Endpoint{Conditions: discovery_v1.EndpointConditions{Ready: new(true)}})
		}
		lbc.updateNumberOfIngressControllerReplicas(slice)

		got, err := confClient.K8sV1().VirtualServers("default").Get(context.Background(), "cafe", meta_v1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		hasWarning := strings.Contains(got.Status.Message, "scaling 2 connections across 3 replicas")
		if got.Status.State != tc.wantState || hasWarning != tc.wantWarning {
			t.Errorf("replicas=%d: got state %q, message %q; want state %q, warning %v", tc.replicas, got.Status.State, got.Status.Message, tc.wantState, tc.wantWarning)
		}
		// The status updater compares the new status with the informer copy.
		if err := lbc.getNamespacedInformer("default").virtualServerLister.Update(got); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpdateNumberOfIngressControllerReplicasRegeneratesEachIngressOnce(t *testing.T) {
	t.Parallel()

	policies := cache.NewStore(cache.MetaNamespaceKeyFunc)
	pol := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "cl", Namespace: "default"},
		Spec: conf_v1.PolicySpec{ConnectionLimit: &conf_v1.ConnectionLimit{
			Connections: 2, Key: "${binary_remote_addr}", ZoneSize: "10m", RejectCode: new(503), LogLevel: "error", Scale: true,
		}},
	}
	if err := policies.Add(pol); err != nil {
		t.Fatal(err)
	}

	configuration := createTestConfiguration()
	configuration.AddOrUpdatePolicy(pol)
	// The RateLimit scale annotation already regenerates this Ingress, so its Policy must not regenerate it again.
	both := createTestIngress("both", "both.example.com")
	both.Annotations["nginx.org/limit-req-rate"] = "10r/s"
	both.Annotations["nginx.org/limit-req-scale"] = "true"
	both.Annotations[configs.PoliciesAnnotation] = "cl"
	configuration.AddOrUpdateIngress(both)
	policyOnly := createTestIngress("policy-only", "policy-only.example.com")
	policyOnly.Annotations[configs.PoliciesAnnotation] = "cl"
	configuration.AddOrUpdateIngress(policyOnly)

	manager := newTestNginxManager()
	recorder := record.NewFakeRecorder(10)
	lbc := &LoadBalancerController{
		configuration:             configuration,
		configurator:              createTestPolicySyncConfigurator(t, manager),
		recorder:                  recorder,
		namespacedInformers:       registryFrom(map[string]*namespacedInformer{"default": {policyLister: policies}}),
		areCustomResourcesEnabled: true,
		Logger:                    nl.LoggerFromContext(context.Background()),
	}

	var slice discovery_v1.EndpointSlice
	for range 3 {
		slice.Endpoints = append(slice.Endpoints, discovery_v1.Endpoint{Conditions: discovery_v1.EndpointConditions{Ready: new(true)}})
	}
	lbc.updateNumberOfIngressControllerReplicas(slice)

	// Each Ingress update also rewrites the default server.
	written := slices.DeleteFunc(manager.CreatedConfigNames, func(name string) bool { return name == "_default-server" })
	if diff := cmp.Diff([]string{"default-both", "default-policy-only"}, written); diff != "" {
		t.Errorf("configs written on replica change mismatch (-want +got):\n%s", diff)
	}
	// Only the Policy path reports events, so the Ingress without the annotation gets the new scale warning.
	if len(recorder.Events) != 1 {
		t.Fatalf("want 1 event, got %d", len(recorder.Events))
	}
	if event := <-recorder.Events; !strings.Contains(event, "default/policy-only") || !strings.Contains(event, "scaling 2 connections across 3 replicas") {
		t.Errorf("want a scale warning event for default/policy-only, got %q", event)
	}
}
