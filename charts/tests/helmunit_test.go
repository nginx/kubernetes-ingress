//go:build helmunit

package test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gkampitakis/go-snaps/snaps"
)

func TestMain(m *testing.M) {
	code := m.Run()

	// After all tests have run `go-snaps` will sort snapshots
	snaps.Clean(m, snaps.CleanOpts{Sort: true})

	os.Exit(code)
}

// An example of how to verify the rendered template object of a Helm Chart given various inputs.
func TestHelmNICTemplate(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		valuesFile  string
		releaseName string
		namespace   string
	}{
		"default values file": {
			valuesFile:  "",
			releaseName: "default",
			namespace:   "default",
		},
		"deployment-hpa": {
			valuesFile:  "testdata/deployment-hpa.yaml",
			releaseName: "deployment-hpa",
			namespace:   "default",
		},
		"deployment-hpa-no-create": {
			valuesFile:  "testdata/deployment-hpa-no-create.yaml",
			releaseName: "deployment-hpa-no-create",
			namespace:   "default",
		},
		"daemonset": {
			valuesFile:  "testdata/daemonset.yaml",
			releaseName: "daemonset",
			namespace:   "default",
		},
		"daemonset-readonly": {
			valuesFile:  "testdata/daemonset-readonly.yaml",
			releaseName: "daemonset-readonly",
			namespace:   "default",
		},
		"statefulset": {
			valuesFile:  "testdata/statefulset.yaml",
			releaseName: "statefulset",
			namespace:   "default",
		},
		"statefulset-readonly": {
			valuesFile:  "testdata/statefulset-readonly.yaml",
			releaseName: "statefulset-readonly",
			namespace:   "default",
		},
		"statefulset-config": {
			valuesFile:  "testdata/statefulset-config.yaml",
			releaseName: "statefulset-config",
			namespace:   "default",
		},
		"statefulset-no-storageclass": {
			valuesFile:  "testdata/statefulset-no-storageclass.yaml",
			releaseName: "statefulset-no-storageclass",
			namespace:   "default",
		},
		"namespace": {
			valuesFile:  "",
			releaseName: "namespace",
			namespace:   "nginx-ingress",
		},
		"plus": {
			valuesFile:  "testdata/plus.yaml",
			releaseName: "plus",
			namespace:   "default",
		},
		"plus-debug": {
			valuesFile:  "testdata/plus-debug.yaml",
			releaseName: "plus-debug",
			namespace:   "default",
		},
		"plus-mgmt": {
			valuesFile:  "testdata/plus-mgmt.yaml",
			releaseName: "plus-mgmt",
			namespace:   "default",
		},
		"plus-mgmt-custom-endpoint": {
			valuesFile:  "testdata/plus-mgmt-custom-endpoint.yaml",
			releaseName: "plus-mgmt-custom-endpoint",
			namespace:   "default",
		},
		"plus-mgmt-proxy-host": {
			valuesFile:  "testdata/plus-mgmt-proxy-host.yaml",
			releaseName: "plus-mgmt-proxy-host",
			namespace:   "default",
		},
		"plus-mgmt-proxy-host-auth": {
			valuesFile:  "testdata/plus-mgmt-proxy-host-auth.yaml",
			releaseName: "plus-mgmt-proxy-host-auth",
			namespace:   "default",
		},
		"ingressClass": {
			valuesFile:  "testdata/ingress-class.yaml",
			releaseName: "ingress-class",
			namespace:   "default",
		},
		"globalConfig": {
			valuesFile:  "testdata/global-configuration.yaml",
			releaseName: "global-configuration",
			namespace:   "gc",
		},
		"globalConfigCustomName": {
			valuesFile:  "testdata/global-config-custom-name.yaml",
			releaseName: "global-config-custom-name",
			namespace:   "default",
		},
		"customResources": {
			valuesFile:  "testdata/custom-resources.yaml",
			releaseName: "custom-resources",
			namespace:   "custom-resources",
		},
		"plusAgentV3": {
			valuesFile:  "testdata/plus-agentv3.yaml",
			releaseName: "plus-agent",
			namespace:   "default",
		},
		"plusAgentV3All": {
			valuesFile:  "testdata/plus-agentv3-all.yaml",
			releaseName: "plus-agent-all",
			namespace:   "custom",
		},
		"startupStatusValid": {
			valuesFile:  "testdata/startupstatus-valid.yaml",
			releaseName: "startupstatus",
			namespace:   "default",
		},
		"loadBalancerClass": {
			valuesFile:  "testdata/service-loadbalancerclass.yaml",
			releaseName: "loadbalancerclass",
			namespace:   "default",
		},
		"listConfigurations": {
			valuesFile:  "testdata/list-configurations.yaml",
			releaseName: "list-configs",
			namespace:   "default",
		},
		"tlsPassthroughLegacySocketNames": {
			valuesFile:  "testdata/tls-passthrough-legacy-socket-names.yaml",
			releaseName: "tls-passthrough-legacy-socket-names",
			namespace:   "default",
		},
	}

	// Path to the helm chart we will test
	helmChartPath, err := filepath.Abs("../nginx-ingress")
	if err != nil {
		t.Fatal("Failed to open helm chart path ../nginx-ingress")
	}

	for testName, tc := range tests {
		t.Run(testName, func(t *testing.T) {
			options := helmOptions{namespace: tc.namespace}

			if tc.valuesFile != "" {
				options.valuesFiles = []string{tc.valuesFile}
			}

			output := renderTemplate(t, helmChartPath, tc.releaseName, options)

			snaps.MatchSnapshot(t, output)
			t.Log(output)
		})
	}
}

// Test for negative cases where helm template rendering should fail
func TestHelmNICTemplateNegative(t *testing.T) {
	t.Parallel()

	negativeTests := map[string]struct {
		valuesFile        string
		releaseName       string
		namespace         string
		expectedErrorMsgs []string
	}{
		"startupStatusInvalid": {
			valuesFile:        "testdata/startupstatus-invalid.yaml",
			releaseName:       "startupstatus-invalid",
			namespace:         "default",
			expectedErrorMsgs: []string{"missing properties 'port', 'path'"},
		},
		"globalConfigInvalidFormat": {
			valuesFile:        "testdata/global-config-invalid-format.yaml",
			releaseName:       "global-config-invalid-format",
			namespace:         "default",
			expectedErrorMsgs: []string{"globalConfiguration.customName must contain exactly one '/' separator in namespace/name format (e.g., \"my-namespace/my-global-config\")"},
		},
		"globalConfigMultipleSlashes": {
			valuesFile:        "testdata/global-config-multiple-slashes.yaml",
			releaseName:       "global-config-multiple-slashes",
			namespace:         "default",
			expectedErrorMsgs: []string{"globalConfiguration.customName must contain exactly one '/' separator in namespace/name format (e.g., \"my-namespace/my-global-config\")"},
		},
		"globalConfigEmptyName": {
			valuesFile:        "testdata/global-config-empty-name.yaml",
			releaseName:       "global-config-empty-name",
			namespace:         "default",
			expectedErrorMsgs: []string{"globalConfiguration.customName namespace and name parts cannot be empty (e.g., \"my-namespace/my-global-config\")"},
		},
	}

	// Path to the helm chart we will test
	helmChartPath, err := filepath.Abs("../nginx-ingress")
	if err != nil {
		t.Fatal("Failed to open helm chart path ../nginx-ingress")
	}

	for testName, tc := range negativeTests {
		t.Run(testName, func(t *testing.T) {
			options := helmOptions{namespace: tc.namespace}

			if tc.valuesFile != "" {
				options.valuesFiles = []string{tc.valuesFile}
			}
			_, err := renderTemplateE(helmChartPath, tc.releaseName, options)

			if err == nil {
				t.Fatalf("Expected helm template to fail for invalid configuration, but it succeeded")
			}

			if len(tc.expectedErrorMsgs) > 0 {
				for _, expectedMsg := range tc.expectedErrorMsgs {
					if !strings.Contains(err.Error(), expectedMsg) {
						t.Fatalf("Expected error to contain '%s', but got: %s", expectedMsg, err.Error())
					}
				}
			}

			t.Logf("Expected failure occurred: %s", err.Error())
		})
	}
}

// TestHelmNICTLSPassthroughHashedSocketNamesLegacyValues renders the chart with legacy values
// that omit controller.tlsPassthroughHashedSocketNames, the state a release ends up in on
// `helm upgrade --reuse-values` from a version that predates the value. An empty
// -tls-passthrough-hashed-socket-names= fails flag parsing and crash-loops the controller.
func TestHelmNICTLSPassthroughHashedSocketNamesLegacyValues(t *testing.T) {
	t.Parallel()

	helmChartPath, err := filepath.Abs("../nginx-ingress")
	if err != nil {
		t.Fatal("Failed to open helm chart path ../nginx-ingress")
	}

	options := helmOptions{
		namespace:   "default",
		valuesFiles: []string{"testdata/tls-passthrough-hashed-socket-names-legacy-values.yaml"},
	}

	// The values.schema.json types tlsPassthroughHashedSocketNames as "boolean" and rejects an
	// explicit null; the real --reuse-values path skips this check because the key is simply absent.
	output, err := renderTemplateE(helmChartPath, "tls-passthrough-legacy-values", options, "--skip-schema-validation")
	if err != nil {
		t.Fatalf("helm template must succeed when controller.tlsPassthroughHashedSocketNames is absent, got: %v", err)
	}

	if !strings.Contains(output, "-enable-tls-passthrough=true") {
		t.Fatalf("expected TLS Passthrough to be enabled, rendered output:\n%s", output)
	}
	if strings.Contains(output, "-tls-passthrough-hashed-socket-names") {
		t.Fatalf("expected -tls-passthrough-hashed-socket-names to be omitted so the binary default applies, rendered output:\n%s", output)
	}
}
