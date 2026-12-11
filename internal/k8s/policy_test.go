package k8s

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nginx/kubernetes-ingress/internal/configs"
	"github.com/nginx/kubernetes-ingress/internal/configs/wafbundle"
	nl "github.com/nginx/kubernetes-ingress/internal/logger"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
)

func TestBundleNeedsFetch(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		Logger: nl.LoggerFromContext(context.Background()),
	}

	dir := t.TempDir()
	bundle := []byte("compiled-bundle-bytes")
	sum := wafbundle.ComputeChecksum(bundle)

	existing := filepath.Join(dir, "existing.tgz")
	if err := os.WriteFile(existing, bundle, 0o600); err != nil {
		t.Fatalf("failed to write test bundle: %v", err)
	}
	missing := filepath.Join(dir, "missing.tgz")

	tests := []struct {
		name      string
		path      string
		plmStatus *wafbundle.BundleStatus
		want      bool
	}{
		{
			name: "non-PLM missing file needs fetch",
			path: missing,
			want: true,
		},
		{
			name: "non-PLM existing file does not need fetch",
			path: existing,
			want: false,
		},
		{
			name:      "PLM missing file needs fetch",
			path:      missing,
			plmStatus: &wafbundle.BundleStatus{SHA256: sum},
			want:      true,
		},
		{
			name:      "PLM matching checksum does not need fetch",
			path:      existing,
			plmStatus: &wafbundle.BundleStatus{SHA256: sum},
			want:      false,
		},
		{
			name:      "PLM changed checksum needs re-fetch",
			path:      existing,
			plmStatus: &wafbundle.BundleStatus{SHA256: "0000"},
			want:      true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := lbc.bundleNeedsFetch(tc.path, tc.plmStatus); got != tc.want {
				t.Errorf("bundleNeedsFetch(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

// TestSyncPolicyNamespaceNotWatched guards against a nil pointer dereference panic
// (see getNamespacedInformer) when a Policy task for a namespace that is no longer
// watched (e.g. its watch-namespace-label was removed) is processed.
func TestSyncPolicyNamespaceNotWatched(t *testing.T) {
	t.Parallel()

	lbc := &LoadBalancerController{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		Logger:              nl.LoggerFromContext(context.Background()),
	}

	lbc.syncPolicy(task{Kind: policy, Key: "not-watched/some-policy"})
}

func TestHasLegacyWAFInPodCompilation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		plmEnabled bool
		pol        *conf_v1.Policy
		want       bool
	}{
		{
			name:       "apPolicy without PLM is legacy WAF v4",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{Enable: true, ApPolicy: "dataguard-alarm"}},
			},
			want: true,
		},
		{
			name:       "securityLog apLogConf without PLM is legacy WAF v4",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{
					Enable:      true,
					SecurityLog: &conf_v1.SecurityLog{Enable: true, ApLogConf: "logconf"},
				}},
			},
			want: true,
		},
		{
			name:       "securityLogs apLogConf without PLM is legacy WAF v4",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{
					Enable:       true,
					SecurityLogs: []*conf_v1.SecurityLog{{Enable: true, ApLogConf: "logconf"}},
				}},
			},
			want: true,
		},
		{
			name:       "securityLog apLogConf is ignored when securityLogs is set",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{
					Enable:       true,
					SecurityLog:  &conf_v1.SecurityLog{Enable: true, ApLogConf: "logconf"},
					SecurityLogs: []*conf_v1.SecurityLog{{Enable: true, ApLogBundle: "log.tgz"}},
				}},
			},
			want: false,
		},
		{
			name:       "securityLog apLogConf is ignored when securityLogs is empty non-nil slice",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{
					Enable:       true,
					SecurityLog:  &conf_v1.SecurityLog{Enable: true, ApLogConf: "logconf"},
					SecurityLogs: []*conf_v1.SecurityLog{},
				}},
			},
			want: false,
		},
		{
			name:       "apPolicy and apLogConf with PLM is not legacy",
			plmEnabled: true,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{
					Enable:       true,
					ApPolicy:     "dataguard-alarm",
					SecurityLogs: []*conf_v1.SecurityLog{{Enable: true, ApLogConf: "logconf"}},
				}},
			},
			want: false,
		},
		{
			name:       "apBundle without PLM is not legacy in-pod compilation",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{Enable: true, ApBundle: "policy.tgz"}},
			},
			want: false,
		},
		{
			name:       "apBundleSource without PLM is not legacy in-pod compilation",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{
					Enable:         true,
					ApBundleSource: &conf_v1.BundleSource{URL: "https://bundles.example.com/policy.tgz"},
				}},
			},
			want: false,
		},
		{
			name:       "WAF enable only without apPolicy is not legacy in-pod compilation",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{WAF: &conf_v1.WAF{Enable: true}},
			},
			want: false,
		},
		{
			name:       "non-WAF policy returns false",
			plmEnabled: false,
			pol: &conf_v1.Policy{
				Spec: conf_v1.PolicySpec{AccessControl: &conf_v1.AccessControl{Allow: []string{"127.0.0.1"}}},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lbc := &LoadBalancerController{plmEnabled: tc.plmEnabled}
			if got := lbc.hasLegacyWAFInPodCompilation(tc.pol); got != tc.want {
				t.Errorf("hasLegacyWAFInPodCompilation() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSyncPolicyWAFv4DeprecationEventAndStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		plmEnabled             bool
		waf                    *conf_v1.WAF
		wantDeprecationWarning bool
	}{
		{
			name:                   "legacy WAF v4 apPolicy keeps Valid status and emits separate AppProtectV4Deprecated warning event and log",
			plmEnabled:             false,
			waf:                    &conf_v1.WAF{Enable: true, ApPolicy: "default/dataguard-alarm"},
			wantDeprecationWarning: true,
		},
		{
			name:                   "PLM apPolicy keeps Valid status and emits no deprecation warning",
			plmEnabled:             true,
			waf:                    &conf_v1.WAF{Enable: true, ApPolicy: "default/dataguard-alarm"},
			wantDeprecationWarning: false,
		},
		{
			name:                   "WAF v5 apBundle keeps Valid status and emits no deprecation warning",
			plmEnabled:             false,
			waf:                    &conf_v1.WAF{Enable: true, ApBundle: "policy.tgz"},
			wantDeprecationWarning: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pol := &conf_v1.Policy{
				ObjectMeta: meta_v1.ObjectMeta{
					Name:      "waf-policy",
					Namespace: "default",
				},
				Spec: conf_v1.PolicySpec{
					WAF: tc.waf,
				},
			}

			store := cache.NewStore(cache.MetaNamespaceKeyFunc)
			if err := store.Add(pol); err != nil {
				t.Fatalf("failed to add policy to store: %v", err)
			}

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			recorder := record.NewFakeRecorder(5)

			lbc := &LoadBalancerController{
				Logger:                    logger,
				recorder:                  recorder,
				isNginxPlus:               true,
				appProtectEnabled:         true,
				plmEnabled:                tc.plmEnabled,
				areCustomResourcesEnabled: true,
				reportIngressStatus:       true,
				isLeaderElectionEnabled:   false,
				isNginxReady:              false, // capture pendingPolicyStatus without k8s API calls
				ingressClass:              "nginx",
				configuration:             NewConfiguration(func(interface{}) bool { return true }, true, true, false, nil, nil, nil, false, false, false, false, false, false),
				namespacedInformers: registryFrom(map[string]*namespacedInformer{
					"default": {policyLister: store},
				}),
			}

			lbc.syncPolicy(task{Kind: policy, Key: "default/waf-policy"})

			// Policy status must remain Valid so deprecation does not trigger false
			// Degraded/Warning health alerts in GitOps or observability tools.
			assertPendingValidPolicyStatus(t, lbc.pendingStatusPolicies)
			assertPolicyDeprecationEventsAndLogs(t, recorder, logBuf.String(), tc.wantDeprecationWarning)

			// Verify the Policy is stored in Configuration and resolved cleanly by getPolicies.
			pols, errs := lbc.getPolicies([]conf_v1.PolicyReference{{Name: "waf-policy"}}, "default")
			if len(errs) != 0 {
				t.Errorf("getPolicies() returned unexpected errors: %v", errs)
			}
			if len(pols) != 1 || pols[0].Name != "waf-policy" {
				t.Errorf("getPolicies() = %v, want [waf-policy]", pols)
			}
		})
	}
}

func assertPendingValidPolicyStatus(t *testing.T, pending []pendingPolicyStatus) {
	t.Helper()
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending policy status, got %d", len(pending))
	}
	if got := pending[0].state; got != conf_v1.StateValid {
		t.Errorf("policy status state = %q, want %q", got, conf_v1.StateValid)
	}
	if got := pending[0].reason; got != nl.EventReasonAddedOrUpdated {
		t.Errorf("policy status reason = %q, want %q", got, nl.EventReasonAddedOrUpdated)
	}
}

func assertPolicyDeprecationEventsAndLogs(t *testing.T, recorder *record.FakeRecorder, logOutput string, wantDeprecationWarning bool) {
	t.Helper()
	wantEvents := 1
	if wantDeprecationWarning {
		wantEvents = 2
	}
	if len(recorder.Events) != wantEvents {
		t.Fatalf("expected %d event(s), got %d", wantEvents, len(recorder.Events))
	}

	normalEv := <-recorder.Events
	assertContainsAll(t, "first event", normalEv, []string{"Normal", nl.EventReasonAddedOrUpdated})

	if !wantDeprecationWarning {
		if strings.Contains(logOutput, "deprecated") {
			t.Errorf("unexpected deprecation log: %q", logOutput)
		}
		return
	}

	warnEv := <-recorder.Events
	assertContainsAll(t, "deprecation event", warnEv, []string{"Warning", nl.EventReasonAppProtectV4Deprecated, "deprecated F5 WAF for NGINX v4", configs.WAFV4MigrationGuideURL})
	assertContainsAll(t, "log output", logOutput, []string{"deprecated F5 WAF for NGINX v4", configs.WAFV4MigrationGuideURL})
}

func assertContainsAll(t *testing.T, label, got string, substrings []string) {
	t.Helper()
	for _, sub := range substrings {
		if !strings.Contains(got, sub) {
			t.Errorf("%s %q missing %q", label, got, sub)
		}
	}
}
