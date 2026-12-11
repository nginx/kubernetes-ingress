package k8s

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nginx/kubernetes-ingress/internal/k8s/appprotect"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	nl "github.com/nginx/kubernetes-ingress/internal/logger"
	"github.com/nginx/kubernetes-ingress/internal/nsregistry"
	k8s_nginx_fake "github.com/nginx/kubernetes-ingress/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	api_v1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

// TestNewLoadBalancerControllerWatchesSecretNamespaces checks which Secrets the
// controller sees for each way -watch-namespace and -watch-secret-namespace
// combine.
func TestNewLoadBalancerControllerWatchesSecretNamespaces(t *testing.T) {
	t.Parallel()

	allNamespaces := []string{"ns-a", "ns-b", "ns-c"}

	tests := []struct {
		name             string
		namespaces       []string // -watch-namespace, where "" is every namespace
		secretNamespaces []string // -watch-secret-namespace, which defaults to namespaces
		wantWatched      []string
	}{
		{
			name:             "all namespaces",
			namespaces:       []string{""},
			secretNamespaces: []string{""},
			wantWatched:      allNamespaces,
		},
		{
			name:             "all namespaces, secrets in listed namespaces",
			namespaces:       []string{""},
			secretNamespaces: []string{"ns-a", "ns-b"},
			wantWatched:      []string{"ns-a", "ns-b"},
		},
		{
			name:             "listed namespaces, secrets in listed namespaces",
			namespaces:       []string{"ns-a", "ns-c"},
			secretNamespaces: []string{"ns-a", "ns-b"},
			wantWatched:      []string{"ns-a"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var objs []runtime.Object
			for _, ns := range allNamespaces {
				objs = append(objs, &api_v1.Secret{ObjectMeta: meta_v1.ObjectMeta{Name: "tls-secret", Namespace: ns}})
			}
			lbc := NewLoadBalancerController(NewLoadBalancerControllerInput{
				KubeClient:      fake.NewClientset(objs...),
				LoggerContext:   context.Background(),
				Namespace:       tc.namespaces,
				SecretNamespace: tc.secretNamespaces,
			})
			startNamespacedInformers(t, lbc)
			lbc.preSyncSecrets()

			store := lbc.secretStore.(*secrets.LocalSecretStore)
			for _, ns := range allNamespaces {
				key := ns + "/tls-secret"
				want := slices.Contains(tc.wantWatched, ns)
				if got := store.HoldsSecret(key); got != want {
					t.Errorf("HoldsSecret(%q) after preSyncSecrets = %t, want %t", key, got, want)
				}
				if _, err := lbc.getSecret(key); (err == nil) != want {
					t.Errorf("getSecret(%q) error = %v, want found = %t", key, err, want)
				}
			}
		})
	}
}

// startNamespacedInformers starts every informer group of lbc, as Run does, and
// waits for their caches to sync. The groups are stopped when the test ends.
func startNamespacedInformers(t *testing.T, lbc *LoadBalancerController) {
	t.Helper()

	var cacheSyncs []cache.InformerSynced
	lbc.namespacedInformers.ForEach(func(nsi *namespacedInformer) {
		nsi.start()
		t.Cleanup(nsi.stop)
		cacheSyncs = append(cacheSyncs, nsi.cacheSyncs...)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !cache.WaitForCacheSync(ctx.Done(), cacheSyncs...) {
		t.Fatal("informer caches did not sync")
	}
}

// TestSyncNamespaceUnwatchesNamespaceWithoutSecrets drives the label-removed
// branch of syncNamespace for a namespace left out of -watch-secret-namespace,
// so its informer group has no Secret lister. Cleaning it up used to dereference
// that nil lister and crash the controller.
func TestSyncNamespaceUnwatchesNamespaceWithoutSecrets(t *testing.T) {
	t.Parallel()

	lbc := newBatchTestLBC(t, newSecretReconciliationNginxManager())
	lbc.client = fake.NewClientset(&api_v1.Namespace{
		ObjectMeta: meta_v1.ObjectMeta{Name: "app-ns"},
		Status:     api_v1.NamespaceStatus{Phase: api_v1.NamespaceActive},
	})
	lbc.secretNamespaceList = []string{"secrets-ns"}
	// Empty: "app-ns" still exists but lost the watch label.
	lbc.namespaceLabeledLister = cache.NewStore(cache.MetaNamespaceKeyFunc)
	if _, err := lbc.newNamespacedInformer("app-ns"); err != nil {
		t.Fatalf("newNamespacedInformer(\"app-ns\") returned error: %v", err)
	}

	lbc.syncNamespace(task{Key: "app-ns"})

	if got := lbc.namespacedInformers.Get("app-ns"); got != nil {
		t.Errorf("namespacedInformers.Get(\"app-ns\") after the watch label was removed = %v, want nil", got)
	}
}

func TestAddCustomResourceHandlers_Disabled(t *testing.T) {
	t.Parallel()
	lbc := &LoadBalancerController{areCustomResourcesEnabled: false}
	nsi := &namespacedInformer{namespace: "test-ns"}

	err := lbc.addCustomResourceHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when custom resources disabled, got %v", err)
	}
	if nsi.areCustomResourcesEnabled {
		t.Error("expected nsi.areCustomResourcesEnabled to remain false")
	}
	if nsi.confSharedInformerFactory != nil {
		t.Error("expected nsi.confSharedInformerFactory to remain nil")
	}
	if len(nsi.cacheSyncs) != 0 {
		t.Errorf("expected no cacheSyncs when disabled, got %d", len(nsi.cacheSyncs))
	}
}

func TestAddCustomResourceHandlers_Enabled(t *testing.T) {
	t.Parallel()
	lbc := &LoadBalancerController{
		areCustomResourcesEnabled: true,
		confClient:                k8s_nginx_fake.NewSimpleClientset(),
		Logger:                    nl.LoggerFromContext(context.Background()),
	}
	nsi := &namespacedInformer{namespace: "test-ns"}

	err := lbc.addCustomResourceHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when custom resources enabled, got %v", err)
	}
	if !nsi.areCustomResourcesEnabled {
		t.Error("expected nsi.areCustomResourcesEnabled to be true")
	}
	if nsi.confSharedInformerFactory == nil {
		t.Error("expected nsi.confSharedInformerFactory to be set")
	}
	// VS, VSR, TransportServer, Policy
	const wantCacheSyncs = 4
	if len(nsi.cacheSyncs) != wantCacheSyncs {
		t.Errorf("expected %d cacheSyncs, got %d", wantCacheSyncs, len(nsi.cacheSyncs))
	}

	if nsi.policySecretIndexer == nil {
		t.Fatal("expected Policy Secret indexer to be configured")
	}
	if _, exists := nsi.policySecretIndexer.GetIndexers()[policySecretIndex]; !exists {
		t.Errorf("expected %q index to be registered", policySecretIndex)
	}
}

func TestAddAppProtectHandlers_Disabled(t *testing.T) {
	t.Parallel()
	lbc := &LoadBalancerController{
		appProtectEnabled:    false,
		appProtectDosEnabled: false,
	}
	nsi := &namespacedInformer{namespace: "test-ns"}

	err := lbc.addAppProtectHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when app protect disabled, got %v", err)
	}
	if nsi.appProtectEnabled {
		t.Error("expected nsi.appProtectEnabled to remain false")
	}
	if nsi.appProtectDosEnabled {
		t.Error("expected nsi.appProtectDosEnabled to remain false")
	}
	if nsi.dynInformerFactory != nil {
		t.Error("expected nsi.dynInformerFactory to remain nil")
	}
	if len(nsi.cacheSyncs) != 0 {
		t.Errorf("expected no cacheSyncs when disabled, got %d", len(nsi.cacheSyncs))
	}
}

func TestAddAppProtectHandlers_AppProtectEnabled(t *testing.T) {
	t.Parallel()
	lbc := &LoadBalancerController{
		appProtectEnabled:    true,
		appProtectDosEnabled: false,
		dynClient:            dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
		Logger:               nl.LoggerFromContext(context.Background()),
	}
	nsi := &namespacedInformer{namespace: "test-ns"}

	err := lbc.addAppProtectHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when app protect enabled, got %v", err)
	}
	if !nsi.appProtectEnabled {
		t.Error("expected nsi.appProtectEnabled to be true")
	}
	if nsi.appProtectDosEnabled {
		t.Error("expected nsi.appProtectDosEnabled to remain false")
	}
	if nsi.dynInformerFactory == nil {
		t.Error("expected nsi.dynInformerFactory to be set")
	}
	// Policy, LogConf, UserSig
	const wantCacheSyncs = 3
	if len(nsi.cacheSyncs) != wantCacheSyncs {
		t.Errorf("expected %d cacheSyncs for app protect, got %d", wantCacheSyncs, len(nsi.cacheSyncs))
	}
}

func TestAddAppProtectHandlers_PLMEnabled(t *testing.T) {
	t.Parallel()
	lbc := &LoadBalancerController{
		appProtectEnabled:    true,
		appProtectDosEnabled: false,
		plmEnabled:           true,
		dynClient:            dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
		Logger:               nl.LoggerFromContext(context.Background()),
	}
	nsi := &namespacedInformer{namespace: "test-ns"}

	err := lbc.addAppProtectHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when PLM is enabled, got %v", err)
	}
	if !nsi.appProtectEnabled {
		t.Error("expected nsi.appProtectEnabled to be true")
	}
	// PLM compiles APUserSig content into bundles. NIC must not register the
	// legacy raw-user-signature handler, which would write nac-usersigs files.
	const wantCacheSyncs = 2 // Policy, LogConf
	if len(nsi.cacheSyncs) != wantCacheSyncs {
		t.Errorf("expected %d cacheSyncs for PLM app protect, got %d", wantCacheSyncs, len(nsi.cacheSyncs))
	}
}

func TestAddAppProtectHandlers_AppProtectDosEnabled(t *testing.T) {
	t.Parallel()
	fakeVsClient := k8s_nginx_fake.NewSimpleClientset()
	lbc := &LoadBalancerController{
		appProtectEnabled:         false,
		appProtectDosEnabled:      true,
		areCustomResourcesEnabled: true,
		confClient:                fakeVsClient,
		dynClient:                 dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
		Logger:                    nl.LoggerFromContext(context.Background()),
	}
	nsi := &namespacedInformer{namespace: "test-ns"}

	// addAppProtectDosProtectedResourceHandler depends on confSharedInformerFactory
	// which is set by addCustomResourceHandlers — mirror the production call order.
	if err := lbc.addCustomResourceHandlers(nsi); err != nil {
		t.Fatalf("addCustomResourceHandlers failed: %v", err)
	}
	initialCacheSyncs := len(nsi.cacheSyncs)

	err := lbc.addAppProtectHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when app protect dos enabled, got %v", err)
	}
	if nsi.appProtectEnabled {
		t.Error("expected nsi.appProtectEnabled to remain false")
	}
	if !nsi.appProtectDosEnabled {
		t.Error("expected nsi.appProtectDosEnabled to be true")
	}
	if nsi.dynInformerFactory == nil {
		t.Error("expected nsi.dynInformerFactory to be set")
	}
	// DosPolicy, DosLogConf, DosProtectedResource
	const wantAdditionalCacheSyncs = 3
	if got := len(nsi.cacheSyncs) - initialCacheSyncs; got != wantAdditionalCacheSyncs {
		t.Errorf("expected %d additional cacheSyncs for app protect dos, got %d", wantAdditionalCacheSyncs, got)
	}
}

func TestAddAppProtectHandlers_BothEnabled(t *testing.T) {
	t.Parallel()
	fakeVsClient := k8s_nginx_fake.NewSimpleClientset()
	lbc := &LoadBalancerController{
		appProtectEnabled:         true,
		appProtectDosEnabled:      true,
		areCustomResourcesEnabled: true,
		confClient:                fakeVsClient,
		dynClient:                 dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
		Logger:                    nl.LoggerFromContext(context.Background()),
	}
	nsi := &namespacedInformer{namespace: "test-ns"}

	// addAppProtectDosProtectedResourceHandler depends on confSharedInformerFactory
	// which is set by addCustomResourceHandlers — mirror the production call order.
	if err := lbc.addCustomResourceHandlers(nsi); err != nil {
		t.Fatalf("addCustomResourceHandlers failed: %v", err)
	}
	initialCacheSyncs := len(nsi.cacheSyncs)

	err := lbc.addAppProtectHandlers(nsi)
	if err != nil {
		t.Errorf("expected nil error when both app protect features enabled, got %v", err)
	}
	if !nsi.appProtectEnabled {
		t.Error("expected nsi.appProtectEnabled to be true")
	}
	if !nsi.appProtectDosEnabled {
		t.Error("expected nsi.appProtectDosEnabled to be true")
	}
	// Policy, LogConf, UserSig + DosPolicy, DosLogConf, DosProtectedResource
	const wantAdditionalCacheSyncs = 6
	if got := len(nsi.cacheSyncs) - initialCacheSyncs; got != wantAdditionalCacheSyncs {
		t.Errorf("expected %d additional cacheSyncs when both enabled, got %d", wantAdditionalCacheSyncs, got)
	}
}

func newTestWatchErrorTracker() (*watchErrorTracker, *bytes.Buffer) {
	var buf bytes.Buffer
	return newWatchErrorTracker(slog.New(slog.NewTextHandler(&buf, nil))), &buf
}

func newTestReflector() *cache.Reflector {
	return cache.NewReflector(&cache.ListWatch{}, &networking.Ingress{}, cache.NewStore(cache.MetaNamespaceKeyFunc), 0)
}

func forbiddenListError(gr schema.GroupResource, namespace string) error {
	return k8serrors.NewForbidden(gr, "", errors.New(`User "system:serviceaccount:`+namespace+`:nic" cannot list resource`))
}

func TestWatchErrorTrackerLogsForbiddenOnce(t *testing.T) {
	t.Parallel()

	tracker, buf := newTestWatchErrorTracker()
	gr := networking.Resource("ingresses")
	handler := tracker.handler(gr, "team-a-apps", nil)
	reflector := newTestReflector()

	for range 3 {
		handler(context.Background(), reflector, forbiddenListError(gr, "team-a-apps"))
	}

	got := buf.String()
	if n := strings.Count(got, "missing permission"); n != 1 {
		t.Fatalf("logged %d missing permission errors, want 1; log:\n%s", n, got)
	}
	want := "missing permission: list and watch ingresses.networking.k8s.io in namespace team-a-apps"
	if !strings.Contains(got, want) {
		t.Errorf("log does not contain %q; log:\n%s", want, got)
	}
	if !strings.Contains(got, "level=ERROR") {
		t.Errorf("log is not at error level; log:\n%s", got)
	}
}

func TestWatchErrorTrackerSeparatesResourcesAndNamespaces(t *testing.T) {
	t.Parallel()

	tracker, buf := newTestWatchErrorTracker()
	ingresses := networking.Resource("ingresses")
	services := schema.GroupResource{Resource: "services"}
	reflector := newTestReflector()

	tracker.handler(ingresses, "team-a", nil)(context.Background(), reflector, forbiddenListError(ingresses, "team-a"))
	tracker.handler(ingresses, "team-a-apps", nil)(context.Background(), reflector, forbiddenListError(ingresses, "team-a-apps"))
	tracker.handler(services, "team-a", nil)(context.Background(), reflector, forbiddenListError(services, "team-a"))
	tracker.handler(ingresses, "", nil)(context.Background(), reflector, forbiddenListError(ingresses, ""))

	got := buf.String()
	for _, want := range []string{
		"list and watch ingresses.networking.k8s.io in namespace team-a;",
		"list and watch ingresses.networking.k8s.io in namespace team-a-apps;",
		"list and watch services in namespace team-a;",
		"list and watch ingresses.networking.k8s.io in all namespaces;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("log does not contain %q; log:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "missing permission"); n != 4 {
		t.Errorf("logged %d missing permission errors, want 4; log:\n%s", n, got)
	}
}

func TestWatchErrorStateReportsAgainAfterReset(t *testing.T) {
	t.Parallel()

	state := &watchErrorState{}

	if !state.shouldReport() {
		t.Fatal("first shouldReport() = false, want true")
	}
	if state.shouldReport() {
		t.Fatal("second shouldReport() without reset = true, want false")
	}

	state.reset()
	if !state.shouldReport() {
		t.Fatal("shouldReport() after reset = false, want true")
	}
	if state.shouldReport() {
		t.Fatal("retry shouldReport() after second report = true, want false")
	}
}

// TestWatchErrorTrackerNewHandlerReportsAgain pins the behavior that replaces
// explicit cleanup: each call to handler() gets its own report state, so a
// replacement informer for the same resource and namespace (for example, a
// namespace that is unwatched and watched again) reports its own forbidden
// error instead of being suppressed by the old informer's history.
func TestWatchErrorTrackerNewHandlerReportsAgain(t *testing.T) {
	t.Parallel()

	tracker, buf := newTestWatchErrorTracker()
	gr := networking.Resource("ingresses")
	reflector := newTestReflector()

	first := tracker.handler(gr, "team-a", nil)
	first(context.Background(), reflector, forbiddenListError(gr, "team-a"))
	first(context.Background(), reflector, forbiddenListError(gr, "team-a")) // suppressed by first's own state

	second := tracker.handler(gr, "team-a", nil)
	second(context.Background(), reflector, forbiddenListError(gr, "team-a"))

	if n := strings.Count(buf.String(), "missing permission"); n != 2 {
		t.Errorf("logged %d missing permission errors, want 2 (one per handler); log:\n%s", n, buf.String())
	}
}

func TestWatchErrorTrackerIgnoresOtherErrors(t *testing.T) {
	t.Parallel()

	tracker, buf := newTestWatchErrorTracker()
	gr := networking.Resource("ingresses")
	handler := tracker.handler(gr, "team-a", nil)
	reflector := newTestReflector()

	handler(context.Background(), reflector, k8serrors.NewInternalError(errors.New("etcd unavailable")))
	handler(context.Background(), reflector, k8serrors.NewUnauthorized("token expired"))

	if got := buf.String(); got != "" {
		t.Errorf("tracker logged non-forbidden errors; log:\n%s", got)
	}
}

func TestWatchErrorTrackerNilIsNoop(t *testing.T) {
	t.Parallel()

	var tracker *watchErrorTracker
	informer := cache.NewSharedIndexInformer(&cache.ListWatch{}, &networking.Ingress{}, 0, cache.Indexers{})
	if err := tracker.setWatchErrorHandler(informer, networking.Resource("ingresses"), "team-a", nil); err != nil {
		t.Errorf("setWatchErrorHandler() on nil tracker returned %v, want nil", err)
	}
}

// syncBuffer is a bytes.Buffer that is safe for concurrent writes from informer goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestNamespacedInformerLogsForbiddenList runs a real namespaced informer against a
// fake clientset that forbids listing Ingresses, and checks that the error names
// the missing permission.
func TestNamespacedInformerLogsForbiddenList(t *testing.T) {
	t.Parallel()

	client := fake.NewClientset()
	client.PrependReactor("list", "ingresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, k8serrors.NewForbidden(networking.Resource("ingresses"), "",
			fmt.Errorf(`User "system:serviceaccount:team-a:nic" cannot list resource "ingresses" in API group "networking.k8s.io" in the namespace %q`, action.GetNamespace()))
	})

	var buf syncBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	lbc := &LoadBalancerController{
		client:              client,
		Logger:              logger,
		watchErrors:         newWatchErrorTracker(logger),
		namespacedInformers: nsregistry.New[namespacedInformer](),
		syncQueue:           newTaskQueue(logger, func(task) {}),
	}

	nsi, err := lbc.newNamespacedInformer("team-a-apps")
	if err != nil {
		t.Fatalf("newNamespacedInformer() returned error: %v", err)
	}
	nsi.start()
	t.Cleanup(nsi.stop)

	want := "missing permission: list and watch ingresses.networking.k8s.io in namespace team-a-apps"
	require.Eventually(t, func() bool {
		return strings.Contains(buf.String(), want)
	}, 10*time.Second, 20*time.Millisecond)
}

func TestNamespacedInformerFactoriesScopeGeneratedInformers(t *testing.T) {
	t.Parallel()

	const namespace = "team-a"
	client := fake.NewClientset()
	confClient := k8s_nginx_fake.NewSimpleClientset()
	logger := nl.LoggerFromContext(t.Context())
	lbc := &LoadBalancerController{
		client:                    client,
		confClient:                confClient,
		Logger:                    logger,
		namespacedInformers:       nsregistry.New[namespacedInformer](),
		syncQueue:                 newTaskQueue(logger, func(task) {}),
		secretNamespaceList:       []string{namespace},
		areCustomResourcesEnabled: true,
	}
	nsi, err := lbc.newNamespacedInformer(namespace)
	require.NoError(t, err)

	// Use resources not registered by newNamespacedInformer so these accessors
	// use each factory's default namespace rather than the custom list/watch path.
	nsi.sharedInformerFactory.Core().V1().ConfigMaps().Informer()
	require.Len(t, nsi.secretInformerFactories, 1)
	nsi.secretInformerFactories[0].Core().V1().ServiceAccounts().Informer()
	nsi.confSharedInformerFactory.K8s().V1().GlobalConfigurations().Informer()
	nsi.start()
	t.Cleanup(nsi.stop)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		actions := append(client.Actions(), confClient.Actions()...)
		for _, resource := range []string{"configmaps", "serviceaccounts", "globalconfigurations"} {
			index := slices.IndexFunc(actions, func(action k8stesting.Action) bool {
				return action.Matches("list", resource)
			})
			if assert.NotEqual(c, -1, index, "missing list request for %s", resource) {
				assert.Equal(c, namespace, actions[index].GetNamespace(), "list namespace for %s", resource)
			}
		}
	}, 5*time.Second, 20*time.Millisecond)
}

func TestSecretInformerFiltersHelmReleaseSecrets(t *testing.T) {
	t.Parallel()

	const namespace = "team-a"
	const wantSelector = "type!=helm.sh/release.v1"
	client := fake.NewClientset()
	logger := nl.LoggerFromContext(t.Context())
	lbc := &LoadBalancerController{
		client:              client,
		Logger:              logger,
		watchErrors:         newWatchErrorTracker(logger),
		namespacedInformers: nsregistry.New[namespacedInformer](),
		syncQueue:           newTaskQueue(logger, func(task) {}),
		secretNamespaceList: []string{namespace},
	}
	nsi, err := lbc.newNamespacedInformer(namespace)
	require.NoError(t, err)
	nsi.start()
	t.Cleanup(nsi.stop)

	require.Eventually(t, func() bool {
		return slices.ContainsFunc(client.Actions(), func(action k8stesting.Action) bool {
			return action.Matches("watch", "secrets")
		})
	}, 10*time.Second, 20*time.Millisecond, "Secret informer did not start a watch")

	// The fake client records field selectors without filtering by Secret type.
	var listed, watched bool
	for _, action := range client.Actions() {
		if action.GetResource().Resource != "secrets" {
			continue
		}
		assert.Equal(t, namespace, action.GetNamespace())
		switch action := action.(type) {
		case k8stesting.ListAction:
			listed = true
			assert.Equal(t, wantSelector, action.GetListRestrictions().Fields.String(), "Secret list selector")
		case k8stesting.WatchAction:
			watched = true
			assert.Equal(t, wantSelector, action.GetWatchRestrictions().Fields.String(), "Secret watch selector")
		}
	}
	assert.True(t, listed, "Secret informer did not issue a list")
	assert.True(t, watched, "Secret informer did not issue a watch")
}

func waitForFakeWatch(t *testing.T, watched <-chan *watch.FakeWatcher, desc string) *watch.FakeWatcher {
	t.Helper()
	select {
	case w := <-watched:
		return w
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
		return nil
	}
}

func closeWatchWithBookmark(w *watch.FakeWatcher, bookmark runtime.Object) {
	// Deliver a bookmark before closing so handleWatch does not treat the
	// close as a VeryShortWatchError and delay the next attempt.
	w.Action(watch.Bookmark, bookmark)
	w.Stop()
}

// A successful empty relist at the same resource version must re-arm reporting
// even when the very next watch is forbidden.
func TestNamespacedInformerReportsAgainAfterRelistWithUnchangedVersion(t *testing.T) {
	t.Parallel()

	const unchangedRV = "100"
	var listForbidden, watchForbidden atomic.Bool
	var listDenied atomic.Bool
	watched := make(chan *watch.FakeWatcher, 1)

	client := fake.NewClientset()
	client.PrependReactor("list", "ingresses", func(action k8stesting.Action) (bool, runtime.Object, error) {
		// Allow the initial list and exactly one relist when the test reopens it.
		if listForbidden.Swap(true) {
			listDenied.Store(true)
			return true, nil, forbiddenListError(networking.Resource("ingresses"), action.GetNamespace())
		}
		return true, &networking.IngressList{
			ListMeta: meta_v1.ListMeta{ResourceVersion: unchangedRV},
		}, nil
	})
	client.PrependWatchReactor("ingresses", func(_ k8stesting.Action) (bool, watch.Interface, error) {
		if watchForbidden.Load() {
			return true, nil, k8serrors.NewForbidden(networking.Resource("ingresses"), "", errors.New("watch denied"))
		}
		w := watch.NewFakeWithChanSize(2, false)
		watched <- w
		return true, w, nil
	})

	var buf syncBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	lbc := &LoadBalancerController{
		client:              client,
		Logger:              logger,
		watchErrors:         newWatchErrorTracker(logger),
		namespacedInformers: nsregistry.New[namespacedInformer](),
		syncQueue:           newTaskQueue(logger, func(task) {}),
	}

	nsi, err := lbc.newNamespacedInformer("team-a-apps")
	require.NoError(t, err)
	ingressInformer := nsi.sharedInformerFactory.Networking().V1().Ingresses().Informer()
	nsi.start()
	t.Cleanup(nsi.stop)

	want := "missing permission: list and watch ingresses.networking.k8s.io in namespace team-a-apps"
	bookmark := &networking.Ingress{ObjectMeta: meta_v1.ObjectMeta{ResourceVersion: unchangedRV}}

	w := waitForFakeWatch(t, watched, "initial watch")
	require.Equal(t, unchangedRV, ingressInformer.LastSyncResourceVersion())

	// The reconnect watch fails, then the first relist is also denied.
	watchForbidden.Store(true)
	closeWatchWithBookmark(w, bookmark)
	require.Eventually(t, listDenied.Load, 20*time.Second, 20*time.Millisecond)
	require.Equal(t, 1, strings.Count(buf.String(), want), "log:\n%s", buf.String())

	// Only list permission recovers. The two watch errors must be the only diagnostics.
	listForbidden.Store(false)
	require.Eventually(t, func() bool {
		return strings.Count(buf.String(), want) == 2
	}, 20*time.Second, 20*time.Millisecond, "log:\n%s", buf.String())
	assert.Equal(t, 2, strings.Count(buf.String(), "watch denied"), "log:\n%s", buf.String())
	assert.Equal(t, unchangedRV, ingressInformer.LastSyncResourceVersion())
}

func TestObserveListResetsOnlyOnSuccessfulFinalPage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		list      *networking.IngressList
		err       error
		wantReset bool
	}{
		{name: "intermediate page", list: &networking.IngressList{ListMeta: meta_v1.ListMeta{Continue: "next"}}},
		{name: "failed page", err: forbiddenListError(networking.Resource("ingresses"), "team-a")},
		{name: "final page", list: &networking.IngressList{}, wantReset: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			state := &watchErrorState{}
			require.True(t, state.shouldReport())
			response, err := observeList(context.Background(), func(context.Context, meta_v1.ListOptions) (*networking.IngressList, error) {
				return test.list, test.err
			}, meta_v1.ListOptions{}, state.reset)
			assert.Same(t, test.list, response)
			assert.ErrorIs(t, err, test.err)
			assert.Equal(t, test.wantReset, state.shouldReport())
		})
	}
}

func TestObserveWatchDoesNotResetOnOrdinaryWatch(t *testing.T) {
	t.Parallel()

	state := &watchErrorState{}
	require.True(t, state.shouldReport())
	inner := watch.NewFake()
	t.Cleanup(inner.Stop)
	w, err := observeWatch(context.Background(), func(context.Context, meta_v1.ListOptions) (watch.Interface, error) {
		return inner, nil
	}, meta_v1.ListOptions{}, state.reset)
	require.NoError(t, err)
	assert.Same(t, inner, w)
	assert.False(t, state.shouldReport())
}

func TestObservedDynamicClientRearmsHandlerOnList(t *testing.T) {
	t.Parallel()

	const unchangedRV = "100"
	const namespace = "team-a"
	gvr := appprotect.PolicyGVR

	rawClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		gvr: "APPolicyList",
	})
	rawClient.PrependReactor("list", gvr.Resource, func(action k8stesting.Action) (bool, runtime.Object, error) {
		assert.Equal(t, namespace, action.GetNamespace())
		list := &unstructured.UnstructuredList{}
		list.SetResourceVersion(unchangedRV)
		return true, list, nil
	})

	observed := newObservedDynamicClient(rawClient)
	require.True(t, observed.IsWatchListSemanticsUnSupported())
	resource := observed.Resource(gvr).Namespace(namespace)
	tracker, buf := newTestWatchErrorTracker()
	handler := tracker.handler(gvr.GroupResource(), namespace, observed.stateFor(gvr))
	ctx := t.Context()
	reflector := newTestReflector()
	forbidden := forbiddenListError(gvr.GroupResource(), namespace)

	initial, err := resource.List(ctx, meta_v1.ListOptions{})
	require.NoError(t, err)
	require.Equal(t, unchangedRV, initial.GetResourceVersion())
	handler(ctx, reflector, forbidden)
	handler(ctx, reflector, forbidden)
	want := "missing permission: list and watch " + gvr.GroupResource().String() + " in namespace " + namespace
	require.Equal(t, 1, strings.Count(buf.String(), want), "log:\n%s", buf.String())

	relist, err := resource.List(ctx, meta_v1.ListOptions{ResourceVersion: unchangedRV})
	require.NoError(t, err)
	require.Equal(t, unchangedRV, relist.GetResourceVersion())
	handler(ctx, reflector, forbidden)
	assert.Equal(t, 2, strings.Count(buf.String(), want), "log:\n%s", buf.String())
}

func TestWatchListObserverDoesNotResetWithoutInitialEventsEndBookmark(t *testing.T) {
	t.Parallel()

	sendInitial := true
	opts := meta_v1.ListOptions{SendInitialEvents: &sendInitial}
	inner := watch.NewFakeWithChanSize(3, false)
	inner.Add(&networking.Ingress{ObjectMeta: meta_v1.ObjectMeta{Name: "ing", ResourceVersion: "100"}})
	inner.Action(watch.Bookmark, &networking.Ingress{ObjectMeta: meta_v1.ObjectMeta{ResourceVersion: "100"}})
	inner.Stop()

	var resets atomic.Int32
	w, err := observeWatch(context.Background(), func(context.Context, meta_v1.ListOptions) (watch.Interface, error) {
		return inner, nil
	}, opts, func() { resets.Add(1) })
	require.NoError(t, err)
	for range w.ResultChan() {
	}
	assert.Equal(t, int32(0), resets.Load())
}

func TestWatchListObserverResetsOnceOnInitialEventsEndBookmark(t *testing.T) {
	t.Parallel()

	sendInitial := true
	opts := meta_v1.ListOptions{SendInitialEvents: &sendInitial}
	inner := watch.NewFakeWithChanSize(3, false)
	bookmark := &networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			ResourceVersion: "100",
			Annotations:     map[string]string{meta_v1.InitialEventsAnnotationKey: "true"},
		},
	}
	inner.Action(watch.Bookmark, bookmark)
	inner.Action(watch.Bookmark, bookmark)
	inner.Stop()

	var resets atomic.Int32
	w, err := observeWatch(context.Background(), func(context.Context, meta_v1.ListOptions) (watch.Interface, error) {
		return inner, nil
	}, opts, func() { resets.Add(1) })
	require.NoError(t, err)

	ev, ok := <-w.ResultChan()
	require.True(t, ok)
	require.Equal(t, watch.Bookmark, ev.Type)
	assert.Equal(t, int32(1), resets.Load())

	for range w.ResultChan() {
	}
	assert.Equal(t, int32(1), resets.Load())
}

func TestWatchListObserverStopUnblocksForwardingGoroutine(t *testing.T) {
	t.Parallel()

	sendInitial := true
	opts := meta_v1.ListOptions{SendInitialEvents: &sendInitial}
	inner := watch.NewFakeWithChanSize(1, false)
	inner.Add(&networking.Ingress{ObjectMeta: meta_v1.ObjectMeta{Name: "ing"}})

	w, err := observeWatch(context.Background(), func(context.Context, meta_v1.ListOptions) (watch.Interface, error) {
		return inner, nil
	}, opts, func() {})
	require.NoError(t, err)

	w.Stop()
	closed := make(chan struct{})
	go func() {
		for range w.ResultChan() {
		}
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("ResultChan did not close after Stop()")
	}
}
