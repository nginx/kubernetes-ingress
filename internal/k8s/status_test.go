package k8s

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	nic_glog "github.com/nginx/kubernetes-ingress/internal/logger/glog"
	"github.com/nginx/kubernetes-ingress/internal/logger/levels"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	fake_v1 "github.com/nginx/kubernetes-ingress/pkg/client/clientset/versioned/fake"
	v1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
)

func TestUpdateTransportServerStatus(t *testing.T) {
	t.Parallel()
	ts := &conf_v1.TransportServer{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "ts-1",
			Namespace: "default",
			UID:       "ts-uid-1",
		},
		Status: conf_v1.TransportServerStatus{
			State:   "before status",
			Reason:  "before reason",
			Message: "before message",
		},
	}

	fakeClient := fake_v1.NewClientset(
		&conf_v1.TransportServerList{
			Items: []conf_v1.TransportServer{
				*ts,
			},
		},
	)

	tsLister := cache.NewStore(cache.DeletionHandlingMetaNamespaceKeyFunc)

	err := tsLister.Add(ts)
	if err != nil {
		t.Errorf("Error adding TransportServer to the transportserver lister: %v", err)
	}
	nsi := make(map[string]*namespacedInformer)
	nsi["default"] = &namespacedInformer{transportServerLister: tsLister}
	su := statusUpdater{
		namespacedInformers: registryFrom(nsi),
		confClient:          fakeClient,
		keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
		logger:              slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo})),
	}

	err = su.UpdateTransportServerStatus(ts, "after status", "after reason", "after message")
	if err != nil {
		t.Errorf("error updating transportserver status: %v", err)
	}
	updatedTs, _ := fakeClient.K8sV1().TransportServers(ts.Namespace).Get(context.TODO(), ts.Name, meta_v1.GetOptions{})

	expectedStatus := conf_v1.TransportServerStatus{
		State:   "after status",
		Reason:  "after reason",
		Message: "after message",
	}

	if diff := cmp.Diff(expectedStatus, updatedTs.Status); diff != "" {
		t.Errorf("Unexpected status (-want +got):\n%s", diff)
	}
}

func TestUpdateTransportServerStatusIgnoreNoChange(t *testing.T) {
	t.Parallel()
	ts := &conf_v1.TransportServer{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "ts-1",
			Namespace: "default",
		},
		Status: conf_v1.TransportServerStatus{
			State:   "same status",
			Reason:  "same reason",
			Message: "same message",
		},
	}

	fakeClient := fake_v1.NewClientset(
		&conf_v1.TransportServerList{
			Items: []conf_v1.TransportServer{
				*ts,
			},
		},
	)

	tsLister, _ := cache.NewInformerWithOptions(
		cache.InformerOptions{
			ListerWatcher: cache.NewListWatchFromClient(
				fakeClient.K8sV1().RESTClient(),
				"transportservers",
				"nginx-ingress",
				fields.Everything(),
			),
			ObjectType:   &conf_v1.TransportServer{},
			ResyncPeriod: 2 * time.Second,
			Handler:      nil,
		},
	)

	err := tsLister.Add(ts)
	if err != nil {
		t.Errorf("Error adding TransportServer to the transportserver lister: %v", err)
	}
	nsi := make(map[string]*namespacedInformer)
	nsi["default"] = &namespacedInformer{transportServerLister: tsLister}
	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))
	su := statusUpdater{
		namespacedInformers: registryFrom(nsi),
		confClient:          fakeClient,
		keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
		logger:              l,
	}

	err = su.UpdateTransportServerStatus(ts, "same status", "same reason", "same message")
	if err != nil {
		t.Errorf("error updating transportserver status: %v", err)
	}
	updatedTs, _ := fakeClient.K8sV1().TransportServers(ts.Namespace).Get(context.TODO(), ts.Name, meta_v1.GetOptions{})

	if updatedTs.Status.State != "same status" {
		t.Errorf("expected: %v actual: %v", "same status", updatedTs.Status.State)
	}
	if updatedTs.Status.Message != "same message" {
		t.Errorf("expected: %v actual: %v", "same message", updatedTs.Status.Message)
	}
	if updatedTs.Status.Reason != "same reason" {
		t.Errorf("expected: %v actual: %v", "same reason", updatedTs.Status.Reason)
	}
}

func TestUpdateTransportServerStatusMissingTransportServer(t *testing.T) {
	t.Parallel()
	ts := &conf_v1.TransportServer{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "ts-1",
			Namespace: "default",
		},
		Status: conf_v1.TransportServerStatus{
			State:   "before status",
			Reason:  "before reason",
			Message: "before message",
		},
	}

	fakeClient := fake_v1.NewClientset(
		&conf_v1.TransportServerList{
			Items: []conf_v1.TransportServer{},
		},
	)

	tsLister, _ := cache.NewInformerWithOptions(
		cache.InformerOptions{
			ListerWatcher: cache.NewListWatchFromClient(
				fakeClient.K8sV1().RESTClient(),
				"transportservers",
				"nginx-ingress",
				fields.Everything(),
			),
			ObjectType:   &conf_v1.TransportServer{},
			ResyncPeriod: 2 * time.Second,
			Handler:      nil,
		},
	)

	nsi := make(map[string]*namespacedInformer)
	nsi[""] = &namespacedInformer{transportServerLister: tsLister}

	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))
	su := statusUpdater{
		namespacedInformers: registryFrom(nsi),
		confClient:          fakeClient,
		keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
		externalEndpoints: []conf_v1.ExternalEndpoint{
			{
				IP:    "123.123.123.123",
				Ports: "1234",
			},
		},
		logger: l,
	}

	err := su.UpdateTransportServerStatus(ts, "after status", "after reason", "after message")
	if err != nil {
		t.Fatalf("unexpected error: %v, result should be empty as no matching TransportServer is present", err)
	}

	_, err = fakeClient.K8sV1().TransportServers(ts.Namespace).Get(context.TODO(), ts.Name, meta_v1.GetOptions{})
	if err == nil {
		t.Fatalf("expected TransportServer Store would be empty as provided TransportServer was not found.")
	}
}

// The following tests guard against a nil pointer dereference panic (see
// getNamespacedInformer) when a status update is requested for a resource whose
// namespace is no longer watched (e.g. its watch-namespace-label was removed).

func newTestStatusUpdater() statusUpdater {
	return statusUpdater{
		namespacedInformers: registryFrom(map[string]*namespacedInformer{}),
		keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
		logger:              slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo})),
	}
}

func TestUpdateIngressWithStatusNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	ing := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{Name: "ing-1", Namespace: "not-watched"},
	}
	if err := su.updateIngressWithStatus(ing, nil); err != nil {
		t.Errorf("updateIngressWithStatus() returned unexpected error: %v", err)
	}
}

func TestUpdateTransportServerStatusNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	ts := &conf_v1.TransportServer{
		ObjectMeta: meta_v1.ObjectMeta{Name: "ts-1", Namespace: "not-watched"},
	}
	if err := su.UpdateTransportServerStatus(ts, "state", "reason", "message"); err != nil {
		t.Errorf("UpdateTransportServerStatus() returned unexpected error: %v", err)
	}
}

func TestUpdateVirtualServerStatusNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	vs := &conf_v1.VirtualServer{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vs-1", Namespace: "not-watched"},
	}
	if err := su.UpdateVirtualServerStatus(vs, "state", "reason", "message"); err != nil {
		t.Errorf("UpdateVirtualServerStatus() returned unexpected error: %v", err)
	}
}

func TestUpdateVirtualServerRouteStatusWithReferencedByNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	vsr := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vsr-1", Namespace: "not-watched"},
	}
	if err := su.UpdateVirtualServerRouteStatusWithReferencedBy(vsr, "state", "reason", "message", nil); err != nil {
		t.Errorf("UpdateVirtualServerRouteStatusWithReferencedBy() returned unexpected error: %v", err)
	}
}

func TestUpdateVirtualServerRouteReferencedByNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	vsr := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vsr-1", Namespace: "not-watched"},
	}
	if err := su.UpdateVirtualServerRouteReferencedBy(vsr, nil); err != nil {
		t.Errorf("UpdateVirtualServerRouteReferencedBy() returned unexpected error: %v", err)
	}
}

// TestUpdateVirtualServerRouteReferencedByConflictRetainsNewerStatus: a conflict retry must not overwrite a newer state/reason with the stale cached copy.
func TestUpdateVirtualServerRouteReferencedByConflictRetainsNewerStatus(t *testing.T) {
	t.Parallel()

	newer := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vsr-1", Namespace: "default", ResourceVersion: "2"},
		Status: conf_v1.VirtualServerRouteStatus{
			State: conf_v1.StateWarning, Reason: "AddedOrUpdatedWithWarning", Message: "warning message",
		},
	}
	fakeClient := fake_v1.NewSimpleClientset(newer)

	conflicted := false
	fakeClient.PrependReactor("update", "virtualserverroutes", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		if conflicted {
			return false, nil, nil
		}
		conflicted = true
		return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "k8s.nginx.org", Resource: "virtualserverroutes"}, "vsr-1", errors.New("stale resourceVersion"))
	})

	stale := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vsr-1", Namespace: "default", ResourceVersion: "1"},
		Status:     conf_v1.VirtualServerRouteStatus{State: conf_v1.StateValid, Reason: "AddedOrUpdated"},
	}
	store := cache.NewStore(cache.MetaNamespaceKeyFunc)
	_ = store.Add(stale)

	su := newTestStatusUpdater()
	su.confClient = fakeClient
	su.namespacedInformers = registryFrom(map[string]*namespacedInformer{
		"default": {virtualServerRouteLister: store},
	})

	vs := &conf_v1.VirtualServer{ObjectMeta: meta_v1.ObjectMeta{Name: "vs-a", Namespace: "default"}}
	if err := su.UpdateVirtualServerRouteReferencedBy(stale, []*conf_v1.VirtualServer{vs}); err != nil {
		t.Fatalf("UpdateVirtualServerRouteReferencedBy() returned unexpected error: %v", err)
	}

	got, err := fakeClient.K8sV1().VirtualServerRoutes("default").Get(context.TODO(), "vsr-1", meta_v1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get VirtualServerRoute: %v", err)
	}
	if got.Status.State != conf_v1.StateWarning || got.Status.Reason != "AddedOrUpdatedWithWarning" {
		t.Errorf("conflict retry overwrote state/reason: got state=%q reason=%q, want state=%q reason=%q",
			got.Status.State, got.Status.Reason, conf_v1.StateWarning, "AddedOrUpdatedWithWarning")
	}
	if got.Status.ReferencedBy != "default/vs-a" {
		t.Errorf("ReferencedBy = %q, want %q", got.Status.ReferencedBy, "default/vs-a")
	}
}

func TestUpdateVirtualServerRouteStatusNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	vsr := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vsr-1", Namespace: "not-watched"},
	}
	if err := su.UpdateVirtualServerRouteStatus(vsr, "state", "reason", "message"); err != nil {
		t.Errorf("UpdateVirtualServerRouteStatus() returned unexpected error: %v", err)
	}
}

func TestUpdateVirtualServerExternalEndpointsNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	vs := &conf_v1.VirtualServer{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vs-1", Namespace: "not-watched"},
	}
	if err := su.updateVirtualServerExternalEndpoints(vs); err != nil {
		t.Errorf("updateVirtualServerExternalEndpoints() returned unexpected error: %v", err)
	}
}

func TestUpdateVirtualServerRouteExternalEndpointsNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	vsr := &conf_v1.VirtualServerRoute{
		ObjectMeta: meta_v1.ObjectMeta{Name: "vsr-1", Namespace: "not-watched"},
	}
	if err := su.updateVirtualServerRouteExternalEndpoints(vsr); err != nil {
		t.Errorf("updateVirtualServerRouteExternalEndpoints() returned unexpected error: %v", err)
	}
}

func TestUpdatePolicyStatusNamespaceNotWatched(t *testing.T) {
	t.Parallel()
	su := newTestStatusUpdater()

	pol := &conf_v1.Policy{
		ObjectMeta: meta_v1.ObjectMeta{Name: "pol-1", Namespace: "not-watched"},
	}
	if err := su.UpdatePolicyStatus(pol, "state", "reason", "message"); err != nil {
		t.Errorf("UpdatePolicyStatus() returned unexpected error: %v", err)
	}
}

func TestStatusUpdateWithExternalStatusAndExternalService(t *testing.T) {
	t.Parallel()
	ing := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "ing-1",
			Namespace: "namespace",
		},
		Status: networking.IngressStatus{
			LoadBalancer: networking.IngressLoadBalancerStatus{
				Ingress: []networking.IngressLoadBalancerIngress{
					{
						IP: "1.2.3.4",
					},
				},
			},
		},
	}
	fakeClient := fake.NewClientset(
		&networking.IngressList{Items: []networking.Ingress{
			ing,
		}},
	)
	ingLister := storeToIngressLister{}
	ingLister.Store, _ = cache.NewInformerWithOptions(
		cache.InformerOptions{
			ListerWatcher: cache.NewListWatchFromClient(
				fakeClient.NetworkingV1().RESTClient(),
				"ingresses",
				"nginx-ingress",
				fields.Everything(),
			),
			ObjectType:   &networking.Ingress{},
			ResyncPeriod: 2 * time.Second,
			Handler:      nil,
		},
	)

	err := ingLister.Store.Add(&ing)
	if err != nil {
		t.Errorf("Error adding Ingress to the ingress lister: %v", err)
	}

	nsi := make(map[string]*namespacedInformer)
	nsi[""] = &namespacedInformer{ingressLister: ingLister}

	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))
	su := statusUpdater{
		client:                   fakeClient,
		namespace:                "namespace",
		externalServiceName:      "service-name",
		externalStatusAddressSet: true,
		externalStatusAddresses:  []string{"123.123.123.123"},
		namespacedInformers:      registryFrom(nsi),
		keyFunc:                  cache.DeletionHandlingMetaNamespaceKeyFunc,
		logger:                   l,
	}
	err = su.ClearIngressStatus(ing)
	if err != nil {
		t.Errorf("error clearing ing status: %v", err)
	}
	ings, _ := fakeClient.NetworkingV1().Ingresses("namespace").List(context.TODO(), meta_v1.ListOptions{})
	ingf := ings.Items[0]
	if !checkStatus("", ingf) {
		t.Errorf("expected: %v actual: %v", "", ingf.Status.LoadBalancer.Ingress[0])
	}

	su.SaveStatusFromExternalStatus("1.1.1.1")
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ := fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("1.1.1.1", *ring) {
		t.Errorf("expected: %v actual: %v", "", ring.Status.LoadBalancer.Ingress)
	}

	svc := v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{
			Namespace: "namespace",
			Name:      "service-name",
		},
		Status: v1.ServiceStatus{
			LoadBalancer: v1.LoadBalancerStatus{
				Ingress: []v1.LoadBalancerIngress{{
					IP: "2.2.2.2",
				}},
			},
		},
	}
	su.SaveStatusFromExternalService(&svc)
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("1.1.1.1", *ring) {
		t.Errorf("expected: %v actual: %v", "1.1.1.1", ring.Status.LoadBalancer.Ingress)
	}

	su.SaveStatusFromExternalStatus("")
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("2.2.2.2", *ring) {
		t.Errorf("expected: %v actual: %v", "2.2.2.2", ring.Status.LoadBalancer.Ingress)
	}

	su.ClearStatusFromExternalService()
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("", *ring) {
		t.Errorf("expected: %v actual: %v", "", ring.Status.LoadBalancer.Ingress)
	}
}

func TestStatusUpdateWithExternalStatusAndIngressLink(t *testing.T) {
	t.Parallel()
	ing := networking.Ingress{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "ing-1",
			Namespace: "namespace",
		},
		Status: networking.IngressStatus{
			LoadBalancer: networking.IngressLoadBalancerStatus{
				Ingress: []networking.IngressLoadBalancerIngress{
					{
						IP: "1.2.3.4",
					},
				},
			},
		},
	}
	fakeClient := fake.NewClientset(
		&networking.IngressList{Items: []networking.Ingress{
			ing,
		}},
	)
	ingLister := storeToIngressLister{}
	ingLister.Store, _ = cache.NewInformerWithOptions(
		cache.InformerOptions{
			ListerWatcher: cache.NewListWatchFromClient(
				fakeClient.NetworkingV1().RESTClient(),
				"ingresses",
				"nginx-ingress",
				fields.Everything(),
			),
			ObjectType:   &networking.Ingress{},
			ResyncPeriod: 2 * time.Second,
			Handler:      nil,
		},
	)

	err := ingLister.Store.Add(&ing)
	if err != nil {
		t.Errorf("Error adding Ingress to the ingress lister: %v", err)
	}

	nsi := make(map[string]*namespacedInformer)
	nsi[""] = &namespacedInformer{ingressLister: ingLister}

	l := slog.New(nic_glog.New(io.Discard, &nic_glog.Options{Level: levels.LevelInfo}))
	su := statusUpdater{
		client:              fakeClient,
		namespace:           "namespace",
		namespacedInformers: registryFrom(nsi),
		keyFunc:             cache.DeletionHandlingMetaNamespaceKeyFunc,
		logger:              l,
	}

	su.SaveStatusFromIngressLink("3.3.3.3")
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ := fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("3.3.3.3", *ring) {
		t.Errorf("expected: %v actual: %v", "3.3.3.3", ring.Status.LoadBalancer.Ingress)
	}

	su.SaveStatusFromExternalStatus("1.1.1.1")
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("1.1.1.1", *ring) {
		t.Errorf("expected: %v actual: %v", "1.1.1.1", ring.Status.LoadBalancer.Ingress)
	}

	su.ClearStatusFromIngressLink()
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("1.1.1.1", *ring) {
		t.Errorf("expected: %v actual: %v", "1.1.1.1", ring.Status.LoadBalancer.Ingress)
	}

	su.SaveStatusFromIngressLink("4.4.4.4")
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("1.1.1.1", *ring) {
		t.Errorf("expected: %v actual: %v", "1.1.1.1", ring.Status.LoadBalancer.Ingress)
	}

	su.SaveStatusFromExternalStatus("")
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("4.4.4.4", *ring) {
		t.Errorf("expected: %v actual: %v", "4.4.4.4", ring.Status.LoadBalancer.Ingress)
	}

	su.ClearStatusFromIngressLink()
	err = su.UpdateIngressStatus(ing)
	if err != nil {
		t.Errorf("error updating ing status: %v", err)
	}
	ring, _ = fakeClient.NetworkingV1().Ingresses(ing.Namespace).Get(context.TODO(), ing.Name, meta_v1.GetOptions{})
	if !checkStatus("", *ring) {
		t.Errorf("expected: %v actual: %v", "", ring.Status.LoadBalancer.Ingress)
	}
}

func checkStatus(expected string, actual networking.Ingress) bool {
	if len(actual.Status.LoadBalancer.Ingress) == 0 {
		return expected == ""
	}
	return expected == actual.Status.LoadBalancer.Ingress[0].IP
}

func TestGenerateExternalEndpointsFromStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		su                statusUpdater
		expectedEndpoints []conf_v1.ExternalEndpoint
	}{
		{
			su: statusUpdater{
				status: []networking.IngressLoadBalancerIngress{
					{
						IP: "8.8.8.8",
					},
				},
			},
			expectedEndpoints: []conf_v1.ExternalEndpoint{
				{IP: "8.8.8.8", Ports: ""},
			},
		},
		{
			su: statusUpdater{
				status: []networking.IngressLoadBalancerIngress{
					{
						Hostname: "my-loadbalancer.example.com",
					},
				},
			},
			expectedEndpoints: []conf_v1.ExternalEndpoint{
				{Hostname: "my-loadbalancer.example.com", Ports: ""},
			},
		},
	}
	for _, test := range tests {
		endpoints := test.su.generateExternalEndpointsFromStatus(test.su.status)

		if !reflect.DeepEqual(endpoints, test.expectedEndpoints) {
			t.Errorf("generateExternalEndpointsFromStatus(%v) returned %v but expected %v", test.su.status, endpoints, test.expectedEndpoints)
		}

	}
}

func TestHasVsStatusChanged(t *testing.T) {
	t.Parallel()
	state := "Valid"
	reason := "AddedOrUpdated"
	msg := "Configuration was added or updated"

	// Create a statusUpdater with some external endpoints
	su := &statusUpdater{
		externalEndpoints: []conf_v1.ExternalEndpoint{
			{
				IP:    "1.2.3.4",
				Ports: "80,443",
			},
		},
	}

	tests := []struct {
		expected bool
		vs       conf_v1.VirtualServer
		desc     string
	}{
		{
			expected: false,
			desc:     "no change in status or external endpoints",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   state,
					Reason:  reason,
					Message: msg,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different state",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   "Invalid",
					Reason:  reason,
					Message: msg,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different reason",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   state,
					Reason:  "DifferentReason",
					Message: msg,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different message",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   state,
					Reason:  reason,
					Message: "DifferentMessage",
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different external endpoints - different IP",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   state,
					Reason:  reason,
					Message: msg,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "5.6.7.8",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different external endpoints - different ports",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   state,
					Reason:  reason,
					Message: msg,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "8080,8443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "missing external endpoints in VS",
			vs: conf_v1.VirtualServer{
				Status: conf_v1.VirtualServerStatus{
					State:   state,
					Reason:  reason,
					Message: msg,
					// No ExternalEndpoints
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			changed := su.hasVsStatusChanged(&test.vs, state, reason, msg)

			if changed != test.expected {
				t.Errorf("hasVsStatusChanged(%v, %v, %v, %v) returned %v but expected %v for test: %s", test.vs, state, reason, msg, changed, test.expected, test.desc)
			}
		})
	}
}

func TestHasVsrStatusChanged(t *testing.T) {
	t.Parallel()
	referencedBy := "namespace/name"
	state := "Valid"
	reason := "AddedOrUpdated"
	msg := "Configuration was added or updated"

	// Create a statusUpdater with some external endpoints
	su := &statusUpdater{
		externalEndpoints: []conf_v1.ExternalEndpoint{
			{
				IP:    "1.2.3.4",
				Ports: "80,443",
			},
		},
	}

	tests := []struct {
		expected bool
		vsr      conf_v1.VirtualServerRoute
		desc     string
	}{
		{
			expected: false,
			desc:     "no change in status or external endpoints",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        state,
					Reason:       reason,
					Message:      msg,
					ReferencedBy: referencedBy,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different state",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        "Invalid",
					Reason:       reason,
					Message:      msg,
					ReferencedBy: referencedBy,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different reason",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        state,
					Reason:       "DifferentReason",
					Message:      msg,
					ReferencedBy: referencedBy,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different message",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        state,
					Reason:       reason,
					Message:      "DifferentMessage",
					ReferencedBy: referencedBy,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different referenced by",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        state,
					Reason:       reason,
					Message:      msg,
					ReferencedBy: "DifferentReferencedBy",
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "1.2.3.4",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "different external endpoints - different IP",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        state,
					Reason:       reason,
					Message:      msg,
					ReferencedBy: referencedBy,
					ExternalEndpoints: []conf_v1.ExternalEndpoint{
						{
							IP:    "5.6.7.8",
							Ports: "80,443",
						},
					},
				},
			},
		},
		{
			expected: true,
			desc:     "missing external endpoints in VSR",
			vsr: conf_v1.VirtualServerRoute{
				Status: conf_v1.VirtualServerRouteStatus{
					State:        state,
					Reason:       reason,
					Message:      msg,
					ReferencedBy: referencedBy,
					// No ExternalEndpoints
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		t.Run(test.desc, func(t *testing.T) {
			changed := su.hasVsrStatusChanged(&test.vsr, state, reason, msg, &referencedBy)

			if changed != test.expected {
				t.Errorf("hasVsrStatusChanged(%v, %v, %v, %v) returned %v but expected %v for test: %s", test.vsr, state, reason, msg, changed, test.expected, test.desc)
			}
		})
	}
}

// TestHasVsrStatusChangedReferencedByPointerSemantics distinguishes nil from an empty referencedBy value.
func TestHasVsrStatusChangedReferencedByPointerSemantics(t *testing.T) {
	t.Parallel()

	state := "Valid"
	reason := "AddedOrUpdated"
	msg := "Configuration was added or updated"

	su := &statusUpdater{}

	vsr := &conf_v1.VirtualServerRoute{
		Status: conf_v1.VirtualServerRouteStatus{
			State:        state,
			Reason:       reason,
			Message:      msg,
			ReferencedBy: "default/vs-a, default/vs-b",
		},
	}

	if changed := su.hasVsrStatusChanged(vsr, state, reason, msg, nil); changed {
		t.Errorf("hasVsrStatusChanged with nil referencedBy = true, want false (field must be ignored)")
	}

	empty := ""
	if changed := su.hasVsrStatusChanged(vsr, state, reason, msg, &empty); !changed {
		t.Errorf("hasVsrStatusChanged with &\"\" referencedBy against a non-empty stored value = false, want true (must detect the shrink-to-empty case)")
	}

	same := "default/vs-a, default/vs-b"
	if changed := su.hasVsrStatusChanged(vsr, state, reason, msg, &same); changed {
		t.Errorf("hasVsrStatusChanged with an unchanged referencedBy pointer = true, want false")
	}
}

func TestGetExternalServicePorts(t *testing.T) {
	t.Parallel()
	svc := v1.Service{
		Spec: v1.ServiceSpec{
			Ports: []v1.ServicePort{
				{
					Port: int32(80),
					TargetPort: intstr.IntOrString{
						Type:   intstr.Int,
						IntVal: 80,
					},
				},
				{
					Port: int32(443),
					TargetPort: intstr.IntOrString{
						Type:   intstr.Int,
						IntVal: 443,
					},
				},
			},
		},
	}

	expected := "[80,443]"
	ports := getExternalServicePorts(&svc)

	if ports != expected {
		t.Errorf("getExternalServicePorts(%v) returned %v but expected %v", svc, ports, expected)
	}
}

func TestIsRequiredPort(t *testing.T) {
	t.Parallel()
	tests := []struct {
		port     intstr.IntOrString
		expected bool
	}{
		{
			port: intstr.IntOrString{
				Type:   intstr.Int,
				IntVal: 999,
			},
			expected: false,
		},
		{
			port: intstr.IntOrString{
				Type:   intstr.Int,
				IntVal: 80,
			},
			expected: true,
		},
		{
			port: intstr.IntOrString{
				Type:   intstr.Int,
				IntVal: 443,
			},
			expected: true,
		},
		{
			port: intstr.IntOrString{
				Type:   intstr.String,
				StrVal: "name",
			},
			expected: false,
		},
		{
			port: intstr.IntOrString{
				Type:   intstr.String,
				StrVal: "http",
			},
			expected: true,
		},
		{
			port: intstr.IntOrString{
				Type:   intstr.String,
				StrVal: "https",
			},
			expected: true,
		},
	}

	for _, test := range tests {
		result := isRequiredPort(test.port)

		if result != test.expected {
			t.Errorf("isRequiredPort(%+v) returned %v but expected %v", test.port, result, test.expected)
		}
	}
}

func TestHasPolicyStatusChanged(t *testing.T) {
	t.Parallel()
	state := "Valid"
	reason := "AddedOrUpdated"
	msg := "Configuration was added or updated"

	tests := []struct {
		expected bool
		pol      conf_v1.Policy
	}{
		{
			expected: false,
			pol: conf_v1.Policy{
				Status: conf_v1.PolicyStatus{
					State:   state,
					Reason:  reason,
					Message: msg,
				},
			},
		},
		{
			expected: true,
			pol: conf_v1.Policy{
				Status: conf_v1.PolicyStatus{
					State:   "DifferentState",
					Reason:  reason,
					Message: msg,
				},
			},
		},
		{
			expected: true,
			pol: conf_v1.Policy{
				Status: conf_v1.PolicyStatus{
					State:   state,
					Reason:  "DifferentReason",
					Message: msg,
				},
			},
		},
		{
			expected: true,
			pol: conf_v1.Policy{
				Status: conf_v1.PolicyStatus{
					State:   state,
					Reason:  reason,
					Message: "DifferentMessage",
				},
			},
		},
	}

	for _, test := range tests {
		test := test // address gosec G601
		changed := hasPolicyStatusChanged(&test.pol, state, reason, msg)

		if changed != test.expected {
			t.Errorf("hasPolicyStatusChanged(%v, %v, %v, %v) returned %v but expected %v.", test.pol, state, reason, msg, changed, test.expected)
		}
	}
}

func TestFormatReferencedBy(t *testing.T) {
	t.Parallel()

	vs := func(ns, name string) *conf_v1.VirtualServer {
		return &conf_v1.VirtualServer{
			ObjectMeta: meta_v1.ObjectMeta{Namespace: ns, Name: name},
		}
	}

	tests := []struct {
		name     string
		input    []*conf_v1.VirtualServer
		expected string
	}{
		{
			name:     "nil slice",
			input:    nil,
			expected: "",
		},
		{
			name:     "empty slice",
			input:    []*conf_v1.VirtualServer{},
			expected: "",
		},
		{
			name:     "single VS",
			input:    []*conf_v1.VirtualServer{vs("default", "cafe")},
			expected: "default/cafe",
		},
		{
			name: "two VSes",
			input: []*conf_v1.VirtualServer{
				vs("default", "cafe"),
				vs("default", "cafe2"),
			},
			expected: "default/cafe, default/cafe2",
		},
		{
			name: "three VSes preserves input order",
			input: []*conf_v1.VirtualServer{
				vs("default", "cafe"),
				vs("default", "cafe2"),
				vs("default", "cafe3"),
			},
			expected: "default/cafe, default/cafe2, default/cafe3",
		},
		{
			name: "VSes across namespaces",
			input: []*conf_v1.VirtualServer{
				vs("ns-a", "cafe"),
				vs("ns-b", "cafe"),
			},
			expected: "ns-a/cafe, ns-b/cafe",
		},
		{
			name: "nil entries are skipped",
			input: []*conf_v1.VirtualServer{
				vs("default", "cafe"),
				nil,
				vs("default", "cafe2"),
			},
			expected: "default/cafe, default/cafe2",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := formatReferencedBy(tc.input)
			if got != tc.expected {
				t.Errorf("formatReferencedBy() = %q, want %q", got, tc.expected)
			}
		})
	}
}

func newAddressTestStatusUpdater(recorder record.EventRecorder, logOutput io.Writer) *statusUpdater {
	return &statusUpdater{
		namespace:           "nginx-ingress",
		externalServiceName: "nginx-ingress",
		recorder:            recorder,
		logger:              slog.New(nic_glog.New(logOutput, &nic_glog.Options{Level: levels.LevelInfo})),
	}
}

func newTestExternalService(externalIPs []string, loadBalancerIPs ...string) *v1.Service {
	svc := &v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Namespace: "nginx-ingress", Name: "nginx-ingress"},
		Spec: v1.ServiceSpec{
			Type:        v1.ServiceTypeLoadBalancer,
			ExternalIPs: externalIPs,
			Ports: []v1.ServicePort{
				{Port: 80, TargetPort: intstr.FromInt32(80)},
				{Port: 443, TargetPort: intstr.FromInt32(443)},
			},
		},
	}
	for _, ip := range loadBalancerIPs {
		svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, v1.LoadBalancerIngress{IP: ip})
	}
	return svc
}

// statusAddressList returns the IP or hostname of each status entry.
func statusAddressList(status []networking.IngressLoadBalancerIngress) []string {
	addresses := []string{}
	for _, s := range status {
		addresses = append(addresses, s.IP+s.Hostname)
	}
	return addresses
}

func assertStatusAddresses(t *testing.T, su *statusUpdater, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if diff := cmp.Diff(want, statusAddressList(su.status)); diff != "" {
		t.Errorf("status addresses mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(want, statusAddressList(endpointsAsStatus(su.externalEndpoints))); diff != "" {
		t.Errorf("external endpoint addresses mismatch (-want +got):\n%s", diff)
	}
}

func endpointsAsStatus(endpoints []conf_v1.ExternalEndpoint) []networking.IngressLoadBalancerIngress {
	var status []networking.IngressLoadBalancerIngress
	for _, e := range endpoints {
		status = append(status, networking.IngressLoadBalancerIngress{IP: e.IP, Hostname: e.Hostname})
	}
	return status
}

func TestParseExternalStatusAddress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		value         string
		wantAddresses []string
		wantSkipped   []string
	}{
		{
			name:          "single address",
			value:         "1.1.1.1",
			wantAddresses: []string{"1.1.1.1"},
		},
		{
			name:          "list with whitespace and empty entries",
			value:         " 1.1.1.1 ,, 2001:db8::1 ,lb.example.com,",
			wantAddresses: []string{"1.1.1.1", "2001:db8::1", "lb.example.com"},
		},
		{
			name:          "hostname is lowercased and loses a trailing dot",
			value:         "LB.Example.com.",
			wantAddresses: []string{"lb.example.com"},
		},
		{
			name:          "duplicates are dropped",
			value:         "1.1.1.1, lb.example.com, 1.1.1.1, LB.example.com",
			wantAddresses: []string{"1.1.1.1", "lb.example.com"},
		},
		{
			name:          "entries that are neither IP addresses nor DNS names are skipped",
			value:         "1.1.1.1, my_lb.example.com, lb.example.com:443, 010.0.0.1, https://lb.example.com",
			wantAddresses: []string{"1.1.1.1"},
			wantSkipped:   []string{"my_lb.example.com", "lb.example.com:443", "010.0.0.1", "https://lb.example.com"},
		},
		{
			name:  "whitespace only",
			value: "  ",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addresses, skipped := parseExternalStatusAddress(tc.value)
			if diff := cmp.Diff(tc.wantAddresses, addresses); diff != "" {
				t.Errorf("parseExternalStatusAddress(%q) addresses mismatch (-want +got):\n%s", tc.value, diff)
			}
			if diff := cmp.Diff(tc.wantSkipped, skipped); diff != "" {
				t.Errorf("parseExternalStatusAddress(%q) skipped mismatch (-want +got):\n%s", tc.value, diff)
			}
		})
	}
}

func TestExternalStatusAddressListIsReportedWithServicePorts(t *testing.T) {
	t.Parallel()
	wantStatus := []networking.IngressLoadBalancerIngress{{IP: "1.1.1.1"}, {Hostname: "lb.example.com"}, {IP: "2001:db8::1"}}
	wantEndpoints := []conf_v1.ExternalEndpoint{
		{IP: "1.1.1.1", Ports: "[80,443]"},
		{Hostname: "lb.example.com", Ports: "[80,443]"},
		{IP: "2001:db8::1", Ports: "[80,443]"},
	}
	// The ports must not depend on whether NIC processes the ConfigMap or the Service first.
	for _, configMapFirst := range []bool{true, false} {
		su := newAddressTestStatusUpdater(nil, io.Discard)
		if configMapFirst {
			su.SaveStatusFromExternalStatus("1.1.1.1, lb.example.com, 2001:db8::1")
			su.SaveStatusFromExternalService(newTestExternalService(nil, "2.2.2.2"))
		} else {
			su.SaveStatusFromExternalService(newTestExternalService(nil, "2.2.2.2"))
			su.SaveStatusFromExternalStatus("1.1.1.1, lb.example.com, 2001:db8::1")
		}
		if diff := cmp.Diff(wantStatus, su.status); diff != "" {
			t.Errorf("configMapFirst=%v: status mismatch (-want +got):\n%s", configMapFirst, diff)
		}
		if diff := cmp.Diff(wantEndpoints, su.externalEndpoints); diff != "" {
			t.Errorf("configMapFirst=%v: external endpoints mismatch (-want +got):\n%s", configMapFirst, diff)
		}
	}
}

func TestClearStatusFromExternalStatusFallsBack(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		setup  func(su *statusUpdater)
		wantIP []string
	}{
		{
			name:   "to the Service",
			setup:  func(su *statusUpdater) { su.SaveStatusFromExternalService(newTestExternalService(nil, "2.2.2.2")) },
			wantIP: []string{"2.2.2.2"},
		},
		{
			name:   "to the IngressLink",
			setup:  func(su *statusUpdater) { su.SaveStatusFromIngressLink("3.3.3.3") },
			wantIP: []string{"3.3.3.3"},
		},
		{
			name:  "to no address",
			setup: func(*statusUpdater) {},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			su := newAddressTestStatusUpdater(nil, io.Discard)
			tc.setup(su)
			su.SaveStatusFromExternalStatus("1.1.1.1")
			assertStatusAddresses(t, su, "1.1.1.1")

			su.ClearStatusFromExternalStatus()
			assertStatusAddresses(t, su, tc.wantIP...)
			if !su.statusInitialized {
				t.Error("statusInitialized = false, want true so that NIC removes the address it reported")
			}
		})
	}
}

func TestClearStatusFromExternalStatusWithoutKeyLeavesStatusUnset(t *testing.T) {
	t.Parallel()
	su := newAddressTestStatusUpdater(nil, io.Discard)

	su.ClearStatusFromExternalStatus()

	if su.statusInitialized {
		t.Error("statusInitialized = true, want false: NIC must not start writing Ingress status when no address source was ever set")
	}
}

func TestExternalStatusAddressKeepsEarlierBehavior(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		steps       func(su *statusUpdater)
		wantStatus  []networking.IngressLoadBalancerIngress
		wantSkipped []string
	}{
		{
			name:       "a single value that isn't an IP address or a DNS name is reported as is",
			steps:      func(su *statusUpdater) { su.SaveStatusFromExternalStatus("my_lb.example.com") },
			wantStatus: []networking.IngressLoadBalancerIngress{{Hostname: "my_lb.example.com"}},
		},
		{
			name: "a list with no valid entry falls back to the Service",
			steps: func(su *statusUpdater) {
				su.SaveStatusFromExternalService(newTestExternalService(nil, "2.2.2.2"))
				su.SaveStatusFromExternalStatus("my_lb.example.com, lb.example.com:443")
			},
			wantStatus:  []networking.IngressLoadBalancerIngress{{IP: "2.2.2.2"}},
			wantSkipped: []string{"my_lb.example.com", "lb.example.com:443"},
		},
		{
			name:       "an empty value with no other address reports one empty entry",
			steps:      func(su *statusUpdater) { su.SaveStatusFromExternalStatus("") },
			wantStatus: []networking.IngressLoadBalancerIngress{{}},
		},
		{
			name: "the empty entry goes when the Service changes",
			steps: func(su *statusUpdater) {
				su.SaveStatusFromExternalStatus("")
				su.SaveStatusFromExternalService(newTestExternalService(nil))
			},
			wantStatus: []networking.IngressLoadBalancerIngress{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			su := newAddressTestStatusUpdater(nil, io.Discard)
			tc.steps(su)
			if diff := cmp.Diff(tc.wantStatus, su.status); diff != "" {
				t.Errorf("status mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantSkipped, su.externalStatusAddressSkipped); diff != "" {
				t.Errorf("skipped entries mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSaveStatusFromExternalServiceWarnsAboutExternalIPsOnChange(t *testing.T) {
	t.Parallel()
	recorder := record.NewFakeRecorder(10)
	var logs bytes.Buffer
	su := newAddressTestStatusUpdater(recorder, &logs)
	externalName := &v1.Service{
		ObjectMeta: meta_v1.ObjectMeta{Namespace: "nginx-ingress", Name: "nginx-ingress"},
		Spec:       v1.ServiceSpec{Type: v1.ServiceTypeExternalName, ExternalName: "lb.example.com", ExternalIPs: []string{"6.6.6.6"}},
	}
	steps := []struct {
		svc        *v1.Service
		wantEvents int
	}{
		{svc: newTestExternalService([]string{"6.6.6.6"}, "5.5.5.5"), wantEvents: 1},
		{svc: newTestExternalService([]string{"6.6.6.6"}, "5.5.5.5"), wantEvents: 0},
		{svc: newTestExternalService([]string{"6.6.6.6", "7.7.7.7"}, "5.5.5.5"), wantEvents: 1},
		{svc: newTestExternalService(nil, "5.5.5.5"), wantEvents: 0},
		{svc: newTestExternalService([]string{"6.6.6.6"}), wantEvents: 1},
		{svc: nil, wantEvents: 0},
		{svc: externalName, wantEvents: 0},
	}
	for i, step := range steps {
		su.SaveStatusFromExternalService(step.svc)
		if events := drainRecorderEvents(recorder); len(events) != step.wantEvents {
			t.Errorf("step %d: got events %q, want %d", i, events, step.wantEvents)
		}
	}
	if got := strings.Count(logs.String(), "sets spec.externalIPs"); got != 3 {
		t.Errorf("got %d externalIPs warnings in the logs, want 3:\n%s", got, logs.String())
	}
}

func TestSaveStatusFromExternalServiceKeepsReportingExternalIPs(t *testing.T) {
	t.Parallel()
	recorder := record.NewFakeRecorder(10)
	su := newAddressTestStatusUpdater(recorder, io.Discard)

	su.SaveStatusFromExternalService(newTestExternalService([]string{"6.6.6.6"}, "5.5.5.5"))

	assertStatusAddresses(t, su, "5.5.5.5", "6.6.6.6")
	events := drainRecorderEvents(recorder)
	if len(events) != 1 || !strings.HasPrefix(events[0], "Warning Deprecated Service nginx-ingress/nginx-ingress sets spec.externalIPs (6.6.6.6)") {
		t.Errorf("got events %q, want one Deprecated warning for the Service", events)
	}
}

func TestStatusSourceIsLoggedOnChange(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	su := newAddressTestStatusUpdater(nil, &logs)
	svc := newTestExternalService(nil, "2.2.2.2")

	su.SaveStatusFromExternalService(svc)
	su.SaveStatusFromExternalService(svc)
	su.SaveStatusFromExternalStatus("1.1.1.1")
	su.SaveStatusFromExternalService(svc)
	su.SaveStatusFromExternalStatus("1.1.1.1")
	su.ClearStatusFromExternalStatus()

	want := []string{
		"Reporting 2.2.2.2 from Service nginx-ingress/nginx-ingress in resource status",
		"Reporting 1.1.1.1 from the external-status-address ConfigMap key in resource status, instead of 2.2.2.2 from Service nginx-ingress/nginx-ingress",
		"Reporting 2.2.2.2 from Service nginx-ingress/nginx-ingress in resource status",
	}
	var got []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if _, msg, found := strings.Cut(line, "] "); found && strings.HasPrefix(msg, "Reporting ") {
			got = append(got, msg)
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("status source logs mismatch (-want +got):\n%s", diff)
	}
}

func TestSyncConfigMapUpdatesExternalStatusAddress(t *testing.T) {
	t.Parallel()
	lbc := newBatchTestLBC(t, newRecordingBatchManager())
	lbc.ctx = context.Background()
	recorder := record.NewFakeRecorder(100)
	lbc.recorder = recorder
	lbc.nginxConfigMapName = "nginx-ingress/nginx-config"
	lbc.configMapLister = storeToConfigMapLister{Store: cache.NewStore(cache.MetaNamespaceKeyFunc)}
	lbc.statusUpdater = newAddressTestStatusUpdater(recorder, io.Discard)
	lbc.statusUpdater.SaveStatusFromExternalService(newTestExternalService(nil, "2.2.2.2"))
	cm := &v1.ConfigMap{
		ObjectMeta: meta_v1.ObjectMeta{Namespace: "nginx-ingress", Name: "nginx-config"},
		Data:       map[string]string{"external-status-address": "1.1.1.1, my_lb.example.com"},
	}
	syncTask := task{Kind: configMap, Key: "nginx-ingress/nginx-config"}

	mustSyncConfigMap(t, lbc, syncTask, func(s cache.Store) error { return s.Add(cm) })
	assertStatusAddresses(t, lbc.statusUpdater, "1.1.1.1")
	assertEvents(t, drainRecorderEvents(recorder),
		"Warning InvalidValue ConfigMap nginx-ingress/nginx-config: invalid entries in 'external-status-address': my_lb.example.com, each entry must be an IP address or a DNS name, ignoring them",
		"Warning UpdatedWithError ConfigMap nginx-ingress/nginx-config updated with errors. Ignoring invalid values")

	withoutKey := cm.DeepCopy()
	delete(withoutKey.Data, "external-status-address")
	mustSyncConfigMap(t, lbc, syncTask, func(s cache.Store) error { return s.Update(withoutKey) })
	assertStatusAddresses(t, lbc.statusUpdater, "2.2.2.2")
	assertEvents(t, drainRecorderEvents(recorder), "Normal Updated ConfigMap nginx-ingress/nginx-config updated without error")

	mustSyncConfigMap(t, lbc, syncTask, func(s cache.Store) error { return s.Update(cm) })
	assertStatusAddresses(t, lbc.statusUpdater, "1.1.1.1")
	mustSyncConfigMap(t, lbc, syncTask, func(s cache.Store) error { return s.Delete(cm) })
	assertStatusAddresses(t, lbc.statusUpdater, "2.2.2.2")
}

func mustSyncConfigMap(t *testing.T, lbc *LoadBalancerController, syncTask task, change func(cache.Store) error) {
	t.Helper()
	if err := change(lbc.configMapLister.Store); err != nil {
		t.Fatalf("changing the ConfigMap store: %v", err)
	}
	lbc.syncConfigMap(syncTask)
}

func assertEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("events mismatch (-want +got):\n%s", diff)
	}
}
