package k8s

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"

	nl "github.com/nginx/kubernetes-ingress/internal/logger"
	"github.com/nginx/kubernetes-ingress/internal/nsregistry"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	k8s_nginx "github.com/nginx/kubernetes-ingress/pkg/client/clientset/versioned"
	api_v1 "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	typednetworking "k8s.io/client-go/kubernetes/typed/networking/v1"
	"k8s.io/client-go/tools/record"
	netutils "k8s.io/utils/net"

	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// statusUpdater reports Ingress, VirtualServer and VirtualServerRoute status information via the kubernetes
// API. For external information, it reports the addresses specified in the ConfigMap, or the IP or host of the
// Service exposing the Ingress Controller, or the IP of the BIG-IP system from the IngressLink.
type statusUpdater struct {
	client              kubernetes.Interface
	namespace           string
	externalServiceName string
	// externalStatusAddressSet is true while the ConfigMap has the external-status-address key, even with no valid address.
	externalStatusAddressSet     bool
	externalStatusAddresses      []string
	externalStatusAddressSkipped []string
	// externalStatusAddressSyncedLast is true when the latest address change came from the ConfigMap. See statusAddressSource.
	externalStatusAddressSyncedLast bool
	externalServiceAddresses        []string
	externalServicePorts            string
	warnedExternalIPs               []string
	bigIPAddress                    string
	bigIPPorts                      string
	externalEndpoints               []conf_v1.ExternalEndpoint
	status                          []networking.IngressLoadBalancerIngress
	statusInitialized               bool
	loggedStatusSource              string
	keyFunc                         func(obj interface{}) (string, error)
	namespacedInformers             *nsregistry.Registry[namespacedInformer]
	confClient                      k8s_nginx.Interface
	hasCorrectIngressClass          func(interface{}) bool
	recorder                        record.EventRecorder
	logger                          *slog.Logger
}

func (su *statusUpdater) UpdateExternalEndpointsForResources(resource []Resource) error {
	failed := false

	for _, r := range resource {
		err := su.UpdateExternalEndpointsForResource(r)
		if err != nil {
			failed = true
		}
	}

	if failed {
		return fmt.Errorf("not all Resources updated")
	}

	return nil
}

func (su *statusUpdater) UpdateExternalEndpointsForResource(r Resource) error {
	switch impl := r.(type) {
	case *IngressConfiguration:
		var ings []networking.Ingress
		ings = append(ings, *impl.Ingress)

		for _, fm := range impl.Minions {
			ings = append(ings, *fm.Ingress)
		}

		return su.BulkUpdateIngressStatus(ings)
	case *VirtualServerConfiguration:
		failed := false

		err := su.updateVirtualServerExternalEndpoints(impl.VirtualServer)
		if err != nil {
			failed = true
		}

		for _, vsr := range impl.VirtualServerRoutes {
			err := su.updateVirtualServerRouteExternalEndpoints(vsr)
			if err != nil {
				failed = true
			}
		}

		if failed {
			return fmt.Errorf("not all Resources updated")
		}
	}

	return nil
}

// ClearIngressStatus clears the Ingress status.
func (su *statusUpdater) ClearIngressStatus(ing networking.Ingress) error {
	return su.updateIngressWithStatus(ing, []networking.IngressLoadBalancerIngress{})
}

// UpdateIngressStatus updates the status on the selected Ingress.
func (su *statusUpdater) UpdateIngressStatus(ing networking.Ingress) error {
	if !su.statusInitialized {
		return nil
	}
	return su.updateIngressWithStatus(ing, su.status)
}

// updateIngressWithStatus sets the provided status on the selected Ingress.
func (su *statusUpdater) updateIngressWithStatus(ing networking.Ingress, status []networking.IngressLoadBalancerIngress) error {
	l := su.logger.With(logNamespaceKey, ing.Namespace, logKindKey, ingressKind, logNameKey, ing.Name)

	// Get an up-to-date Ingress from the Store
	key, err := su.keyFunc(&ing)
	if err != nil {
		nl.Infof(l, "error getting key for ing: %v", err)
		return err
	}

	ns, _, _ := cache.SplitMetaNamespaceKey(key)
	var ingCopy *networking.Ingress
	var exists bool
	watched := su.namespacedInformers.WithInformer(ns, func(nsi *namespacedInformer) {
		ingCopy, exists, err = nsi.ingressLister.GetByKeySafe(key)
	})
	if !watched {
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting ing from Store by key: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "ing doesn't exist in Store")
		return nil
	}

	// No need to update status
	if reflect.DeepEqual(ingCopy.Status.LoadBalancer.Ingress, status) {
		return nil
	}

	ingCopy.Status.LoadBalancer.Ingress = status
	clientIngress := su.client.NetworkingV1().Ingresses(ingCopy.Namespace)
	_, err = clientIngress.UpdateStatus(context.TODO(), ingCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting ingress status: %v", err)
		err = su.retryStatusUpdate(clientIngress, ingCopy)
		if err != nil {
			nl.Infof(l, "error retrying status update: %v", err)
			return err
		}
	}
	nl.Infof(l, "updated status for ing: %v %v", ing.Namespace, ing.Name)
	return nil
}

// BulkUpdateIngressStatus sets the status field on the selected Ingresses, specifically
// the External IP field.
func (su *statusUpdater) BulkUpdateIngressStatus(ings []networking.Ingress) error {
	if len(ings) < 1 {
		nl.Info(su.logger, "no ingresses to update")
		return nil
	}
	failed := false
	for _, ing := range ings {
		err := su.updateIngressWithStatus(ing, su.status)
		if err != nil {
			failed = true
		}
	}
	if failed {
		return fmt.Errorf("not all Ingresses updated")
	}
	return nil
}

// retryStatusUpdate fetches a fresh copy of the Ingress from the k8s API, checks if it still needs to be
// updated, and then attempts to update. We often need to fetch fresh copies due to the
// k8s API using ResourceVersion to stop updates on stale items.
func (su *statusUpdater) retryStatusUpdate(clientIngress typednetworking.IngressInterface, ingCopy *networking.Ingress) error {
	l := su.logger.With(logNamespaceKey, ingCopy.Namespace, logKindKey, ingressKind, logNameKey, ingCopy.Name)
	apiIng, err := clientIngress.Get(context.TODO(), ingCopy.Name, metav1.GetOptions{})
	if err != nil {
		nl.Infof(l, "error getting ingress resource: %v", err)
		return err
	}
	if !reflect.DeepEqual(ingCopy.Status.LoadBalancer, apiIng.Status.LoadBalancer) {
		nl.Infof(l, "retrying update status for ingress: %v, %v", ingCopy.Namespace, ingCopy.Name)
		apiIng.Status.LoadBalancer = ingCopy.Status.LoadBalancer
		_, err := clientIngress.UpdateStatus(context.TODO(), apiIng, metav1.UpdateOptions{})
		if err != nil {
			nl.Infof(l, "update retry failed: %v", err)
		}
		return err
	}
	return nil
}

// saveStatus saves the string array of IPs or addresses that we will set as status
// on all the Ingresses that we manage.
func (su *statusUpdater) saveStatus(ips []string) {
	statusIngs := []networking.IngressLoadBalancerIngress{}
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			statusIngs = append(statusIngs, networking.IngressLoadBalancerIngress{Hostname: ip})
		} else {
			statusIngs = append(statusIngs, networking.IngressLoadBalancerIngress{IP: ip})
		}
	}
	su.status = statusIngs
	su.statusInitialized = true
}

var (
	intPorts    = [2]int32{80, 443}
	stringPorts = [2]string{"http", "https"}
)

func isRequiredPort(port intstr.IntOrString) bool {
	if port.Type == intstr.Int {
		for _, p := range intPorts {
			if p == port.IntVal {
				return true
			}
		}
	} else if port.Type == intstr.String {
		for _, p := range stringPorts {
			if p == port.StrVal {
				return true
			}
		}
	}

	return false
}

func getExternalServicePorts(svc *api_v1.Service) string {
	var ports []string
	if svc == nil {
		return ""
	}

	for _, port := range svc.Spec.Ports {
		if isRequiredPort(port.TargetPort) {
			ports = append(ports, strconv.Itoa(int(port.Port)))
		}
	}

	return fmt.Sprintf("[%v]", strings.Join(ports, ","))
}

func getExternalServiceAddress(svc *api_v1.Service) []string {
	addresses := []string{}
	if svc == nil {
		return addresses
	}

	if svc.Spec.Type == api_v1.ServiceTypeExternalName {
		addresses = append(addresses, svc.Spec.ExternalName)
		return addresses
	}

	for _, ip := range svc.Status.LoadBalancer.Ingress {
		if ip.IP == "" {
			addresses = append(addresses, ip.Hostname)
		} else {
			addresses = append(addresses, ip.IP)
		}
	}
	addresses = append(addresses, svc.Spec.ExternalIPs...)
	return addresses
}

// parseExternalStatusAddress parses the value of the external-status-address ConfigMap key, a comma-separated list
// of IP addresses and DNS names. It returns the addresses in order without duplicates, and the entries that are
// neither, which NIC skips.
func parseExternalStatusAddress(value string) (addresses []string, skipped []string) {
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		address, ok := parseStatusAddress(entry)
		if !ok {
			skipped = append(skipped, entry)
			continue
		}
		if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	return addresses, skipped
}

// parseStatusAddress returns the address to report for an entry of external-status-address, or false if the entry
// is neither an IP address nor a DNS name. It lowercases DNS names and strips a trailing dot, because the API server
// accepts only DNS-1123 subdomains in Ingress status, and rejects names that parse as IP addresses, like 010.0.0.1.
func parseStatusAddress(entry string) (string, bool) {
	if net.ParseIP(entry) != nil {
		return entry, true
	}
	hostname := strings.ToLower(strings.TrimSuffix(entry, "."))
	if len(validation.IsDNS1123Subdomain(hostname)) > 0 || netutils.ParseIPSloppy(hostname) != nil {
		return "", false
	}
	return hostname, true
}

const (
	statusSourceConfigMap   = "the external-status-address ConfigMap key"
	statusSourceIngressLink = "the IngressLink"
)

// statusAddressSource returns the addresses to report in resource status and where they come from. The
// external-status-address ConfigMap key takes precedence over the Service and the IngressLink, which can't both be
// set. It returns no addresses when no source has any.
func (su *statusUpdater) statusAddressSource() ([]string, string) {
	switch {
	case len(su.externalStatusAddresses) > 0:
		return su.externalStatusAddresses, statusSourceConfigMap
	case len(su.externalServiceAddresses) > 0:
		return su.externalServiceAddresses, fmt.Sprintf("Service %s/%s", su.namespace, su.externalServiceName)
	case su.bigIPAddress != "":
		return []string{su.bigIPAddress}, statusSourceIngressLink
	case su.externalStatusAddressSet && su.externalStatusAddressSyncedLast:
		// Earlier versions reported one empty entry when external-status-address had no address and no other source
		// had one, until the Service or IngressLink changed. Keep it, because tools such as Argo CD consider an
		// Ingress healthy only when its status has an entry.
		return []string{""}, statusSourceConfigMap
	default:
		return nil, ""
	}
}

// updateStatus recomputes the status and the external endpoints from the address sources, so that they don't
// depend on the order in which NIC processes the ConfigMap, the Service and the IngressLink.
// This method does not update resource status - statusUpdater.UpdateIngressStatus must be called separately.
func (su *statusUpdater) updateStatus() {
	addresses, source := su.statusAddressSource()
	su.saveStatus(addresses)
	su.externalEndpoints = su.generateExternalEndpointsFromStatus(su.status)
	su.logStatusSource(addresses, source)
}

// logStatusSource logs which addresses NIC reports and where they come from, when either changes.
func (su *statusUpdater) logStatusSource(addresses []string, source string) {
	var msg string
	switch {
	case source == "":
		msg = "No address to report in resource status"
	case len(addresses) == 1 && addresses[0] == "":
		msg = fmt.Sprintf("Reporting an empty address in resource status: %s has no valid address, and no other source has one", source)
	default:
		msg = fmt.Sprintf("Reporting %s from %s in resource status", strings.Join(addresses, ", "), source)
		if source == statusSourceConfigMap {
			if len(su.externalServiceAddresses) > 0 {
				msg += fmt.Sprintf(", instead of %s from Service %s/%s", strings.Join(su.externalServiceAddresses, ", "), su.namespace, su.externalServiceName)
			} else if su.bigIPAddress != "" {
				msg += fmt.Sprintf(", instead of %s from %s", su.bigIPAddress, statusSourceIngressLink)
			}
		}
	}
	if msg == su.loggedStatusSource {
		return
	}
	su.loggedStatusSource = msg
	nl.Info(su.logger, msg)
}

// SaveStatusFromExternalStatus saves the addresses from the external-status-address ConfigMap key.
// This method does not update ingress status - statusUpdater.UpdateIngressStatus must be called separately.
func (su *statusUpdater) SaveStatusFromExternalStatus(externalStatusAddress string) {
	addresses, skipped := parseExternalStatusAddress(externalStatusAddress)
	if len(addresses) == 0 && len(skipped) == 1 && !strings.Contains(externalStatusAddress, ",") {
		// Earlier versions reported a single value as is, and VirtualServer status accepts any value, so a value
		// that isn't an IP address or a DNS name can work for VirtualServers. Keep reporting it.
		nl.Warnf(su.logger, "external-status-address %q is not an IP address or a DNS name: NGINX Ingress Controller reports it as before, but the Kubernetes API rejects it in Ingress status", skipped[0])
		addresses, skipped = skipped, nil
	}
	su.externalStatusAddressSet = true
	su.externalStatusAddresses = addresses
	su.externalStatusAddressSkipped = skipped
	su.externalStatusAddressSyncedLast = true
	su.updateStatus()
}

// ClearStatusFromExternalStatus forgets the external-status-address addresses, so that status falls back to the
// Service or the IngressLink. Call it when the ConfigMap has no external-status-address key or was deleted.
// This method does not update ingress status - statusUpdater.UpdateIngressStatus must be called separately.
func (su *statusUpdater) ClearStatusFromExternalStatus() {
	if !su.externalStatusAddressSet {
		return
	}
	su.externalStatusAddressSet = false
	su.externalStatusAddresses = nil
	su.externalStatusAddressSkipped = nil
	su.externalStatusAddressSyncedLast = false
	su.updateStatus()
}

// ClearStatusFromExternalService clears the saved status from the External Service
func (su *statusUpdater) ClearStatusFromExternalService() {
	su.SaveStatusFromExternalService(nil)
}

// SaveStatusFromExternalService saves the external IP or address from the service.
// This method does not update ingress status - UpdateIngressStatus must be called separately.
func (su *statusUpdater) SaveStatusFromExternalService(svc *api_v1.Service) {
	su.warnAboutExternalIPs(svc)
	su.externalServiceAddresses = getExternalServiceAddress(svc)
	su.externalServicePorts = getExternalServicePorts(svc)
	su.externalStatusAddressSyncedLast = false
	su.updateStatus()
}

// warnAboutExternalIPs logs a warning and records an event on the Service when it sets spec.externalIPs, which
// Kubernetes deprecated. It warns once for each change of the addresses, not on every sync.
func (su *statusUpdater) warnAboutExternalIPs(svc *api_v1.Service) {
	var ips []string
	if svc != nil && svc.Spec.Type != api_v1.ServiceTypeExternalName {
		ips = svc.Spec.ExternalIPs
	}
	if slices.Equal(ips, su.warnedExternalIPs) {
		return
	}
	su.warnedExternalIPs = slices.Clone(ips)
	if len(ips) == 0 {
		return
	}
	msg := fmt.Sprintf("Service %s/%s sets spec.externalIPs (%s). Kubernetes deprecated spec.externalIPs in 1.36, "+
		"and from Kubernetes 1.40 kube-proxy stops routing traffic sent to these addresses by default. "+
		"Expose NGINX Ingress Controller through a LoadBalancer or NodePort Service, or host ports, instead, "+
		"and set the addresses clients use in the external-status-address ConfigMap key to report them in resource status",
		svc.Namespace, svc.Name, strings.Join(ips, ", "))
	nl.Warn(su.logger, msg)
	if su.recorder != nil {
		su.recorder.Event(svc, api_v1.EventTypeWarning, nl.EventReasonDeprecated, msg)
	}
}

// SaveStatusFromIngressLink saves the IP of the BIG-IP system from the IngressLink.
// This method does not update ingress status - UpdateIngressStatus must be called separately.
func (su *statusUpdater) SaveStatusFromIngressLink(ip string) {
	su.bigIPAddress = ip
	su.bigIPPorts = "[80,443]"
	su.externalStatusAddressSyncedLast = false
	su.updateStatus()
}

// ClearStatusFromIngressLink clears the saved status from the IngressLink.
// This method does not update ingress status - UpdateIngressStatus must be called separately.
func (su *statusUpdater) ClearStatusFromIngressLink() {
	su.bigIPAddress = ""
	su.bigIPPorts = ""
	su.externalStatusAddressSyncedLast = false
	su.updateStatus()
}

func (su *statusUpdater) retryUpdateTransportServerStatus(tsCopy *conf_v1.TransportServer) error {
	ts, err := su.confClient.K8sV1().TransportServers(tsCopy.Namespace).Get(context.TODO(), tsCopy.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}

	ts.Status = tsCopy.Status
	_, err = su.confClient.K8sV1().TransportServers(ts.Namespace).UpdateStatus(context.TODO(), ts, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}

func (su *statusUpdater) retryUpdateVirtualServerStatus(vsCopy *conf_v1.VirtualServer) error {
	vs, err := su.confClient.K8sV1().VirtualServers(vsCopy.Namespace).Get(context.TODO(), vsCopy.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}

	vs.Status = vsCopy.Status
	_, err = su.confClient.K8sV1().VirtualServers(vs.Namespace).UpdateStatus(context.TODO(), vs, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}

func (su *statusUpdater) retryUpdateVirtualServerRouteStatus(vsrCopy *conf_v1.VirtualServerRoute) error {
	vsr, err := su.confClient.K8sV1().VirtualServerRoutes(vsrCopy.Namespace).Get(context.TODO(), vsrCopy.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}

	vsr.Status = vsrCopy.Status
	_, err = su.confClient.K8sV1().VirtualServerRoutes(vsr.Namespace).UpdateStatus(context.TODO(), vsr, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}

// retryUpdateVirtualServerRouteReferencedBy avoids retryUpdateVirtualServerRouteStatus's whole-status overwrite by changing only referencedBy.
func (su *statusUpdater) retryUpdateVirtualServerRouteReferencedBy(namespace string, name string, referencedBy string) error {
	vsr, err := su.confClient.K8sV1().VirtualServerRoutes(namespace).Get(context.TODO(), name, metav1.GetOptions{})
	if err != nil {
		return err
	}

	if vsr.Status.ReferencedBy == referencedBy {
		return nil
	}

	vsr.Status.ReferencedBy = referencedBy
	_, err = su.confClient.K8sV1().VirtualServerRoutes(namespace).UpdateStatus(context.TODO(), vsr, metav1.UpdateOptions{})
	return err
}

func (su *statusUpdater) hasVsStatusChanged(vs *conf_v1.VirtualServer, state string, reason string, message string) bool {
	if vs.Status.State != state {
		return true
	}

	if vs.Status.Reason != reason {
		return true
	}

	if vs.Status.Message != message {
		return true
	}

	if !reflect.DeepEqual(vs.Status.ExternalEndpoints, su.externalEndpoints) {
		return true
	}

	return false
}

// UpdateTransportServerStatus updates the status of a TransportServer.
func (su *statusUpdater) UpdateTransportServerStatus(ts *conf_v1.TransportServer, state string, reason string, message string) error {
	var tsLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, ts.Namespace, logKindKey, transportServerKind, logNameKey, ts.Name)
	watched := su.namespacedInformers.WithInformer(ts.Namespace, func(nsi *namespacedInformer) {
		tsLatest, exists, err = nsi.transportServerLister.Get(ts)
	})
	if !watched {
		nl.Infof(l, "TransportServer doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting TransportServer from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "TransportServer doesn't exist in Store")
		return nil
	}

	if !hasTsStatusChanged(tsLatest.(*conf_v1.TransportServer), state, reason, message) {
		return nil
	}

	tsCopy := tsLatest.(*conf_v1.TransportServer).DeepCopy()
	tsCopy.Status.State = state
	tsCopy.Status.Reason = reason
	tsCopy.Status.Message = message

	_, err = su.confClient.K8sV1().TransportServers(tsCopy.Namespace).UpdateStatus(context.TODO(), tsCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting TransportServer %v/%v status, retrying: %v", tsCopy.Namespace, tsCopy.Name, err)
		return su.retryUpdateTransportServerStatus(tsCopy)
	}
	return err
}

func hasTsStatusChanged(ts *conf_v1.TransportServer, state string, reason string, message string) bool {
	if ts.Status.State != state {
		return true
	}
	if ts.Status.Reason != reason {
		return true
	}
	if ts.Status.Message != message {
		return true
	}
	return false
}

// UpdateVirtualServerStatus updates the status of a VirtualServer.
func (su *statusUpdater) UpdateVirtualServerStatus(vs *conf_v1.VirtualServer, state string, reason string, message string) error {
	// Get an up-to-date VirtualServer from the Store
	var vsLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, vs.Namespace, logKindKey, virtualServerKind, logNameKey, vs.Name)
	watched := su.namespacedInformers.WithInformer(vs.Namespace, func(nsi *namespacedInformer) {
		vsLatest, exists, err = nsi.virtualServerLister.Get(vs)
	})
	if !watched {
		nl.Infof(l, "VirtualServer doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting VirtualServer from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "VirtualServer doesn't exist in Store")
		return nil
	}

	vsCopy := vsLatest.(*conf_v1.VirtualServer).DeepCopy()

	if !su.hasVsStatusChanged(vsCopy, state, reason, message) {
		return nil
	}

	vsCopy.Status.State = state
	vsCopy.Status.Reason = reason
	vsCopy.Status.Message = message
	vsCopy.Status.ExternalEndpoints = su.externalEndpoints

	_, err = su.confClient.K8sV1().VirtualServers(vsCopy.Namespace).UpdateStatus(context.TODO(), vsCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting VirtualServer %v/%v status, retrying: %v", vsCopy.Namespace, vsCopy.Name, err)
		return su.retryUpdateVirtualServerStatus(vsCopy)
	}
	return err
}

// hasVsrStatusChanged ignores referencedBy when nil; a pointer to an empty string detects clearing it.
func (su *statusUpdater) hasVsrStatusChanged(vsr *conf_v1.VirtualServerRoute, state string, reason string, message string, referencedBy *string) bool {
	if vsr.Status.State != state {
		return true
	}

	if vsr.Status.Reason != reason {
		return true
	}

	if vsr.Status.Message != message {
		return true
	}

	if referencedBy != nil && vsr.Status.ReferencedBy != *referencedBy {
		return true
	}

	if !reflect.DeepEqual(vsr.Status.ExternalEndpoints, su.externalEndpoints) {
		return true
	}

	return false
}

// formatReferencedBy renders a comma-separated "namespace/name" list of the
// VirtualServers that currently reference a VirtualServerRoute. The order of
// the returned string matches the input slice order; callers are expected to
// pass an already-sorted slice.
func formatReferencedBy(referencedBy []*conf_v1.VirtualServer) string {
	names := make([]string, 0, len(referencedBy))
	for _, vs := range referencedBy {
		if vs != nil {
			names = append(names, fmt.Sprintf("%v/%v", vs.Namespace, vs.Name))
		}
	}
	return strings.Join(names, ", ")
}

// UpdateVirtualServerRouteStatusWithReferencedBy updates the status of a VirtualServerRoute, including the referencedBy field.
func (su *statusUpdater) UpdateVirtualServerRouteStatusWithReferencedBy(vsr *conf_v1.VirtualServerRoute, state string, reason string, message string, referencedBy []*conf_v1.VirtualServer) error {
	referencedByString := formatReferencedBy(referencedBy)

	// Get an up-to-date VirtualServerRoute from the Store
	var vsrLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, vsr.Namespace, logKindKey, virtualServerRouteKind, logNameKey, vsr.Name)
	watched := su.namespacedInformers.WithInformer(vsr.Namespace, func(nsi *namespacedInformer) {
		vsrLatest, exists, err = nsi.virtualServerRouteLister.Get(vsr)
	})
	if !watched {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting VirtualServerRoute from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}

	vsrCopy := vsrLatest.(*conf_v1.VirtualServerRoute).DeepCopy()

	if !su.hasVsrStatusChanged(vsrCopy, state, reason, message, &referencedByString) {
		return nil
	}

	vsrCopy.Status.State = state
	vsrCopy.Status.Reason = reason
	vsrCopy.Status.Message = message
	vsrCopy.Status.ReferencedBy = referencedByString
	vsrCopy.Status.ExternalEndpoints = su.externalEndpoints

	_, err = su.confClient.K8sV1().VirtualServerRoutes(vsrCopy.Namespace).UpdateStatus(context.TODO(), vsrCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Warnf(l, "error setting VirtualServerRoute %v/%v status, retrying: %v", vsrCopy.Namespace, vsrCopy.Name, err)
		return su.retryUpdateVirtualServerRouteStatus(vsrCopy)
	}
	return err
}

// UpdateVirtualServerRouteReferencedBy changes only referencedBy so a stale read cannot overwrite state, reason, or message.
func (su *statusUpdater) UpdateVirtualServerRouteReferencedBy(vsr *conf_v1.VirtualServerRoute, referencedBy []*conf_v1.VirtualServer) error {
	referencedByString := formatReferencedBy(referencedBy)

	var vsrLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, vsr.Namespace, logKindKey, virtualServerRouteKind, logNameKey, vsr.Name)
	watched := su.namespacedInformers.WithInformer(vsr.Namespace, func(nsi *namespacedInformer) {
		vsrLatest, exists, err = nsi.virtualServerRouteLister.Get(vsr)
	})
	if !watched {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting VirtualServerRoute from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}

	vsrCopy := vsrLatest.(*conf_v1.VirtualServerRoute).DeepCopy()

	if vsrCopy.Status.ReferencedBy == referencedByString {
		return nil
	}

	vsrCopy.Status.ReferencedBy = referencedByString

	_, err = su.confClient.K8sV1().VirtualServerRoutes(vsrCopy.Namespace).UpdateStatus(context.TODO(), vsrCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Warnf(l, "error setting VirtualServerRoute %v/%v referencedBy status, retrying: %v", vsrCopy.Namespace, vsrCopy.Name, err)
		return su.retryUpdateVirtualServerRouteReferencedBy(vsrCopy.Namespace, vsrCopy.Name, referencedByString)
	}
	return err
}

// UpdateVirtualServerRouteStatus updates the status of a VirtualServerRoute.
// This method does not clear or update the referencedBy field of the status.
// If you need to update the referencedBy field, use UpdateVirtualServerRouteStatusWithReferencedBy instead.
func (su *statusUpdater) UpdateVirtualServerRouteStatus(vsr *conf_v1.VirtualServerRoute, state string, reason string, message string) error {
	// Get an up-to-date VirtualServerRoute from the Store
	var vsrLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, vsr.Namespace, logKindKey, virtualServerRouteKind, logNameKey, vsr.Name)
	watched := su.namespacedInformers.WithInformer(vsr.Namespace, func(nsi *namespacedInformer) {
		vsrLatest, exists, err = nsi.virtualServerRouteLister.Get(vsr)
	})
	if !watched {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting VirtualServerRoute from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}

	vsrCopy := vsrLatest.(*conf_v1.VirtualServerRoute).DeepCopy()

	if !su.hasVsrStatusChanged(vsrCopy, state, reason, message, nil) {
		return nil
	}

	vsrCopy.Status.State = state
	vsrCopy.Status.Reason = reason
	vsrCopy.Status.Message = message
	vsrCopy.Status.ExternalEndpoints = su.externalEndpoints

	_, err = su.confClient.K8sV1().VirtualServerRoutes(vsrCopy.Namespace).UpdateStatus(context.TODO(), vsrCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting VirtualServerRoute %v/%v status, retrying: %v", vsrCopy.Namespace, vsrCopy.Name, err)
		return su.retryUpdateVirtualServerRouteStatus(vsrCopy)
	}
	return err
}

func (su *statusUpdater) updateVirtualServerExternalEndpoints(vs *conf_v1.VirtualServer) error {
	// Get a pristine VirtualServer from the Store
	var vsLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, vs.Namespace, logKindKey, virtualServerKind, logNameKey, vs.Name)
	watched := su.namespacedInformers.WithInformer(vs.Namespace, func(nsi *namespacedInformer) {
		vsLatest, exists, err = nsi.virtualServerLister.Get(vs)
	})
	if !watched {
		nl.Infof(l, "VirtualServer doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting VirtualServer from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "VirtualServer doesn't exist in Store")
		return nil
	}

	vsCopy := vsLatest.(*conf_v1.VirtualServer).DeepCopy()
	vsCopy.Status.ExternalEndpoints = su.externalEndpoints

	_, err = su.confClient.K8sV1().VirtualServers(vsCopy.Namespace).UpdateStatus(context.TODO(), vsCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting VirtualServer %v/%v status, retrying: %v", vsCopy.Namespace, vsCopy.Name, err)
		return su.retryUpdateVirtualServerStatus(vsCopy)
	}
	return err
}

func (su *statusUpdater) updateVirtualServerRouteExternalEndpoints(vsr *conf_v1.VirtualServerRoute) error {
	// Get an up-to-date VirtualServerRoute from the Store
	var vsrLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, vsr.Namespace, logKindKey, virtualServerRouteKind, logNameKey, vsr.Name)
	watched := su.namespacedInformers.WithInformer(vsr.Namespace, func(nsi *namespacedInformer) {
		vsrLatest, exists, err = nsi.virtualServerRouteLister.Get(vsr)
	})
	if !watched {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting VirtualServerRoute from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "VirtualServerRoute doesn't exist in Store")
		return nil
	}

	vsrCopy := vsrLatest.(*conf_v1.VirtualServerRoute).DeepCopy()
	vsrCopy.Status.ExternalEndpoints = su.externalEndpoints

	_, err = su.confClient.K8sV1().VirtualServerRoutes(vsrCopy.Namespace).UpdateStatus(context.TODO(), vsrCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting VirtualServerRoute %v/%v status, retrying: %v", vsrCopy.Namespace, vsrCopy.Name, err)
		return su.retryUpdateVirtualServerRouteStatus(vsrCopy)
	}
	return err
}

func (su *statusUpdater) generateExternalEndpointsFromStatus(status []networking.IngressLoadBalancerIngress) []conf_v1.ExternalEndpoint {
	var externalEndpoints []conf_v1.ExternalEndpoint
	for _, lb := range status {
		ports := su.externalServicePorts
		if su.bigIPPorts != "" {
			ports = su.bigIPPorts
		}

		endpoint := conf_v1.ExternalEndpoint{IP: lb.IP, Hostname: lb.Hostname, Ports: ports}
		externalEndpoints = append(externalEndpoints, endpoint)
	}

	return externalEndpoints
}

func hasPolicyStatusChanged(pol *conf_v1.Policy, state string, reason string, message string) bool {
	return pol.Status.State != state || pol.Status.Reason != reason || pol.Status.Message != message
}

// UpdatePolicyStatus updates the status of a Policy.
func (su *statusUpdater) UpdatePolicyStatus(pol *conf_v1.Policy, state string, reason string, message string) error {
	// Get an up-to-date Policy from the Store
	var polLatest interface{}
	var exists bool
	var err error

	l := su.logger.With(logNamespaceKey, pol.Namespace, logKindKey, policyKind, logNameKey, pol.Name)
	watched := su.namespacedInformers.WithInformer(pol.Namespace, func(nsi *namespacedInformer) {
		polLatest, exists, err = nsi.policyLister.Get(pol)
	})
	if !watched {
		nl.Infof(l, "Policy doesn't exist in Store")
		return nil
	}
	if err != nil {
		nl.Infof(l, "error getting policy from Store: %v", err)
		return err
	}
	if !exists {
		nl.Infof(l, "Policy doesn't exist in Store")
		return nil
	}

	if !su.hasCorrectIngressClass(polLatest) {
		nl.Infof(l, "ignoring policy with incorrect ingress class")
		return nil
	}

	polCopy := polLatest.(*conf_v1.Policy)

	if !hasPolicyStatusChanged(polCopy, state, reason, message) {
		return nil
	}

	polCopy.Status.State = state
	polCopy.Status.Reason = reason
	polCopy.Status.Message = message

	_, err = su.confClient.K8sV1().Policies(polCopy.Namespace).UpdateStatus(context.TODO(), polCopy, metav1.UpdateOptions{})
	if err != nil {
		nl.Infof(l, "error setting Policy %v/%v status, retrying: %v", polCopy.Namespace, polCopy.Name, err)
		return su.retryUpdatePolicyStatus(polCopy)
	}

	return nil
}

func (su *statusUpdater) retryUpdatePolicyStatus(polCopy *conf_v1.Policy) error {
	pol, err := su.confClient.K8sV1().Policies(polCopy.Namespace).Get(context.TODO(), polCopy.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}

	pol.Status = polCopy.Status
	_, err = su.confClient.K8sV1().Policies(pol.Namespace).UpdateStatus(context.TODO(), pol, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}
