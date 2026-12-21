/*
Copyright 2015 The Kubernetes Authors All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package k8s

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nginx/kubernetes-ingress/internal/k8s/appprotect"
	"github.com/nginx/kubernetes-ingress/internal/k8s/appprotectdos"
	"github.com/nginx/kubernetes-ingress/internal/nsregistry"
	"github.com/nginx/kubernetes-ingress/internal/telemetry"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/rest"

	k8spolicies "github.com/nginx/kubernetes-ingress/internal/k8s/policies"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/watchlist"

	cm_controller "github.com/nginx/kubernetes-ingress/internal/certmanager"
	"github.com/nginx/kubernetes-ingress/internal/configs"
	"github.com/nginx/kubernetes-ingress/internal/configs/wafbundle"
	ed_controller "github.com/nginx/kubernetes-ingress/internal/externaldns"
	"github.com/nginx/kubernetes-ingress/internal/metrics/collectors"

	api_v1 "k8s.io/api/core/v1"
	discovery_v1 "k8s.io/api/discovery/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	"github.com/nginx/kubernetes-ingress/pkg/apis/configuration/validation"
	k8s_nginx "github.com/nginx/kubernetes-ingress/pkg/client/clientset/versioned"
	k8s_nginx_informers "github.com/nginx/kubernetes-ingress/pkg/client/informers/externalversions"

	nl "github.com/nginx/kubernetes-ingress/internal/logger"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
)

const (
	ingressClassKey = "kubernetes.io/ingress.class"
	// IngressControllerName holds Ingress Controller name
	IngressControllerName = "nginx.org/ingress-controller"
	// EventReporterName holds the Event.ReportingController Name
	EventReporterName = "nginx-ingress-controller"

	typeKeyword     = "type"
	helmReleaseType = "helm.sh/release.v1"
	// splitClientAmountWhenWeightChangesDynamicReload mirrors the identically
	// named constant in internal/configs/virtualserver.go. Keep both in sync,
	// or computeVSWeightUpdates re-derives the wrong split_clients index.
	splitClientAmountWhenWeightChangesDynamicReload = 101

	logNamespaceKey = "resource_namespace"
	logKindKey      = "resource_kind"
	logNameKey      = "resource_name"
)

var (
	// IngressLinkGVR is the group version resource of the F5 CIS IngressLink that NIC watches.
	IngressLinkGVR = schema.GroupVersionResource{
		Group:    "cis.f5.com",
		Version:  "v1",
		Resource: "ingresslinks",
	}
	ingressLinkGVK = schema.GroupVersionKind{
		Group:   "cis.f5.com",
		Version: "v1",
		Kind:    "IngressLink",
	}
)

type podEndpoint struct {
	Address string
	PodName string
	// MeshPodOwner is used for NGINX Service Mesh metrics
	configs.MeshPodOwner
}

type specialSecrets struct {
	defaultServerSecret string
	wildcardTLSSecret   string
	licenseSecret       string
	clientAuthSecret    string
	trustedCertSecret   string
}

type specialSecretRole uint8

const (
	specialDefaultTLS specialSecretRole = iota
	specialWildcardTLS
	specialLicense
	specialMGMTClientAuth
	specialMGMTTrustedCA
)

type specialSecretReload uint8

const (
	specialReloadNone specialSecretReload = iota
	specialReloadNGINX
	specialReloadAllConfigs
)

type specialSecretUpdate struct {
	roles        []specialSecretRole
	tlsFileNames []string
	reload       specialSecretReload
}

type controllerMetadata struct {
	namespace string
	pod       *api_v1.Pod
	zone      string
	nodeName  string
}

// LoadBalancerController watches Kubernetes API and
// reconfigures NGINX via NginxController when needed

// Startup performance optimization
// During the initial queue drain (!isNginxReady), status API calls for each
// resource are deferred into pending slices instead of being made inline.
// This avoids O(N) serial API calls that would block readiness
// for minutes at scale. After NGINX
// is reloaded and the pod is marked ready, flushPendingStatusesAsync()
// dispatches all deferred updates in parallel (10 workers) in a background
// goroutine, so status metadata propagates without blocking traffic serving.

// pendingVSStatus captures deferred VirtualServer status update parameters.
type pendingVSStatus struct {
	vs      *conf_v1.VirtualServer
	state   string
	reason  string
	message string
}

// pendingVSRStatus captures deferred VirtualServerRoute status update parameters.
type pendingVSRStatus struct {
	vsr          *conf_v1.VirtualServerRoute
	state        string
	reason       string
	message      string
	referencedBy []*conf_v1.VirtualServer
}

// pendingTSStatus captures deferred TransportServer status update parameters.
type pendingTSStatus struct {
	ts      *conf_v1.TransportServer
	state   string
	reason  string
	message string
}

// pendingPolicyStatus captures deferred Policy status update parameters.
type pendingPolicyStatus struct {
	pol     *conf_v1.Policy
	state   string
	reason  string
	message string
}

type LoadBalancerController struct {
	client                        kubernetes.Interface
	confClient                    k8s_nginx.Interface
	dynClient                     dynamic.Interface
	restConfig                    *rest.Config
	cacheSyncs                    []cache.InformerSynced
	namespacedInformers           *nsregistry.Registry[namespacedInformer]
	configMapController           cache.Controller
	mgmtConfigMapController       cache.Controller
	globalConfigurationController cache.Controller
	ingressLinkInformer           cache.SharedIndexInformer
	configMapLister               storeToConfigMapLister
	mgmtConfigMapLister           storeToConfigMapLister
	globalConfigurationLister     cache.Store
	ingressLinkLister             cache.Store
	namespaceLabeledLister        cache.Store
	watchErrors                   *watchErrorTracker
	syncQueue                     *taskQueue
	ctx                           context.Context
	Logger                        *slog.Logger
	cancel                        context.CancelFunc
	configurator                  *configs.Configurator
	watchNginxConfigMaps          bool
	watchMGMTConfigMap            bool
	watchGlobalConfiguration      bool
	watchIngressLink              bool
	isNginxPlus                   bool
	appProtectEnabled             bool
	appProtectDosEnabled          bool
	recorder                      record.EventRecorder
	specialSecrets                specialSecrets
	ingressClass                  string
	statusUpdater                 *statusUpdater
	leaderElector                 *leaderelection.LeaderElector
	reportIngressStatus           bool
	isLeaderElectionEnabled       bool
	leaderElectionLockName        string
	resync                        time.Duration
	namespaceList                 []string
	secretNamespaceList           []string
	metadata                      controllerMetadata
	areCustomResourcesEnabled     bool
	enableOIDC                    bool
	topologyAwareRouting          bool
	metricsCollector              collectors.ControllerCollector
	globalConfigurationValidator  *validation.GlobalConfigurationValidator
	transportServerValidator      *validation.TransportServerValidator
	isNginxReady                  bool
	isPrometheusEnabled           bool
	isLatencyMetricsEnabled       bool
	configuration                 *Configuration
	secretStore                   secrets.SecretStore
	appProtectConfiguration       appprotect.Configuration
	dosConfiguration              *appprotectdos.Configuration
	configMap                     *api_v1.ConfigMap
	mgmtConfigMap                 *api_v1.ConfigMap
	certManagerController         *cm_controller.CmController
	externalDNSController         *ed_controller.ExtDNSController
	batchSyncEnabled              bool
	updateAllConfigsOnBatch       bool
	enableBatchReload             bool
	batchStart                    time.Time
	batchReloadWindow             time.Duration
	isIPV6Disabled                bool
	namespaceWatcherController    cache.Controller
	telemetryCollector            *telemetry.Collector
	telemetryChan                 chan struct{}
	weightChangesDynamicReload    bool
	nginxConfigMapName            string
	mgmtConfigMapName             string
	ShuttingDown                  bool
	endpointSliceWarnings         map[string]bool // see updateEndpointSliceWarningState

	// heldForConfigSafety is set at startup by the ready-flip block when the
	// config-safety readiness gate refuses to mark the pod Ready because every
	// resource was excluded (shared-input failure)
	heldForConfigSafety bool

	// WAF bundle polling.
	bundlePollerMgr             wafbundle.Manager
	bundleFetcher               wafbundle.Fetcher
	wafVersion                  string
	wafBundlePath               string
	plmStorageSecrets           map[string]struct{}
	plmCredentialsSecretFactory informers.SharedInformerFactory

	// plmEnabled is true when PLM (F5 WAF Policy Controller) S3 storage is
	// configured (-plm-storage-url set)
	plmEnabled bool

	// Startup status deferral: pending slices accumulate status updates
	// during the initial queue drain (!isNginxReady). They are snapshotted
	// and flushed asynchronously by flushPendingStatusesAsync() once the
	// pod is ready. See the startup block in syncQueue processing.
	pendingStatusIngresses []networking.Ingress
	pendingStatusVSes      []pendingVSStatus
	pendingStatusVSRs      []pendingVSRStatus
	pendingStatusTSes      []pendingTSStatus
	pendingStatusPolicies  []pendingPolicyStatus
}

var keyFunc = cache.DeletionHandlingMetaNamespaceKeyFunc

// NewLoadBalancerControllerInput holds the input needed to call NewLoadBalancerController.
type NewLoadBalancerControllerInput struct {
	KubeClient                   kubernetes.Interface
	ConfClient                   k8s_nginx.Interface
	DynClient                    dynamic.Interface
	RestConfig                   *rest.Config
	Recorder                     record.EventRecorder
	ResyncPeriod                 time.Duration
	LoggerContext                context.Context
	Namespace                    []string
	SecretNamespace              []string
	NginxConfigurator            *configs.Configurator
	DefaultServerSecret          string
	AppProtectEnabled            bool
	AppProtectDosEnabled         bool
	AppProtectVersion            string
	WAFBundlePath                string
	PLMStorageSpec               wafbundle.S3ConfigSpec
	IsNginxPlus                  bool
	IngressClass                 string
	ExternalServiceName          string
	IngressLink                  string
	ControllerNamespace          string
	Pod                          *api_v1.Pod
	ReportIngressStatus          bool
	IsLeaderElectionEnabled      bool
	LeaderElectionLockName       string
	WildcardTLSSecret            string
	ConfigMaps                   string
	MGMTConfigMap                string
	GlobalConfiguration          string
	AreCustomResourcesEnabled    bool
	EnableOIDC                   bool
	MetricsCollector             collectors.ControllerCollector
	GlobalConfigurationValidator *validation.GlobalConfigurationValidator
	TransportServerValidator     *validation.TransportServerValidator
	VirtualServerValidator       *validation.VirtualServerValidator
	IsPrometheusEnabled          bool
	IsLatencyMetricsEnabled      bool
	IsTLSPassthroughEnabled      bool
	TLSPassthroughPort           int
	SnippetsEnabled              bool
	AllowEmptyIngressHost        bool
	CertManagerEnabled           bool
	ExternalDNSEnabled           bool
	ExternalDNSGroupVersion      string
	IsIPV6Disabled               bool
	IsDirectiveAutoadjustEnabled bool
	WatchNamespaceLabel          string
	EnableTelemetryReporting     bool
	TelemetryReportingEndpoint   string
	BuildOS                      string
	NICVersion                   string
	DynamicWeightChangesReload   bool
	InstallationFlags            []string
	ShuttingDown                 bool
	// BatchReloadWindow bounds how long batch mode can defer a pending reload
	// under sustained EndpointSlice churn (see the batch-end block in sync()).
	// Zero disables the bound entirely, restoring the unbounded drain-to-zero
	// behavior (see https://github.com/nginx/kubernetes-ingress/issues/10397).
	BatchReloadWindow    time.Duration
	Zone                 string
	NodeName             string
	TopologyAwareRouting bool
}

// NewLoadBalancerController creates a controller
func NewLoadBalancerController(input NewLoadBalancerControllerInput) *LoadBalancerController {
	specialSecrets := specialSecrets{
		defaultServerSecret: input.DefaultServerSecret,
		wildcardTLSSecret:   input.WildcardTLSSecret,
	}
	if input.IsNginxPlus {
		specialSecrets.licenseSecret = namespacedSecretName(input.ControllerNamespace, input.NginxConfigurator.MgmtCfgParams.Secrets.License)
		specialSecrets.clientAuthSecret = namespacedSecretName(input.ControllerNamespace, input.NginxConfigurator.MgmtCfgParams.Secrets.ClientAuth)
		specialSecrets.trustedCertSecret = namespacedSecretName(input.ControllerNamespace, input.NginxConfigurator.MgmtCfgParams.Secrets.TrustedCert)
	}
	lbc := &LoadBalancerController{
		client:                       input.KubeClient,
		confClient:                   input.ConfClient,
		dynClient:                    input.DynClient,
		restConfig:                   input.RestConfig,
		recorder:                     input.Recorder,
		Logger:                       nl.LoggerFromContext(input.LoggerContext),
		watchErrors:                  newWatchErrorTracker(nl.LoggerFromContext(input.LoggerContext)),
		configurator:                 input.NginxConfigurator,
		specialSecrets:               specialSecrets,
		appProtectEnabled:            input.AppProtectEnabled,
		appProtectDosEnabled:         input.AppProtectDosEnabled,
		isNginxPlus:                  input.IsNginxPlus,
		ingressClass:                 input.IngressClass,
		reportIngressStatus:          input.ReportIngressStatus,
		isLeaderElectionEnabled:      input.IsLeaderElectionEnabled,
		leaderElectionLockName:       input.LeaderElectionLockName,
		resync:                       input.ResyncPeriod,
		namespaceList:                input.Namespace,
		secretNamespaceList:          input.SecretNamespace,
		metadata:                     controllerMetadata{namespace: input.ControllerNamespace, pod: input.Pod, zone: input.Zone, nodeName: input.NodeName},
		areCustomResourcesEnabled:    input.AreCustomResourcesEnabled,
		enableOIDC:                   input.EnableOIDC,
		topologyAwareRouting:         input.TopologyAwareRouting,
		metricsCollector:             input.MetricsCollector,
		globalConfigurationValidator: input.GlobalConfigurationValidator,
		transportServerValidator:     input.TransportServerValidator,
		isPrometheusEnabled:          input.IsPrometheusEnabled,
		isLatencyMetricsEnabled:      input.IsLatencyMetricsEnabled,
		isIPV6Disabled:               input.IsIPV6Disabled,
		weightChangesDynamicReload:   input.DynamicWeightChangesReload,
		nginxConfigMapName:           input.ConfigMaps,
		mgmtConfigMapName:            input.MGMTConfigMap,
		ShuttingDown:                 input.ShuttingDown,
		endpointSliceWarnings:        make(map[string]bool),
		wafVersion:                   input.AppProtectVersion,
		wafBundlePath:                input.WAFBundlePath,
		plmEnabled:                   input.PLMStorageSpec.Endpoint != "",
		plmStorageSecrets:            plmStorageSecretKeys(input.PLMStorageSpec),
		batchReloadWindow:            input.BatchReloadWindow,
	}

	if input.AppProtectEnabled && input.WAFBundlePath != "" {
		var fetcher wafbundle.Fetcher = wafbundle.NewHTTPFetcher()
		// When PLM is enabled, wrap the HTTP fetcher so that SourceTypePLM requests are
		// served from S3 (SeaweedFS) using cluster-wide credentials, while HTTPS/NIM/N1C
		// continue to use the HTTP fetcher. The wrapper satisfies the 2-arg Fetcher
		// interface by resolving the per-fetch S3Config from Kubernetes Secrets.
		if lbc.plmEnabled {
			fetcher = wafbundle.NewPLMAwareFetcher(
				fetcher,
				wafbundle.NewS3Fetcher(),
				&wafbundle.KubeClientSecretSource{Client: input.KubeClient},
				input.PLMStorageSpec,
			)
		}
		lbc.bundleFetcher = fetcher
		lbc.bundlePollerMgr = wafbundle.NewPollerManager(
			fetcher,
			input.WAFBundlePath,
			func(polKey string) {
				parts := strings.SplitN(polKey, "/", 2)
				if len(parts) == 2 {
					lbc.AddSyncQueue(&conf_v1.Policy{
						ObjectMeta: meta_v1.ObjectMeta{Namespace: parts[0], Name: parts[1]},
					})
					nl.Debugf(lbc.Logger, "Enqueued policy %s for re-sync due to bundle update", polKey)
				}
			},
			func(polKey string, fetchErr error) {
				lbc.handleBundleRefreshFailure(polKey, fetchErr)
			},
			nl.LoggerFromContext(input.LoggerContext),
		)
	}
	if lbc.plmEnabled {
		lbc.addPLMCredentialsSecretInformer(input.PLMStorageSpec.Credentials)
	}

	lbc.syncQueue = newTaskQueue(lbc.Logger, lbc.sync)

	isDynamicNs := input.WatchNamespaceLabel != ""

	if isDynamicNs {
		if err := lbc.addNamespaceHandler(createNamespaceHandlers(lbc), input.WatchNamespaceLabel); err != nil {
			nl.Fatalf(lbc.Logger, "Failed to add namespace handler: %v", err)
		}
	}

	if input.CertManagerEnabled {
		var cmErr error
		lbc.certManagerController, cmErr = cm_controller.NewCmController(cm_controller.BuildOpts(input.LoggerContext, lbc.restConfig, lbc.client, lbc.namespaceList, lbc.recorder, lbc.confClient, isDynamicNs))
		if cmErr != nil {
			nl.Fatalf(lbc.Logger, "Failed to create cert-manager controller: %v", cmErr)
		}
	}

	if input.ExternalDNSEnabled {
		var edErr error
		lbc.externalDNSController, edErr = ed_controller.NewController(ed_controller.BuildOpts(input.LoggerContext, lbc.namespaceList, lbc.recorder, lbc.confClient, input.ResyncPeriod, isDynamicNs, input.ExternalDNSGroupVersion))
		if edErr != nil {
			nl.Fatalf(lbc.Logger, "Failed to create external-dns controller: %v", edErr)
		}
	}

	nl.Debugf(lbc.Logger, "Nginx Ingress Controller has class: %v", input.IngressClass)

	lbc.namespacedInformers = nsregistry.New[namespacedInformer]()
	for _, ns := range lbc.namespaceList {
		if isDynamicNs && ns == "" {
			// no initial namespaces with watched label - skip creating informers for now
			break
		}
		if _, err := lbc.newNamespacedInformer(ns); err != nil {
			nl.Fatalf(lbc.Logger, "Failed to create namespaced informer for namespace %s: %v", ns, err)
		}
	}

	if lbc.areCustomResourcesEnabled {
		if input.GlobalConfiguration != "" {
			lbc.watchGlobalConfiguration = true
			ns, name, _ := ParseNamespaceName(input.GlobalConfiguration)
			lbc.addGlobalConfigurationHandler(createGlobalConfigurationHandlers(lbc), ns, name)
		}
	}

	if input.ConfigMaps != "" {
		nginxConfigMapsNS, nginxConfigMapsName, err := ParseNamespaceName(input.ConfigMaps)
		if err != nil {
			nl.Warn(lbc.Logger, err)
		} else {
			lbc.watchNginxConfigMaps = true
			lbc.addConfigMapHandler(createConfigMapHandlers(lbc, nginxConfigMapsName), nginxConfigMapsNS)
		}
	}

	if input.MGMTConfigMap != "" {
		mgmtConfigMapNS, mgmtConfigMapName, err := ParseNamespaceName(input.MGMTConfigMap)
		if err != nil {
			nl.Warn(lbc.Logger, err)
		} else {
			lbc.watchMGMTConfigMap = true
			lbc.addMGMTConfigMapHandler(createConfigMapHandlers(lbc, mgmtConfigMapName), mgmtConfigMapNS)
		}
	}

	if input.IngressLink != "" {
		lbc.watchIngressLink = true
		if err := lbc.addIngressLinkHandler(createIngressLinkHandlers(lbc), input.IngressLink); err != nil {
			nl.Fatalf(lbc.Logger, "Failed to add ingress link handler: %v", err)
		}
	}

	if input.IsLeaderElectionEnabled {
		lbc.addLeaderHandler(createLeaderHandler(lbc))
	}

	lbc.statusUpdater = &statusUpdater{
		client:                 input.KubeClient,
		namespace:              input.ControllerNamespace,
		externalServiceName:    input.ExternalServiceName,
		namespacedInformers:    lbc.namespacedInformers,
		keyFunc:                keyFunc,
		confClient:             input.ConfClient,
		hasCorrectIngressClass: lbc.HasCorrectIngressClass,
		logger:                 lbc.Logger,
	}

	lbc.configuration = NewConfiguration(
		lbc.HasCorrectIngressClass,
		input.IsNginxPlus,
		input.AppProtectEnabled,
		input.AppProtectDosEnabled,
		input.VirtualServerValidator,
		input.GlobalConfigurationValidator,
		input.TransportServerValidator,
		input.IsTLSPassthroughEnabled,
		input.SnippetsEnabled,
		input.CertManagerEnabled,
		input.IsIPV6Disabled,
		input.IsDirectiveAutoadjustEnabled,
		input.AllowEmptyIngressHost,
	)

	lbc.appProtectConfiguration = appprotect.NewConfiguration(lbc.Logger)
	lbc.dosConfiguration = appprotectdos.NewConfiguration(input.AppProtectDosEnabled)

	lbc.secretStore = secrets.NewLocalSecretStore(lbc.configurator, secrets.WithSecretResolver(lbc.getSecret))

	// NIC Telemetry Reporting
	if input.EnableTelemetryReporting {
		// Default endpoint
		exporterCfg := telemetry.ExporterCfg{
			Endpoint: "oss.edge.df.f5.com:443",
		}
		if input.TelemetryReportingEndpoint != "" {
			exporterCfg.Endpoint = input.TelemetryReportingEndpoint
		}

		exporter, err := telemetry.NewExporter(exporterCfg)
		if err != nil {
			nl.Fatalf(lbc.Logger, "failed to initialize telemetry exporter: %v", err)
		}
		collectorConfig := telemetry.CollectorConfig{
			Period:              24 * time.Hour,
			K8sClientReader:     input.KubeClient,
			Version:             input.NICVersion,
			AppProtectVersion:   input.AppProtectVersion,
			BuildOS:             input.BuildOS,
			InstallationFlags:   input.InstallationFlags,
			GlobalConfiguration: lbc.watchGlobalConfiguration,
			Configurator:        lbc.configurator,
			SecretStore:         lbc.secretStore,
			PodNSName: types.NamespacedName{
				Namespace: os.Getenv("POD_NAMESPACE"),
				Name:      os.Getenv("POD_NAME"),
			},
			Policies:               lbc.getAllPolicies,
			IsPlus:                 lbc.isNginxPlus,
			MainConfigMap:          lbc.configMap,
			MainConfigMapName:      lbc.nginxConfigMapName,
			MGMTConfigMap:          lbc.mgmtConfigMap,
			MGMTConfigMapName:      lbc.mgmtConfigMapName,
			CustomResourcesEnabled: lbc.areCustomResourcesEnabled,
		}
		collector, err := telemetry.NewCollector(
			collectorConfig,
			telemetry.WithExporter(exporter),
		)
		if err != nil {
			nl.Fatalf(lbc.Logger, "failed to initialize telemetry collector: %v", err)
		}
		lbc.telemetryCollector = collector
		lbc.telemetryChan = make(chan struct{})
	}

	return lbc
}

func plmStorageSecretKeys(spec wafbundle.S3ConfigSpec) map[string]struct{} {
	keys := make(map[string]struct{})
	for _, ref := range []types.NamespacedName{spec.Credentials, spec.CA, spec.ClientSSL} {
		if ref.Name != "" {
			keys[ref.Namespace+"/"+ref.Name] = struct{}{}
		}
	}
	return keys
}

func (lbc *LoadBalancerController) addPLMCredentialsSecretInformer(ref types.NamespacedName) {
	if ref.Name == "" {
		return
	}

	factory := informers.NewSharedInformerFactoryWithOptions(lbc.client, lbc.resync, informers.WithNamespace(ref.Namespace))
	informer := factory.Core().V1().Secrets().Informer()
	if _, err := informer.AddEventHandler(createPLMCredentialsSecretHandlers(lbc, ref.Namespace+"/"+ref.Name)); err != nil {
		nl.Fatalf(lbc.Logger, "Failed to add PLM credentials secret handler for namespace %s: %v", ref.Namespace, err)
	}
	lbc.plmCredentialsSecretFactory = factory
	lbc.cacheSyncs = append(lbc.cacheSyncs, informer.HasSynced)
}

type namespacedInformer struct {
	namespace                    string
	sharedInformerFactory        informers.SharedInformerFactory
	confSharedInformerFactory    k8s_nginx_informers.SharedInformerFactory
	secretInformerFactories      []informers.SharedInformerFactory
	dynInformerFactory           dynamicinformer.DynamicSharedInformerFactory
	ingressLister                storeToIngressLister
	svcLister                    cache.Store
	endpointSliceLister          storeToEndpointSliceLister
	podLister                    indexerToPodLister
	secretLister                 secretLister
	virtualServerLister          cache.Store
	virtualServerRouteLister     cache.Store
	appProtectPolicyLister       cache.Store
	appProtectLogConfLister      cache.Store
	appProtectDosPolicyLister    cache.Store
	appProtectDosLogConfLister   cache.Store
	appProtectDosProtectedLister cache.Store
	appProtectUserSigLister      cache.Store
	transportServerLister        cache.Store
	policyLister                 cache.Store
	policySecretIndexer          cache.Indexer
	isSecretsEnabledNamespace    bool
	areCustomResourcesEnabled    bool
	appProtectEnabled            bool
	appProtectDosEnabled         bool
	watchErrors                  *watchErrorTracker
	dynWatchStates               *observedDynamicClient
	stopCh                       chan struct{}
	stopOnce                     sync.Once
	cacheSyncs                   []cache.InformerSynced
}

func (lbc *LoadBalancerController) newNamespacedInformer(ns string) (*namespacedInformer, error) {
	nsi := &namespacedInformer{}
	nsi.stopCh = make(chan struct{})
	nsi.namespace = ns
	nsi.watchErrors = lbc.watchErrors
	nsi.sharedInformerFactory = informers.NewSharedInformerFactoryWithOptions(lbc.client, lbc.resync, informers.WithNamespace(nsi.namespace))

	// create handlers for resources we care about
	if err := nsi.addIngressHandler(createIngressHandlers(lbc)); err != nil {
		return nil, fmt.Errorf("failed to add ingress handler for namespace %s: %w", ns, err)
	}
	if err := nsi.addServiceHandler(createServiceHandlers(lbc)); err != nil {
		return nil, fmt.Errorf("failed to add service handler for namespace %s: %w", ns, err)
	}
	if err := nsi.addEndpointSliceHandler(createEndpointSliceHandlers(lbc)); err != nil {
		return nil, fmt.Errorf("failed to add endpoint slice handler for namespace %s: %w", ns, err)
	}
	if err := nsi.addPodHandler(); err != nil {
		return nil, fmt.Errorf("failed to add pod handler for namespace %s: %w", ns, err)
	}

	var secretStores storesToSecretLister
	for _, secretNs := range lbc.secretNamespacesFor(ns) {
		factory := informers.NewSharedInformerFactoryWithOptions(lbc.client, lbc.resync, informers.WithNamespace(secretNs))
		store, err := nsi.addSecretHandler(factory, secretNs, createSecretHandlers(lbc))
		if err != nil {
			return nil, fmt.Errorf("failed to add secret handler for namespace %s: %w", secretNs, err)
		}
		secretStores = append(secretStores, store)
	}
	if len(secretStores) > 0 {
		nsi.isSecretsEnabledNamespace = true
		nsi.secretLister = secretStores
	}

	if err := lbc.addCustomResourceHandlers(nsi); err != nil {
		return nil, err
	}

	if err := lbc.addAppProtectHandlers(nsi); err != nil {
		return nil, err
	}

	lbc.namespacedInformers.Set(ns, nsi)
	return nsi, nil
}

// secretNamespacesFor returns the namespaces whose Secrets the informer group for
// ns watches
func (lbc *LoadBalancerController) secretNamespacesFor(ns string) []string {
	switch {
	case slices.Contains(lbc.secretNamespaceList, ""), slices.Contains(lbc.secretNamespaceList, ns):
		return []string{ns}
	case ns == "":
		return slices.Compact(slices.Sorted(slices.Values(lbc.secretNamespaceList)))
	default:
		return nil
	}
}

func tweakSecretListOptions(options *meta_v1.ListOptions) {
	// Filter for helm release secrets.
	helmSecretSelector := fields.OneTermNotEqualSelector(typeKeyword, helmReleaseType)
	baseSelector, err := fields.ParseSelector(options.FieldSelector)

	if err != nil {
		options.FieldSelector = helmSecretSelector.String()
	} else {
		options.FieldSelector = fields.AndSelectors(baseSelector, helmSecretSelector).String()
	}
}

// addCustomResourceHandlers sets up informers and event handlers for custom resources (VirtualServer,
// VirtualServerRoute, TransportServer, Policy) when custom resources are enabled.
func (lbc *LoadBalancerController) addCustomResourceHandlers(nsi *namespacedInformer) error {
	if !lbc.areCustomResourcesEnabled {
		return nil
	}
	nsi.areCustomResourcesEnabled = true
	nsi.confSharedInformerFactory = k8s_nginx_informers.NewSharedInformerFactoryWithOptions(lbc.confClient, lbc.resync, k8s_nginx_informers.WithNamespace(nsi.namespace))

	if err := nsi.addVirtualServerHandler(createVirtualServerHandlers(lbc)); err != nil {
		return fmt.Errorf("failed to add virtual server handler for namespace %s: %w", nsi.namespace, err)
	}
	if err := nsi.addVirtualServerRouteHandler(createVirtualServerRouteHandlers(lbc)); err != nil {
		return fmt.Errorf("failed to add virtual server route handler for namespace %s: %w", nsi.namespace, err)
	}
	if err := nsi.addTransportServerHandler(createTransportServerHandlers(lbc)); err != nil {
		return fmt.Errorf("failed to add transport server handler for namespace %s: %w", nsi.namespace, err)
	}
	if err := nsi.addPolicyHandler(createPolicyHandlers(lbc)); err != nil {
		return fmt.Errorf("failed to add policy handler for namespace %s: %w", nsi.namespace, err)
	}
	return nil
}

// addAppProtectHandlers sets up informers and event handlers for App Protect and App Protect DoS
// when the respective features are enabled.
func (lbc *LoadBalancerController) addAppProtectHandlers(nsi *namespacedInformer) error {
	if !lbc.appProtectEnabled && !lbc.appProtectDosEnabled {
		return nil
	}
	dynClient := lbc.dynClient
	if nsi.watchErrors != nil {
		nsi.dynWatchStates = newObservedDynamicClient(lbc.dynClient)
		dynClient = nsi.dynWatchStates
	}
	nsi.dynInformerFactory = dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, 0, nsi.namespace, nil)
	if lbc.appProtectEnabled {
		nsi.appProtectEnabled = true
		if err := nsi.addAppProtectPolicyHandler(createAppProtectPolicyHandlers(lbc)); err != nil {
			return fmt.Errorf("failed to add app protect policy handler for namespace %s: %w", nsi.namespace, err)
		}
		if err := nsi.addAppProtectLogConfHandler(createAppProtectLogConfHandlers(lbc)); err != nil {
			return fmt.Errorf("failed to add app protect log conf handler for namespace %s: %w", nsi.namespace, err)
		}

		if !lbc.plmEnabled {
			if err := nsi.addAppProtectUserSigHandler(createAppProtectUserSigHandlers(lbc)); err != nil {
				return fmt.Errorf("failed to add app protect user sig handler for namespace %s: %w", nsi.namespace, err)
			}
		}
	}
	if lbc.appProtectDosEnabled {
		nsi.appProtectDosEnabled = true
		if err := nsi.addAppProtectDosPolicyHandler(createAppProtectDosPolicyHandlers(lbc)); err != nil {
			return fmt.Errorf("failed to add app protect dos policy handler for namespace %s: %w", nsi.namespace, err)
		}
		if err := nsi.addAppProtectDosLogConfHandler(createAppProtectDosLogConfHandlers(lbc)); err != nil {
			return fmt.Errorf("failed to add app protect dos log conf handler for namespace %s: %w", nsi.namespace, err)
		}
		if err := nsi.addAppProtectDosProtectedResourceHandler(createAppProtectDosProtectedResourceHandlers(lbc)); err != nil {
			return fmt.Errorf("failed to add app protect dos protected resource handler for namespace %s: %w", nsi.namespace, err)
		}
	}
	return nil
}

// AddSyncQueue enqueues the provided item on the sync queue
func (lbc *LoadBalancerController) AddSyncQueue(item interface{}) {
	lbc.syncQueue.Enqueue(item)
}

// addSecretHandler adds the handler for the Secrets that factory watches and
// returns the store that caches them.
func (nsi *namespacedInformer) addSecretHandler(factory informers.SharedInformerFactory, secretNs string, handlers cache.ResourceEventHandlerFuncs) (cache.Store, error) {
	state := &watchErrorState{}
	secret := &api_v1.Secret{}
	informer := factory.InformerFor(secret, func(client kubernetes.Interface, resync time.Duration) cache.SharedIndexInformer {
		return newObservedInformer(client.CoreV1().Secrets(secretNs), client, secret, resync, tweakSecretListOptions, state.reset)
	})
	if err := nsi.watchErrors.setWatchErrorHandler(informer, api_v1.Resource("secrets"), secretNs, state); err != nil {
		return nil, fmt.Errorf("failed to set watch error handler for Secrets in namespace %s: %w", secretNs, err)
	}
	if _, err := informer.AddEventHandler(handlers); err != nil {
		return nil, fmt.Errorf("failed to add Secret event handler: %w", err)
	}
	nsi.secretInformerFactories = append(nsi.secretInformerFactories, factory)
	nsi.cacheSyncs = append(nsi.cacheSyncs, informer.HasSynced)
	return informer.GetStore(), nil
}

// addIngressHandler adds the handler for ingresses to the controller
func (nsi *namespacedInformer) addIngressHandler(handlers cache.ResourceEventHandlerFuncs) error {
	informer, err := newCoreInformer(nsi, nsi.sharedInformerFactory, &networking.Ingress{}, networking.Resource("ingresses"), nil,
		func(c kubernetes.Interface, ns string) resourceListWatcher[*networking.IngressList] {
			return c.NetworkingV1().Ingresses(ns)
		})
	if err != nil {
		return err
	}
	if _, err := informer.AddEventHandler(handlers); err != nil {
		return fmt.Errorf("failed to add Ingress event handler: %w", err)
	}
	nsi.ingressLister = storeToIngressLister{Store: informer.GetStore()}

	nsi.cacheSyncs = append(nsi.cacheSyncs, informer.HasSynced)
	return nil
}

func (nsi *namespacedInformer) addPodHandler() error {
	informer, err := newCoreInformer(nsi, nsi.sharedInformerFactory, &api_v1.Pod{}, api_v1.Resource("pods"), nil,
		func(c kubernetes.Interface, ns string) resourceListWatcher[*api_v1.PodList] {
			return c.CoreV1().Pods(ns)
		})
	if err != nil {
		return err
	}
	nsi.podLister = indexerToPodLister{Indexer: informer.GetIndexer()}

	nsi.cacheSyncs = append(nsi.cacheSyncs, informer.HasSynced)
	return nil
}

// setWatchErrorHandler sets the controller's watch error handler on an informer
// of this namespace, so forbidden list and watch errors name the missing permission.
// It must be called before the informer starts.
func (nsi *namespacedInformer) setWatchErrorHandler(informer cache.SharedIndexInformer, resource schema.GroupResource, state *watchErrorState) error {
	if err := nsi.watchErrors.setWatchErrorHandler(informer, resource, nsi.namespace, state); err != nil {
		return fmt.Errorf("failed to set watch error handler for %s: %w", resource.String(), err)
	}
	return nil
}

func (nsi *namespacedInformer) addVirtualServerHandler(handlers cache.ResourceEventHandlerFuncs) error {
	informer, err := newConfInformer(nsi, &conf_v1.VirtualServer{}, conf_v1.Resource("virtualservers"),
		func(c k8s_nginx.Interface, ns string) resourceListWatcher[*conf_v1.VirtualServerList] {
			return c.K8sV1().VirtualServers(ns)
		})
	if err != nil {
		return err
	}
	if _, err := informer.AddEventHandler(handlers); err != nil {
		return fmt.Errorf("failed to add VirtualServer event handler: %w", err)
	}
	nsi.virtualServerLister = informer.GetStore()

	nsi.cacheSyncs = append(nsi.cacheSyncs, informer.HasSynced)
	return nil
}

func (nsi *namespacedInformer) addVirtualServerRouteHandler(handlers cache.ResourceEventHandlerFuncs) error {
	informer, err := newConfInformer(nsi, &conf_v1.VirtualServerRoute{}, conf_v1.Resource("virtualserverroutes"),
		func(c k8s_nginx.Interface, ns string) resourceListWatcher[*conf_v1.VirtualServerRouteList] {
			return c.K8sV1().VirtualServerRoutes(ns)
		})
	if err != nil {
		return err
	}
	if _, err := informer.AddEventHandler(handlers); err != nil {
		return fmt.Errorf("failed to add VirtualServerRoute event handler: %w", err)
	}
	nsi.virtualServerRouteLister = informer.GetStore()

	nsi.cacheSyncs = append(nsi.cacheSyncs, informer.HasSynced)
	return nil
}

// Run starts the loadbalancer controller
func (lbc *LoadBalancerController) Run() {
	lbc.ctx, lbc.cancel = context.WithCancel(context.Background())

	if lbc.namespaceWatcherController != nil {
		go lbc.namespaceWatcherController.Run(lbc.ctx.Done())
	}

	if lbc.certManagerController != nil {
		go lbc.certManagerController.Run(lbc.ctx.Done())
	}
	if lbc.externalDNSController != nil {
		go lbc.externalDNSController.Run(lbc.ctx.Done())
	}

	if lbc.leaderElector != nil {
		go lbc.leaderElector.Run(lbc.ctx)
	}

	if lbc.telemetryCollector != nil {
		go func(ctx context.Context) {
			select {
			case <-lbc.telemetryChan:
				lbc.telemetryCollector.Start(lbc.ctx)
			case <-ctx.Done():
				return
			}
		}(lbc.ctx)
	}

	lbc.namespacedInformers.ForEach(func(nif *namespacedInformer) {
		nif.start()
	})
	if lbc.plmCredentialsSecretFactory != nil {
		go lbc.plmCredentialsSecretFactory.Start(lbc.ctx.Done())
	}

	if lbc.watchNginxConfigMaps {
		go lbc.configMapController.Run(lbc.ctx.Done())
	}

	if lbc.watchMGMTConfigMap {
		go lbc.mgmtConfigMapController.Run(lbc.ctx.Done())
	}

	if lbc.watchGlobalConfiguration {
		go lbc.globalConfigurationController.Run(lbc.ctx.Done())
	}
	if lbc.watchIngressLink {
		go lbc.ingressLinkInformer.Run(lbc.ctx.Done())
	}

	totalCacheSyncs := lbc.cacheSyncs

	lbc.namespacedInformers.ForEach(func(nif *namespacedInformer) {
		totalCacheSyncs = append(totalCacheSyncs, nif.cacheSyncs...)
	})

	nl.Debugf(lbc.Logger, "Waiting for %d caches to sync", len(totalCacheSyncs))

	if !cache.WaitForCacheSync(lbc.ctx.Done(), totalCacheSyncs...) {
		return
	}

	lbc.preSyncSecrets()

	// Enable batch mode during startup: config writes skip per-file nginx -t validation.
	// All configs are validated with a single nginx -t in updateAllConfigs() → CompleteBatch()
	// after the queue drains. This reduces startup validation cost from O(N²) to O(N).
	lbc.configurator.EnableBatchMode()

	nl.Debugf(lbc.Logger, "Starting the queue with %d initial elements", lbc.syncQueue.Len())

	go lbc.syncQueue.Run(time.Second, lbc.ctx.Done())
	<-lbc.ctx.Done()
}

// Stop shutsdown the load balancer controller
func (lbc *LoadBalancerController) Stop() {
	lbc.cancel()
	if lbc.bundlePollerMgr != nil {
		lbc.bundlePollerMgr.StopAll()
	}
	// Wait for the sync queue worker to exit before sweeping, so no namespace
	// can be registered or unregistered once the sweep starts. The worker cannot
	// hang here: a namespace task waiting for a new group's caches also gives up
	// on lbc.ctx, which was canceled above. stop stays idempotent as a guard.
	lbc.syncQueue.Shutdown()
	lbc.namespacedInformers.ForEach(func(nif *namespacedInformer) {
		nif.stop()
	})
}

// runContext returns the context Run created, which Stop cancels first. It falls
// back to context.Background for a controller that was never Run, as in tests.
func (lbc *LoadBalancerController) runContext() context.Context {
	if lbc.ctx == nil {
		return context.Background()
	}
	return lbc.ctx
}

func (nsi *namespacedInformer) start() {
	go nsi.sharedInformerFactory.Start(nsi.stopCh)

	for _, factory := range nsi.secretInformerFactories {
		go factory.Start(nsi.stopCh)
	}

	if nsi.areCustomResourcesEnabled {
		go nsi.confSharedInformerFactory.Start(nsi.stopCh)
	}

	if nsi.appProtectEnabled || nsi.appProtectDosEnabled {
		go nsi.dynInformerFactory.Start(nsi.stopCh)
	}
}

// stop closes the group's stop channel. It is idempotent so that a group reached
// by both namespace removal and the shutdown sweep cannot panic on a second close.
func (nsi *namespacedInformer) stop() {
	nsi.stopOnce.Do(func() {
		close(nsi.stopCh)
	})
}

// getNamespacedInformer returns the informer group watching ns, or nil when ns
// is not watched. Callers must nil-check the result before dereferencing it.
func (lbc *LoadBalancerController) getNamespacedInformer(ns string) *namespacedInformer {
	return lbc.namespacedInformers.Get(ns)
}

// finds the number of currently active endpoints for the service pointing at the ingresscontroller and updates all configs that depend on that number
//
// This is reached from an endpointslice task via syncEndpointSlices's early-return branch
// for the controller's own Service — i.e. it can run inside an endpointslice-only batch,
// where sync() no longer forces a batch-end reload (see Configurator.deferReload's
// invariant doc). The AddOrUpdate* calls below must keep marking the batch dirty on
// their own error paths for that reason.
func (lbc *LoadBalancerController) updateNumberOfIngressControllerReplicas(controllerEndpointSlice discovery_v1.EndpointSlice) {
	previous := lbc.configurator.GetIngressControllerReplicas()
	current := countReadyEndpoints(controllerEndpointSlice)

	if current != previous {
		// number of active endpoints changed. Update configuration of all ingresses that depend on it
		lbc.configurator.SetIngressControllerReplicas(len(controllerEndpointSlice.Endpoints))

		// handle ingresses
		resources := lbc.configuration.FindIngressesWithRatelimitScaling(controllerEndpointSlice.Namespace)
		resourceExes := lbc.createExtendedResources(resources)
		for _, ingress := range resourceExes.IngressExes {
			_, err := lbc.configurator.AddOrUpdateIngress(ingress)
			if err != nil {
				nl.Errorf(lbc.Logger.With(logNamespaceKey, ingress.Ingress.Namespace, logKindKey, ingressKind, logNameKey, ingress.Ingress.Name), "Error updating ratelimit for Ingress %s/%s: %s", ingress.Ingress.Namespace, ingress.Ingress.Name, err)
			}
		}
		for _, ingress := range resourceExes.MergeableIngresses {
			_, err := lbc.configurator.AddOrUpdateMergeableIngress(ingress)
			if err != nil {
				nl.Errorf(lbc.Logger.With(logNamespaceKey, ingress.Master.Ingress.Namespace, logKindKey, ingressKind, logNameKey, ingress.Master.Ingress.Name), "Error updating ratelimit for Ingress %s/%s: %s", ingress.Master.Ingress.Namespace, ingress.Master.Ingress.Name, err)
			}
		}

		// handle resources that reference a scaled Policy
		if lbc.areCustomResourcesEnabled {
			// Skip Ingresses the loops above already regenerated, so each resource reloads once.
			regenerated := make(map[string]bool, len(resources))
			for _, r := range resources {
				regenerated[r.GetKeyWithKind()] = true
			}
			// Call the configurator directly, as reload_invariant_test.go requires.
			for _, r := range lbc.findResourcesUsingPolicyScaling() {
				if regenerated[r.GetKeyWithKind()] {
					continue
				}
				switch impl := r.(type) {
				case *VirtualServerConfiguration:
					vsEx := lbc.createVirtualServerEx(impl.VirtualServer, impl.VirtualServerRoutes, impl.VirtualServerRouteSelectors)
					warnings, err := lbc.configurator.AddOrUpdateVirtualServer(vsEx)
					lbc.updateVirtualServerStatusAndEvents(impl, warnings, err)
				case *IngressConfiguration:
					if impl.IsMaster {
						mergeableIng := lbc.createMergeableIngresses(impl)
						warnings, err := lbc.configurator.AddOrUpdateMergeableIngress(mergeableIng)
						lbc.updateMergeableIngressStatusAndEvents(mergeIngressPolicyWarnings(impl, mergeableIng.Master, mergeableIng.Minions), warnings, err)
					} else {
						ingEx := lbc.createIngressEx(impl.Ingress, impl.ValidHosts, nil)
						warnings, err := lbc.configurator.AddOrUpdateIngress(ingEx)
						lbc.updateRegularIngressStatusAndEvents(mergeIngressPolicyWarnings(impl, ingEx, nil), warnings, err)
					}
				}
			}
		}

	}
}

func (lbc *LoadBalancerController) findResourcesUsingPolicyScaling() []Resource {
	policies := lbc.getAllPolicies()
	resources := make([]Resource, 0, len(policies))
	for _, policy := range policies {
		rl, cl := policy.Spec.RateLimit, policy.Spec.ConnectionLimit
		if (rl != nil && rl.Scale) || (cl != nil && cl.Scale) {
			newresources := lbc.configuration.FindResourcesForPolicy(policy.Namespace, policy.Name)
			resources = append(resources, newresources...)
		}
	}
	return removeDuplicateResources(resources)
}

func (lbc *LoadBalancerController) virtualServerRequiresEndpointsUpdate(vsEx *configs.VirtualServerEx, svcNamespace, serviceName string) bool {
	for _, upstream := range vsEx.VirtualServer.Spec.Upstreams {
		ns, name := configs.ParseServiceReference(upstream.Service, vsEx.VirtualServer.Namespace)
		if ns == svcNamespace && name == serviceName && !upstream.UseClusterIP {
			return true
		}
	}

	for _, vsr := range slices.Concat(vsEx.VirtualServerRoutes, vsEx.ChallengeRoutes) {
		for _, upstream := range vsr.Spec.Upstreams {
			ns, name := configs.ParseServiceReference(upstream.Service, vsr.Namespace)
			if ns == svcNamespace && name == serviceName && !upstream.UseClusterIP {
				return true
			}
		}
	}

	// Check external auth services referenced by policies
	for _, p := range vsEx.Policies {
		if p.Spec.ExternalAuth != nil && p.Spec.ExternalAuth.AuthServiceName != "" {
			_, resolvedName := configs.ParseServiceReference(p.Spec.ExternalAuth.AuthServiceName, p.Namespace)
			if resolvedName == serviceName {
				return true
			}
		}
	}

	return false
}

func (lbc *LoadBalancerController) ingressRequiresEndpointsUpdate(ingressEx *configs.IngressEx, serviceName string) bool {
	hasUseClusterIPAnnotation := ingressEx.Ingress.Annotations[useClusterIPAnnotation] == "true"

	for _, rule := range ingressEx.Ingress.Spec.Rules {
		if http := rule.HTTP; http != nil {
			for _, path := range http.Paths {
				if path.Backend.Service != nil && path.Backend.Service.Name == serviceName {
					if !hasUseClusterIPAnnotation {
						return true
					}
				}
			}
		}
	}

	if http := ingressEx.Ingress.Spec.DefaultBackend; http != nil {
		if http.Service != nil && http.Service.Name == serviceName {
			if !hasUseClusterIPAnnotation {
				return true
			}
		}
	}

	// Check external auth services referenced by policies
	for _, p := range ingressEx.Policies {
		if p.Spec.ExternalAuth != nil && p.Spec.ExternalAuth.AuthServiceName != "" {
			_, resolvedName := configs.ParseServiceReference(p.Spec.ExternalAuth.AuthServiceName, ingressEx.Ingress.Namespace)
			if resolvedName == serviceName {
				return true
			}
		}
	}

	return false
}

func (lbc *LoadBalancerController) mergeableIngressRequiresEndpointsUpdate(mergeableIngresses *configs.MergeableIngresses, serviceName string) bool {
	masterIngress := mergeableIngresses.Master
	minions := mergeableIngresses.Minions

	for _, minion := range minions {
		if lbc.ingressRequiresEndpointsUpdate(minion, serviceName) {
			return true
		}
	}

	return lbc.ingressRequiresEndpointsUpdate(masterIngress, serviceName)
}

// countReadyEndpoints returns the number of ready endpoints in this endpointslice
func countReadyEndpoints(slice discovery_v1.EndpointSlice) int {
	count := 0
	for _, endpoint := range slice.Endpoints {
		if endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready {
			count = count + 1
		}
	}
	return count
}

func (lbc *LoadBalancerController) createExtendedResources(resources []Resource) configs.ExtendedResources {
	var result configs.ExtendedResources

	for _, r := range resources {
		switch impl := r.(type) {
		case *VirtualServerConfiguration:
			vs := impl.VirtualServer
			vsEx := lbc.createVirtualServerEx(vs, impl.VirtualServerRoutes, impl.VirtualServerRouteSelectors)
			result.VirtualServerExes = append(result.VirtualServerExes, vsEx)
		case *IngressConfiguration:

			if impl.IsMaster {
				mergeableIng := lbc.createMergeableIngresses(impl)
				result.MergeableIngresses = append(result.MergeableIngresses, mergeableIng)
			} else {
				ingEx := lbc.createIngressEx(impl.Ingress, impl.ValidHosts, nil)
				result.IngressExes = append(result.IngressExes, ingEx)
			}
		case *TransportServerConfiguration:
			tsEx := lbc.createTransportServerEx(impl.TransportServer, impl.ListenerPort, impl.IPv4, impl.IPv6)
			result.TransportServerExes = append(result.TransportServerExes, tsEx)
		}
	}

	return result
}

func (lbc *LoadBalancerController) updateAllConfigs() {
	ctx := nl.ContextWithLogger(context.Background(), lbc.Logger)
	cfgParams := configs.NewDefaultConfigParams(ctx, lbc.isNginxPlus)
	mgmtCfgParams := configs.NewDefaultMGMTConfigParams(ctx)
	var isNGINXConfigValid bool
	var mgmtConfigHasWarnings bool

	if lbc.configMap != nil {
		cfgParams, isNGINXConfigValid = configs.ParseConfigMap(ctx, lbc.configMap, lbc.isNginxPlus, lbc.appProtectEnabled, lbc.appProtectDosEnabled, lbc.configuration.isTLSPassthroughEnabled, lbc.configuration.isDirectiveAutoadjustEnabled, lbc.configuration.snippetsEnabled, lbc.recorder)
	}
	if lbc.mgmtConfigMap != nil && lbc.isNginxPlus {
		parsedMGMTParams, hasWarnings, err := configs.ParseMGMTConfigMap(ctx, lbc.mgmtConfigMap, lbc.recorder)
		mgmtConfigHasWarnings = hasWarnings
		if err != nil {
			nl.Errorf(lbc.Logger, "configmap %s/%s: %v", lbc.mgmtConfigMap.GetNamespace(), lbc.mgmtConfigMap.GetName(), err)
		} else {
			mgmtCfgParams = parsedMGMTParams
		}
	}

	lbc.configurator.CfgParams = cfgParams
	lbc.configurator.MgmtCfgParams = mgmtCfgParams
	cfgParams.ZoneSync.Domain = lbc.createCombinedDeploymentHeadlessServiceName()

	// update special secrets in mgmtConfigParams
	var preparedMGMTSecrets []*api_v1.Secret
	if lbc.isNginxPlus {
		preparedMGMTSecrets = lbc.syncMGMTSecrets(mgmtCfgParams)
	}

	resources := lbc.configuration.GetResources()
	nl.Debugf(lbc.Logger, "Updating %v resources", len(resources))
	resourceExes := lbc.createExtendedResources(resources)
	warnings, resourceErrors, updateErr := lbc.configurator.UpdateConfig(resourceExes)

	for _, secret := range preparedMGMTSecrets {
		if updateErr != nil {
			lbc.recorder.Eventf(
				lbc.metadata.pod,
				api_v1.EventTypeWarning,
				nl.EventReasonUpdatedWithError,
				"the special Secret %v was updated, but not applied: %v",
				generateSecretNSName(secret),
				updateErr,
			)
			continue
		}

		lbc.recordSpecialSecretUpdated(secret)
	}

	// Config safety self-healing: when the startup ready-flip branch below held
	// the pod Not Ready because every resource was excluded (shared-input
	// failure), a subsequent successful UpdateConfig must flip the
	// pod back to Ready.
	if lbc.heldForConfigSafety && len(resourceErrors) == 0 && updateErr == nil {
		lbc.heldForConfigSafety = false
		lbc.isNginxReady = true
		nl.Infof(lbc.Logger, "Config safety: shared input fixed; pod now Ready (recovered from startup exclusion)")
	}

	eventTitle := nl.EventReasonUpdated
	eventType := api_v1.EventTypeNormal
	eventWarningMessage := ""

	if updateErr != nil {
		eventTitle = nl.EventReasonUpdatedWithError
		eventType = api_v1.EventTypeWarning
		eventWarningMessage = fmt.Sprintf("but was not applied: %v", updateErr)
	}

	if len(warnings) > 0 && updateErr == nil {
		eventWarningMessage = "with warnings. Please check the logs"
	}

	if lbc.configMap != nil {
		if isNGINXConfigValid {
			if len(resourceErrors) > 0 {
				lbc.recorder.Eventf(lbc.configMap, api_v1.EventTypeWarning, nl.EventReasonUpdatedWithError,
					"ConfigMap %s/%s was updated but some resource configs failed validation", lbc.configMap.GetNamespace(), lbc.configMap.GetName())
			} else {
				lbc.recorder.Eventf(lbc.configMap, api_v1.EventTypeNormal, nl.EventReasonUpdated, "ConfigMap %s/%s updated without error", lbc.configMap.GetNamespace(), lbc.configMap.GetName())
			}
		} else {
			lbc.recorder.Eventf(lbc.configMap, api_v1.EventTypeWarning, nl.EventReasonUpdatedWithError, "ConfigMap %s/%s updated with errors. Ignoring invalid values", lbc.configMap.GetNamespace(), lbc.configMap.GetName())
		}
	}

	if lbc.mgmtConfigMap != nil {
		switch {
		case updateErr != nil:
			lbc.recorder.Eventf(lbc.mgmtConfigMap, api_v1.EventTypeWarning, nl.EventReasonUpdatedWithError, "MGMT ConfigMap %s/%s was updated but not applied: %v", lbc.mgmtConfigMap.GetNamespace(), lbc.mgmtConfigMap.GetName(), updateErr)

		case mgmtConfigHasWarnings:
			lbc.recorder.Eventf(lbc.mgmtConfigMap, api_v1.EventTypeWarning, nl.EventReasonUpdatedWithError, "MGMT ConfigMap %s/%s updated with errors. Ignoring invalid values", lbc.mgmtConfigMap.GetNamespace(), lbc.mgmtConfigMap.GetName())

		default:
			lbc.recorder.Eventf(lbc.mgmtConfigMap, api_v1.EventTypeNormal, nl.EventReasonUpdated, "MGMT ConfigMap %s/%s updated without error", lbc.mgmtConfigMap.GetNamespace(), lbc.mgmtConfigMap.GetName())
		}
	}

	gc := lbc.configuration.GetGlobalConfiguration()
	if gc != nil && lbc.configMap != nil {
		key := getResourceKey(&lbc.configMap.ObjectMeta)
		lbc.recorder.Eventf(gc, eventType, eventTitle, "GlobalConfiguration %s was updated %s", key, eventWarningMessage)
	}

	resourcesWithWarnings := mergeExtendedResourceWarnings(resources, resourceExes)
	if len(resourceErrors) > 0 {
		for _, r := range resourcesWithWarnings {
			key := r.GetKeyWithKind()
			resErr := updateErr
			if perResErr, ok := resourceErrors[key]; ok {
				resErr = perResErr
			}
			lbc.updateResourcesStatusAndEvents([]Resource{r}, warnings, resErr)
		}
	} else {
		lbc.updateResourcesStatusAndEvents(resourcesWithWarnings, warnings, updateErr)
	}
}

// preSyncSecrets adds Secret resources to the SecretStore.
// It must be called after the caches are synced but before the queue starts processing elements.
// If we don't add Secrets, there is a chance that during the IC start
// syncing an Ingress or other resource that references a Secret will happen before that Secret was synced.
// As a result, the IC will generate configuration for that resource assuming that the Secret is missing and
// it will report warnings. (See https://github.com/nginx/kubernetes-ingress/issues/1448 )
func (lbc *LoadBalancerController) preSyncSecrets() {
	// Only list under the registry read lock: AddOrUpdateSecret can write
	// secret files to disk, so it runs after ForEach returns.
	var objects []interface{}
	lbc.namespacedInformers.ForEach(func(ni *namespacedInformer) {
		if !ni.isSecretsEnabledNamespace {
			return
		}
		objects = append(objects, ni.secretLister.List()...)
	})
	nl.Debugf(lbc.Logger, "PreSync %d Secrets", len(objects))

	for _, obj := range objects {
		secret := obj.(*api_v1.Secret)

		nl.Debugf(lbc.Logger, "Adding Secret: %s/%s", secret.Namespace, secret.Name)
		lbc.secretStore.AddOrUpdateSecret(secret)
	}
	nl.Debugf(lbc.Logger, "PreSync complete: primed %d Secrets. Unreferenced Secrets will be evicted during the first sync cycle",
		len(objects))
}

func (lbc *LoadBalancerController) sync(task task) {
	if lbc.isNginxReady && lbc.syncQueue.Len() > 1 && !lbc.batchSyncEnabled {
		lbc.configurator.DisableReloads()
		lbc.batchSyncEnabled = true
		lbc.batchStart = time.Now()

		nl.Debugf(lbc.Logger, "Batch processing %v items", lbc.syncQueue.Len())
	}
	nl.Debugf(lbc.Logger, "Syncing %v", task.Key)
	if lbc.batchSyncEnabled && task.Kind != endpointslice {
		nl.Debug(lbc.Logger, "Task is not endpointslice - enabling batch reload")
		lbc.enableBatchReload = true
	}
	switch task.Kind {
	case ingress:
		lbc.syncIngress(task)
		lbc.updateIngressMetrics()
		lbc.updateTransportServerMetrics()
	case configMap:
		if lbc.batchSyncEnabled {
			lbc.updateAllConfigsOnBatch = true
		}
		lbc.syncConfigMap(task)
	case endpointslice:
		// Batch-end reload is no longer forced here for endpointslice tasks.
		// On NGINX Plus, UpdateEndpoints*/updatePlusEndpoints* apply the
		// change via the Plus API during the batch (see
		// Configurator.isPlusAPIEnabled) and only fall back to Reload() on
		// API failure or when a reload is already pending. On OSS, those
		// functions call Reload() when config changed or a reload is pending.
		// Either way, Configurator marks the batch dirty itself whenever that
		// matters: Reload() sets reloadDeferred when it no-ops, and the
		// per-resource helpers mark partial writes on failure. ReloadForBatchUpdates
		// honors reloadDeferred at batch end — so this path no longer needs
		// to infer "was a reload needed" from the task Kind or from
		// syncEndpointSlices's return value. See
		// https://github.com/nginx/kubernetes-ingress/issues/7778.
		lbc.syncEndpointSlices(task)
	case secret:
		lbc.syncSecret(task)
	case service:
		lbc.syncService(task)
	case namespace:
		lbc.syncNamespace(task)
	case virtualserver:
		lbc.syncVirtualServer(task)
		lbc.updateVirtualServerMetrics()
		lbc.updateTransportServerMetrics()
	case virtualServerRoute:
		lbc.syncVirtualServerRoute(task)
		lbc.updateVirtualServerMetrics()
	case globalConfiguration:
		lbc.syncGlobalConfiguration(task)
		lbc.updateTransportServerMetrics()
		lbc.updateVirtualServerMetrics()
	case transportserver:
		lbc.syncTransportServer(task)
		lbc.updateTransportServerMetrics()
	case policy:
		lbc.syncPolicy(task)
	case appProtectPolicy:
		lbc.syncAppProtectPolicy(task)
	case appProtectLogConf:
		lbc.syncAppProtectLogConf(task)
	case appProtectUserSig:
		lbc.syncAppProtectUserSig(task)
	case appProtectDosPolicy:
		lbc.syncAppProtectDosPolicy(task)
	case appProtectDosLogConf:
		lbc.syncAppProtectDosLogConf(task)
	case appProtectDosProtectedResource:
		lbc.syncDosProtectedResource(task)
	case ingressLink:
		lbc.syncIngressLink(task)
	}

	if lbc.isNginxPlus && lbc.isNginxReady {
		if task.Kind == configMap || task.Kind == service {
			err := lbc.syncZoneSyncHeadlessService(fmt.Sprintf("%s-hl", lbc.configurator.CfgParams.ZoneSync.Domain))
			if err != nil {
				nl.Errorf(lbc.Logger, "error syncing zone sync headless service: %v", err)
			}
		}
	}

	if !lbc.isNginxReady && lbc.syncQueue.Len() == 0 {
		// Startup sequence: the queue is fully drained and all resources are
		// in the in-memory model. We now perform the expensive one-time
		// operations that were deferred during the queue drain to avoid O(N²)
		// host rebuilds and per-resource status API calls.
		//
		// Step 1: CompleteStartup() performs a single rebuildHosts() that
		// computes the definitive host→resource mapping and detects host
		// conflicts, orphaned minions, and orphaned VSRs. processProblems()
		// sets status to Invalid/Warning for those problematic resources.
		_, problems := lbc.configuration.CompleteStartup()
		lbc.processProblems(problems)

		// Step 2: Generate all NGINX config files from the accumulated
		// in-memory state and perform a single NGINX reload.
		lbc.configurator.EnableReloads()
		lbc.updateAllConfigs()

		// Step 2b: Sync Prometheus gauges now that the configurator maps
		// (cnf.ingresses, cnf.virtualServers, cnf.transportServers) have been
		// populated by updateAllConfigs(). Without this, the gauges stay at 0
		// until the first post-startup watch event triggers a per-resource
		// metric update in syncIngress(), syncVirtualServer(), or syncTransportServer().
		lbc.updateIngressMetrics()
		if lbc.areCustomResourcesEnabled {
			lbc.updateVirtualServerMetrics()
			lbc.updateTransportServerMetrics()
		}

		// Step 3:  Mark pod ready BEFORE flushing status updates: The pod can
		// serve traffic as soon as NGINX is reloaded — status metadata
		// (Ingress IP, CR state) is not required for traffic serving.
		// This decouples readiness from status API calls, which can take
		// minutes at scale for leader pod
		//
		// Conditional readiness gate: If config safety batch validation
		// excluded ALL resources, do NOT mark the pod Ready — it serves zero
		// useful traffic. Marking it Ready would let K8s terminate working
		// replicas during a rolling update, causing a complete outage.
		// If only some resources were excluded (partial failure), mark Ready —
		// the pod genuinely serves the valid subset.
		// EffectiveBatchExclusionCount is used rather than len(exclusions) because
		// a single BatchExclusion can cover multiple resources when they share a
		// config file (e.g., all empty-host Ingresses share _default-server.conf).
		// len(exclusions) would under-count and let the pod become Ready when in
		// fact every empty-host Ingress is effectively broken.
		exclusions := lbc.configurator.GetBatchExclusions()
		effectiveCount := lbc.configurator.EffectiveBatchExclusionCount()
		totalResources := len(lbc.configuration.GetResources())

		// !isNginxReady covers block re-entry: if the self-heal branch in
		// updateAllConfigs() above just flipped the pod Ready, skip this WARN
		// and the heldForConfigSafety re-set so the log stays self-consistent.
		if !lbc.isNginxReady && effectiveCount > 0 && effectiveCount >= totalResources {
			lbc.heldForConfigSafety = true
			nl.Warnf(lbc.Logger, "Config safety: ALL %d resource(s) excluded at startup — pod NOT marked ready (shared-input failure suspected). "+
				"Fix the shared input (e.g., ConfigMap server-snippets) and the pod will become Ready automatically once the next successful reconcile applies a clean config.", effectiveCount)
		} else {
			lbc.isNginxReady = true
			nl.Debug(lbc.Logger, "NGINX is ready")
		}

		// Log any resources excluded by config safety batch validation.
		if len(exclusions) > 0 && (lbc.heldForConfigSafety || effectiveCount < totalResources) {
			var msgs []string
			for _, excl := range exclusions {
				msgs = append(msgs, fmt.Sprintf("  - %s (%s): %v", excl.ConfigPath, excl.ResourceName, excl.Error))
			}
			nl.Infof(lbc.Logger, "Config safety: startup batch excluded %d resource(s) across %d file(s) due to invalid configuration:\n%s",
				effectiveCount, len(exclusions), strings.Join(msgs, "\n"))
		}

		// Step 4: Flush deferred status updates in a background goroutine
		// using a parallel worker pool (10 concurrent API calls). Snapshot
		// the pending slices and nil the fields so the main goroutine can
		// safely append new statuses for resources arriving after startup.
		lbc.flushPendingStatusesAsync()
		lbc.refreshStaleVSRReferences()
	}

	// The batch also flushes once batchReloadWindow has elapsed since it
	// started, even if the queue hasn't drained. Without this, sustained
	// EndpointSlice churn (e.g. a rolling deployment) can keep
	// syncQueue.Len() > 0 indefinitely, deferring a real config change's
	// reload for as long as the churn lasts
	// (https://github.com/nginx/kubernetes-ingress/issues/10397).
	// A zero batchReloadWindow (-batch-reload-window=0) disables the bound
	// entirely, restoring the unbounded drain-to-zero behavior and
	// reintroducing the #10397 staleness risk under sustained churn.
	//
	// A window-triggered flush (queueDrained is false) deliberately does not
	// leave batch mode: it re-enables reloads just long enough to run the
	// pending reload, then immediately re-disables them and resets
	// batchStart, so the batch keeps coalescing further churn instead of
	// ending. Ending the batch here instead would mean the next sync has to
	// clear the batch-entry threshold (syncQueue.Len() > 1) from scratch —
	// which a sustained low-backlog churn pattern (e.g. steady single-digit
	// EndpointSlice events) may never do, collapsing back into a reload per
	// event. Only a genuine drain (queueDrained true) exits batch mode.
	queueDrained := lbc.syncQueue.Len() == 0
	batchWindowElapsed := lbc.batchReloadWindow > 0 && time.Since(lbc.batchStart) >= lbc.batchReloadWindow
	if lbc.batchSyncEnabled && (queueDrained || batchWindowElapsed) {
		lbc.configurator.EnableReloads()
		if lbc.updateAllConfigsOnBatch {
			lbc.updateAllConfigs()
		} else {
			if err := lbc.configurator.ReloadForBatchUpdates(lbc.enableBatchReload); err != nil {
				nl.Errorf(lbc.Logger, "error reloading for batch updates: %v", err)
			}
		}

		lbc.enableBatchReload = false
		lbc.updateAllConfigsOnBatch = false

		if queueDrained {
			lbc.batchSyncEnabled = false
			nl.Debug(lbc.Logger, "Batch sync completed - disabling batch reload")
		} else {
			lbc.configurator.DisableReloads()
			lbc.batchStart = time.Now()
			nl.Debug(lbc.Logger, "Batch reload window elapsed - flushed pending reload, continuing batch")
		}
	}
}

// removeNamespacedInformer unregisters key, then stops the group Remove
// returned. Remove waits for in-flight readers, so nothing is still reading it.
//
// Also purges key's Policy snapshots from Configuration.policies via
// DeletePoliciesForNamespace — the one point both namespace-teardown paths
// (unwatchNamespace's cleanup-then-remove, and syncNamespace's
// deleted-namespace branch, which calls this directly with no other cleanup)
// funnel through. See DeletePoliciesForNamespace for why iterating the
// Policy lister instead misses Policies whose delete task is still queued.
func (lbc *LoadBalancerController) removeNamespacedInformer(key string) {
	if nsi := lbc.namespacedInformers.Remove(key); nsi != nil {
		nsi.stop()
	}
	lbc.configuration.DeletePoliciesForNamespace(key)
}

// unwatchNamespace tears down a namespace that lost its watched label: cleanup
// runs first, while the group is still registered, and only then is the group
// unregistered and stopped.
//
// The order matters. cleanup fans out to dependent resources through
// getAllPolicies, which walks the registry, so this namespace's Policy CRs must
// still be visible; otherwise VirtualServers in other namespaces that reference
// a WAF Policy here are never regenerated and keep a stale configuration.
// Unregistering afterwards is what makes stopping safe, since Remove waits for
// in-flight readers.
func (lbc *LoadBalancerController) unwatchNamespace(key string, cleanup func(nsi *namespacedInformer)) {
	nsi := lbc.getNamespacedInformer(key)
	if nsi == nil {
		return
	}
	cleanup(nsi)
	lbc.removeNamespacedInformer(key)
}

func (lbc *LoadBalancerController) cleanupUnwatchedNamespacedResources(nsi *namespacedInformer) {
	// if a namespace is not deleted but the label is removed: we see an update event, so we will stop watching that namespace,
	// BUT we need to remove any configuration for resources deployed in that namespace and still maintained by us
	var delIngressList []string

	l := lbc.Logger.With(logNamespaceKey, nsi.namespace)
	il, err := nsi.ingressLister.List()
	if err != nil {
		nl.Warnf(l, "unable to list Ingress resources for recently unwatched namespace %s", nsi.namespace)
	} else {
		for _, ing := range il.Items {
			ing := ing // address gosec G601
			key := getResourceKey(&ing.ObjectMeta)
			delIngressList = append(delIngressList, key)
			lbc.configuration.DeleteIngress(key)
		}
		delIngErrs := lbc.configurator.BatchDeleteIngresses(delIngressList)
		if len(delIngErrs) > 0 {
			nl.Warnf(l, "Received error(s) deleting Ingress configurations from unwatched namespace: %v", delIngErrs)
		}
	}

	if nsi.areCustomResourcesEnabled {
		var delVsList []string
		for _, obj := range nsi.virtualServerLister.List() {
			vs := obj.(*conf_v1.VirtualServer)
			key := getResourceKey(&vs.ObjectMeta)
			delVsList = append(delVsList, key)
			lbc.configuration.DeleteVirtualServer(key)
		}
		delVsErrs := lbc.configurator.BatchDeleteVirtualServers(delVsList)
		if len(delVsErrs) > 0 {
			nl.Warnf(l, "Received error(s) deleting VirtualServer configurations from unwatched namespace: %v", delVsErrs)
		}

		var delTsList []string
		for _, obj := range nsi.transportServerLister.List() {
			ts := obj.(*conf_v1.TransportServer)
			key := getResourceKey(&ts.ObjectMeta)
			delTsList = append(delTsList, key)
			lbc.configuration.DeleteTransportServer(key)
		}
		var updatedTSExes []*configs.TransportServerEx
		delTsErrs := lbc.configurator.UpdateTransportServers(updatedTSExes, delTsList)
		if len(delTsErrs) > 0 {
			nl.Warnf(l, "Received error(s) deleting TransportServer configurations from unwatched namespace: %v", delVsErrs)
		}

		for _, obj := range nsi.virtualServerRouteLister.List() {
			vsr := obj.(*conf_v1.VirtualServerRoute)
			key := getResourceKey(&vsr.ObjectMeta)
			lbc.configuration.DeleteVirtualServerRoute(key)
		}

		// Policy snapshots are purged separately by removeNamespacedInformer
		// (via DeletePoliciesForNamespace), not here: iterating nsi.policyLister
		// misses a Policy whose delete task is still queued when the namespace
		// is unwatched, since the lister has already evicted it but
		// Configuration.policies has not yet been told. See
		// DeletePoliciesForNamespace for the full reasoning.
	}
	if nsi.appProtectEnabled {
		lbc.cleanupUnwatchedAppWafResources(nsi)
	}
	if nsi.appProtectDosEnabled {
		lbc.cleanupUnwatchedAppDosResources(nsi)
	}
	if nsi.isSecretsEnabledNamespace {
		lbc.cleanupUnwatchedSecrets(nsi)
	}
	nl.Debugf(l, "Finished cleaning up configuration for unwatched resources in namespace: %v", nsi.namespace)
}

// cleanupUnwatchedSecrets removes the Secrets of a namespace that is no longer
// watched. Only call it for an informer group that watches Secrets: a namespace
// left out of -watch-secret-namespace has no Secret lister.
func (lbc *LoadBalancerController) cleanupUnwatchedSecrets(nsi *namespacedInformer) {
	for _, obj := range nsi.secretLister.List() {
		sec := obj.(*api_v1.Secret)
		key := getResourceKey(&sec.ObjectMeta)
		resources := lbc.configuration.FindResourcesForSecret(sec.Namespace, sec.Name)
		sl := lbc.Logger.With(logNamespaceKey, sec.GetNamespace(), logKindKey, secretKind, logNameKey, sec.GetName())
		lbc.secretStore.DeleteSecret(key)

		nl.Debugf(sl, "Deleting Secret: %v\n", key)

		if len(resources) > 0 {
			lbc.handleRegularSecretDeletion(resources)
		}
		if lbc.isSpecialSecret(key) {
			nl.Warnf(sl, "A special TLS Secret %v was removed. Retaining the Secret.", key)
		}
	}
}

func (lbc *LoadBalancerController) syncVirtualServer(task task) {
	key := task.Key
	var obj interface{}
	var vsExists bool
	var err error

	ns, n, _ := cache.SplitMetaNamespaceKey(key)
	l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, virtualServerKind, logNameKey, n)
	nsi := lbc.getNamespacedInformer(ns)
	if nsi == nil {
		return
	}
	obj, vsExists, err = nsi.virtualServerLister.GetByKey(key)
	if err != nil {
		lbc.syncQueue.Requeue(task, err)
		return
	}

	var changes []ResourceChange
	var problems []ConfigurationProblem

	if !vsExists {
		nl.Debugf(l, "Deleting VirtualServer: %v\n", key)

		changes, problems = lbc.configuration.DeleteVirtualServer(key)
	} else {
		nl.Debugf(l, "Adding or Updating VirtualServer: %v\n", key)

		vs := obj.(*conf_v1.VirtualServer)

		// Must run before AddOrUpdateVirtualServer, which overwrites the
		// baseline this compares against.
		var weightUpdates []configs.WeightUpdate
		if lbc.weightChangesDynamicReload {
			if prevVs := lbc.configuration.GetVirtualServer(key); prevVs != nil {
				// prevVs was normalized by balanceUpstreamProxies before
				// AddOrUpdateVirtualServer stored it, but vs is the raw
				// informer object. With -enable-directive-autoadjust,
				// comparing them as-is would report every autoadjusted
				// upstream as a spec change and defeat the fast lane on
				// every single update, so cur is normalized the same way
				// before the comparison.
				curBalanced := vs.DeepCopy()
				lbc.configuration.balanceUpstreamProxies(curBalanced.Spec.Upstreams)
				if vsWeightOnlyEligible(prevVs, curBalanced) {
					weightUpdates = computeVSWeightUpdates(prevVs, curBalanced)
				}
			}
		}

		changes, problems = lbc.configuration.AddOrUpdateVirtualServer(vs)

		if len(weightUpdates) > 0 {
			// problems is the global rebuildHosts() output and can hold
			// unrelated orphan/conflict entries for other resources, so it
			// must not gate this halt. Only this VS's own change -- which
			// AddOrUpdateVirtualServer annotates with Error when validation
			// rejects it -- matters here. On rejection, tear down the
			// previously-served config so a bad update stops serving stale
			// traffic, matching the pre-fast-lane behavior of
			// haltIfVSConfigInvalid.
			//
			// processProblems is called once per branch that returns here,
			// instead of eagerly above, so a fall-through to the
			// processChanges/processProblems pair below never processes the
			// same problems slice twice.
			if vsSelfRejected(changes, vs) {
				lbc.processProblems(problems)
				lbc.processRejectedVSChanges(changes)
				return
			}
			if lbc.applyWeightOnlyVSChanges(key, changes, weightUpdates) {
				lbc.processProblems(problems)
				return
			}
		}
	}

	lbc.processChanges(changes)
	lbc.processProblems(problems)
}

// vsWeightOnlyEligible reports whether curVs's spec differs from prevVs's
// spec only in 2-way split weights, which is the precondition for applying
// the change in place via the keyval API instead of regenerating the config
// and reloading NGINX. prevVs is nil when Configuration has no baseline yet,
// which is never eligible.
//
// Unlike vsrWeightOnlyEligible this needs no label check: a VirtualServer's
// own labels take no part in resource selection.
func vsWeightOnlyEligible(prevVs, curVs *conf_v1.VirtualServer) bool {
	if prevVs == nil || curVs.Status.State == conf_v1.StateInvalid {
		return false
	}
	return isWeightOnlyVSDiff(prevVs, curVs)
}

// vsSelfRejected reports whether vs's own change was annotated with a
// validation error by AddOrUpdateVirtualServer. This must be checked instead
// of the problems slice returned alongside changes: that slice is the global
// rebuildHosts() output and can contain unrelated orphan/conflict problems
// for other resources, so a non-empty problems slice does not mean vs itself
// was rejected.
func vsSelfRejected(changes []ResourceChange, vs *conf_v1.VirtualServer) bool {
	kind := getResourceKeyWithKind(virtualServerKind, &vs.ObjectMeta)
	for _, c := range changes {
		if c.Error == "" || c.Resource == nil || c.Resource.GetKeyWithKind() != kind {
			continue
		}
		if _, ok := c.Resource.(*VirtualServerConfiguration); ok {
			return true
		}
	}
	return false
}

// processRejectedVSChanges handles the rebuildHosts() batch produced by a
// rejected VirtualServer update, with the same semantics the pre-fast-lane
// haltIfVSConfigInvalid had: a VirtualServer Delete is torn down and
// reported via processDelete (which duplicates none of the logic here), a
// VirtualServer AddOrUpdate or UpdateStatus only gets a status/event update,
// and any non-VirtualServer change is left untouched. Only an explicit Delete
// removes config; unknown operations do nothing.
//
// AddOrUpdate deliberately does not render here. That means a VirtualServer
// taking over the host just freed by the rejected one is left unserved until
// a later event resyncs it -- a pre-existing gap carried over verbatim from
// haltIfVSConfigInvalid. Rendering it would add a second reload to this
// path, which is a real behavior change out of scope for this refactor.
func (lbc *LoadBalancerController) processRejectedVSChanges(changes []ResourceChange) {
	lbc.refreshStaleVSRReferences()

	for _, c := range changes {
		impl, ok := c.Resource.(*VirtualServerConfiguration)
		if !ok {
			continue
		}
		switch c.Op {
		case AddOrUpdate:
			lbc.updateVirtualServerStatusAndEvents(impl, configs.Warnings{}, nil)
		case UpdateStatus:
			// Status only. This must never fall through to processDelete,
			// which would remove the NGINX config of an unrelated VirtualServer.
			lbc.processStatusUpdate(c)
		case Delete:
			lbc.processDelete(c)
		}
	}
}

func (lbc *LoadBalancerController) refreshStaleVSRReferences() {
	// Before ready, the startup flush writes referencedBy from the post-startup index.
	if !lbc.reportCustomResourceStatusEnabled() || !lbc.isNginxReady {
		return
	}

	for _, vsr := range lbc.configuration.GetVirtualServerRoutesWithChangedReferences() {
		vss := lbc.configuration.GetVirtualServersForVirtualServerRoute(vsr)
		if err := lbc.statusUpdater.UpdateVirtualServerRouteReferencedBy(vsr, vss); err != nil {
			l := lbc.Logger.With(logNamespaceKey, vsr.Namespace, logKindKey, virtualServerRouteKind, logNameKey, vsr.Name)
			nl.Errorf(l, "Error when refreshing referencedBy status for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
		}
	}
}

// applyWeightOnlyVSChanges pushes weightUpdates to NGINX via the keyval API
// and emits the usual status and events, skipping template regeneration and
// the reload.
//
// UpdateStatus changes only report status and events for other, unchanged
// resources and never touch NGINX, so they do not disqualify the fast lane.
// They are set aside before the shape check and processed once the weight
// update has been applied.
//
// It returns false, without side effects, unless the remaining changes are
// exactly a single AddOrUpdate of the VirtualServer identified by key. Any
// other shape -- a Delete, a cascade to another resource, or a rejected spec --
// means the caller must fall back to processChanges, which dispatches each
// operation explicitly and is correct for all of them.
func (lbc *LoadBalancerController) applyWeightOnlyVSChanges(key string, changes []ResourceChange, weightUpdates []configs.WeightUpdate) bool {
	var statusUpdates, others []ResourceChange
	for _, c := range changes {
		if c.Op == UpdateStatus {
			statusUpdates = append(statusUpdates, c)
			continue
		}
		others = append(others, c)
	}

	if len(others) != 1 || others[0].Op != AddOrUpdate {
		return false
	}

	impl, ok := others[0].Resource.(*VirtualServerConfiguration)
	if !ok || getResourceKey(&impl.VirtualServer.ObjectMeta) != key {
		return false
	}

	lbc.updateVirtualServerStatusAndEvents(impl, configs.Warnings{}, nil)
	for _, w := range weightUpdates {
		lbc.configurator.UpsertSplitClientsKeyVal(w.Zone, w.Key, w.Value)
	}

	for _, c := range statusUpdates {
		lbc.processStatusUpdate(c)
	}

	return true
}

func (lbc *LoadBalancerController) processProblems(problems []ConfigurationProblem) {
	nl.Debugf(lbc.Logger, "Processing %v problems", len(problems))

	for _, p := range problems {
		eventType := api_v1.EventTypeWarning
		lbc.recorder.Event(p.Object, eventType, p.Reason, p.Message)

		if lbc.reportCustomResourceStatusEnabled() {
			state := conf_v1.StateWarning
			if p.IsError {
				state = conf_v1.StateInvalid
			}

			// Problem resources (conflicts, orphans, validation failures) are never
			// deferred into the pending slices, even during startup. The number of
			// problem resources is bounded by misconfiguration (not total resources),
			// so the API calls here have negligible startup-time cost.
			// Deferring them would cause two bugs:
			//  1. Ingress problems need ClearIngressStatus (remove LB IP), but the
			//     pending slice only knows how to call UpdateIngressStatus (set LB IP).
			//  2. A resource queued first as Valid then as Invalid could be applied
			//     out-of-order by concurrent flush workers.
			switch obj := p.Object.(type) {
			case *networking.Ingress:
				err := lbc.statusUpdater.ClearIngressStatus(*obj)
				if err != nil {
					nl.Errorf(lbc.Logger.With(logNamespaceKey, obj.GetNamespace(), logKindKey, ingressKind, logNameKey, obj.GetName()), "Error when updating the status for Ingress %v/%v: %v", obj.Namespace, obj.Name, err)
				}
			case *conf_v1.VirtualServer:
				err := lbc.statusUpdater.UpdateVirtualServerStatus(obj, state, p.Reason, p.Message)
				if err != nil {
					nl.Errorf(lbc.Logger.With(logNamespaceKey, obj.GetNamespace(), logKindKey, virtualServerKind, logNameKey, obj.GetName()), "Error when updating the status for VirtualServer %v/%v: %v", obj.Namespace, obj.Name, err)
				}
			case *conf_v1.TransportServer:
				err := lbc.statusUpdater.UpdateTransportServerStatus(obj, state, p.Reason, p.Message)
				if err != nil {
					nl.Errorf(lbc.Logger.With(logNamespaceKey, obj.GetNamespace(), logKindKey, transportServerKind, logNameKey, obj.GetName()), "Error when updating the status for TransportServer %v/%v: %v", obj.Namespace, obj.Name, err)
				}
			case *conf_v1.VirtualServerRoute:
				vss := lbc.configuration.GetVirtualServersForVirtualServerRoute(obj)
				err := lbc.statusUpdater.UpdateVirtualServerRouteStatusWithReferencedBy(obj, state, p.Reason, p.Message, vss)
				if err != nil {
					nl.Errorf(lbc.Logger.With(logNamespaceKey, obj.GetNamespace(), logKindKey, virtualServerRouteKind, logNameKey, obj.GetName()), "Error when updating the status for VirtualServerRoute %v/%v: %v", obj.Namespace, obj.Name, err)
				}
			}
		}
	}
}

func (lbc *LoadBalancerController) processChanges(changes []ResourceChange) {
	nl.Debugf(lbc.Logger, "Processing %v changes", len(changes))

	lbc.refreshStaleVSRReferences()

	for _, c := range changes {
		switch c.Op {
		case AddOrUpdate:
			lbc.processAddOrUpdate(c)
		case Delete:
			lbc.processDelete(c)
		case UpdateStatus:
			lbc.processStatusUpdate(c)
		}
	}
}

// processStatusUpdate reports status and events for a change that does not
// need NGINX to be reconfigured. It never touches NGINX config.
//
// The warnings the configurator produced when the VirtualServer was last
// rendered (a missing Service or TLS secret, for example) still apply, so they
// are carried over instead of being reset to an empty set. Only the
// VirtualServer itself is reported: a status-only change does not alter any
// attached VirtualServerRoute, so no events are emitted for them.
func (lbc *LoadBalancerController) processStatusUpdate(c ResourceChange) {
	switch impl := c.Resource.(type) {
	case *VirtualServerConfiguration:
		lbc.updateVirtualServerOwnStatusAndEvents(impl, lbc.lastRenderedVirtualServerWarnings(impl), nil, true)
	}
}

// lastRenderedVirtualServerWarnings returns the configurator warnings recorded
// the last time the VirtualServer in vsConfig was rendered, re-keyed to the
// VirtualServer object vsConfig holds (the rendered copy may be an older object
// than the one in the change, so warnings are matched by namespace and name).
func (lbc *LoadBalancerController) lastRenderedVirtualServerWarnings(vsConfig *VirtualServerConfiguration) configs.Warnings {
	warnings := configs.Warnings{}
	if lbc.configurator == nil {
		return warnings
	}

	key := getResourceKey(&vsConfig.VirtualServer.ObjectMeta)
	for obj, messages := range lbc.configurator.GetVirtualServerWarnings(key) {
		if vs, ok := obj.(*conf_v1.VirtualServer); ok && getResourceKey(&vs.ObjectMeta) == key {
			warnings[vsConfig.VirtualServer] = append(warnings[vsConfig.VirtualServer], messages...)
		}
	}
	return warnings
}

func (lbc *LoadBalancerController) processAddOrUpdate(c ResourceChange) {
	switch impl := c.Resource.(type) {
	case *VirtualServerConfiguration:
		vsEx := lbc.createVirtualServerEx(impl.VirtualServer, impl.VirtualServerRoutes, impl.VirtualServerRouteSelectors)

		warnings, addOrUpdateErr := lbc.configurator.AddOrUpdateVirtualServer(vsEx)
		lbc.updateVirtualServerStatusAndEvents(impl, warnings, addOrUpdateErr)
	case *IngressConfiguration:
		if impl.IsMaster {
			mergeableIng := lbc.createMergeableIngresses(impl)

			warnings, addOrUpdateErr := lbc.configurator.AddOrUpdateMergeableIngress(mergeableIng)
			ingForEvent := mergeIngressPolicyWarnings(impl, mergeableIng.Master, mergeableIng.Minions)
			lbc.updateMergeableIngressStatusAndEvents(ingForEvent, warnings, addOrUpdateErr)
		} else {
			// for regular Ingress, validMinionPaths is nil
			ingEx := lbc.createIngressEx(impl.Ingress, impl.ValidHosts, nil)

			warnings, addOrUpdateErr := lbc.configurator.AddOrUpdateIngress(ingEx)
			ingForEvent := mergeIngressPolicyWarnings(impl, ingEx, nil)
			lbc.updateRegularIngressStatusAndEvents(ingForEvent, warnings, addOrUpdateErr)
		}
	case *TransportServerConfiguration:
		tsEx := lbc.createTransportServerEx(impl.TransportServer, impl.ListenerPort, impl.IPv4, impl.IPv6)
		warnings, addOrUpdateErr := lbc.configurator.AddOrUpdateTransportServer(tsEx)
		lbc.updateTransportServerStatusAndEvents(impl, warnings, addOrUpdateErr)
	}
}

func (lbc *LoadBalancerController) processDelete(c ResourceChange) {
	switch impl := c.Resource.(type) {
	case *VirtualServerConfiguration:
		key := getResourceKey(&impl.VirtualServer.ObjectMeta)
		ns, n, _ := cache.SplitMetaNamespaceKey(key)
		l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, virtualServerKind, logNameKey, n)

		deleteErr := lbc.configurator.DeleteVirtualServer(key, false)
		if deleteErr != nil {
			nl.Errorf(l, "Error when deleting configuration for VirtualServer %v: %v", key, deleteErr)
		}

		var vsExists bool
		var err error

		if nsi := lbc.getNamespacedInformer(ns); nsi != nil {
			_, vsExists, err = nsi.virtualServerLister.GetByKey(key)
			if err != nil {
				nl.Errorf(l, "Error when getting VirtualServer for %v: %v", key, err)
			}
		}

		if vsExists {
			lbc.UpdateVirtualServerStatusAndEventsOnDelete(impl, c.Error, deleteErr)
		}
	case *IngressConfiguration:
		key := getResourceKey(&impl.Ingress.ObjectMeta)
		ns, n, _ := cache.SplitMetaNamespaceKey(key)
		l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, ingressKind, logNameKey, n)

		nl.Debugf(l, "Deleting Ingress: %v\n", key)

		deleteErr := lbc.configurator.DeleteIngress(key, false)
		if deleteErr != nil {
			nl.Errorf(l, "Error when deleting configuration for Ingress %v: %v", key, deleteErr)
		}

		var ingExists bool
		var err error

		if nsi := lbc.getNamespacedInformer(ns); nsi != nil {
			_, ingExists, err = nsi.ingressLister.GetByKeySafe(key)
			if err != nil {
				nl.Errorf(l, "Error when getting Ingress for %v: %v", key, err)
			}
		}

		if ingExists {
			lbc.UpdateIngressStatusAndEventsOnDelete(impl, c.Error, deleteErr)
		}
	case *TransportServerConfiguration:
		key := getResourceKey(&impl.TransportServer.ObjectMeta)
		ns, n, _ := cache.SplitMetaNamespaceKey(key)
		l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, transportServerKind, logNameKey, n)

		deleteErr := lbc.configurator.DeleteTransportServer(key)

		if deleteErr != nil {
			nl.Errorf(l, "Error when deleting configuration for TransportServer %v: %v", key, deleteErr)
		}

		var tsExists bool
		var err error

		if nsi := lbc.getNamespacedInformer(ns); nsi != nil {
			_, tsExists, err = nsi.transportServerLister.GetByKey(key)
			if err != nil {
				nl.Errorf(l, "Error when getting TransportServer for %v: %v", key, err)
			}
		}
		if tsExists {
			lbc.updateTransportServerStatusAndEventsOnDelete(impl, c.Error, deleteErr)
		}
	}
}

// UpdateVirtualServerStatusAndEventsOnDelete updates the virtual server status and events
func (lbc *LoadBalancerController) UpdateVirtualServerStatusAndEventsOnDelete(vsConfig *VirtualServerConfiguration, changeError string, deleteErr error) {
	eventType := api_v1.EventTypeWarning
	eventTitle := nl.EventReasonRejected
	eventWarningMessage := ""
	state := ""

	// VirtualServer either became invalid or lost its host
	if changeError != "" {
		eventWarningMessage = fmt.Sprintf("with error: %s", changeError)
		state = conf_v1.StateInvalid
	} else if len(vsConfig.Warnings) > 0 {
		eventWarningMessage = fmt.Sprintf("with warning(s): %s", formatWarningMessages(vsConfig.Warnings))
		state = conf_v1.StateWarning
	}

	// we don't need to report anything if eventWarningMessage is empty
	// in that case, the resource was deleted because its class became incorrect
	// (some other Ingress Controller will handle it)
	if eventWarningMessage != "" {
		if deleteErr != nil {
			eventType = api_v1.EventTypeWarning
			eventTitle = nl.EventReasonRejectedWithError
			eventWarningMessage = fmt.Sprintf("%s; but was not applied: %v", eventWarningMessage, deleteErr)
			state = conf_v1.StateInvalid
		}

		msg := fmt.Sprintf("VirtualServer %s was rejected %s", getResourceKey(&vsConfig.VirtualServer.ObjectMeta), eventWarningMessage)
		lbc.recorder.Event(vsConfig.VirtualServer, eventType, eventTitle, msg)

		if lbc.reportCustomResourceStatusEnabled() {
			l := lbc.Logger.With(logNamespaceKey, vsConfig.VirtualServer.Namespace, logKindKey, virtualServerKind, logNameKey, vsConfig.VirtualServer.Name)
			err := lbc.statusUpdater.UpdateVirtualServerStatus(vsConfig.VirtualServer, state, eventTitle, msg)
			if err != nil {
				nl.Errorf(l, "Error when updating the status for VirtualServer %v/%v: %v", vsConfig.VirtualServer.Namespace, vsConfig.VirtualServer.Name, err)
			}
		}
	}

	// for delete, no need to report VirtualServerRoutes
	// for each VSR, a dedicated problem exists
}

// UpdateIngressStatusAndEventsOnDelete updates the ingress status and events.
func (lbc *LoadBalancerController) UpdateIngressStatusAndEventsOnDelete(ingConfig *IngressConfiguration, changeError string, deleteErr error) {
	eventTitle := nl.EventReasonRejected
	eventWarningMessage := ""

	// Ingress either became invalid or lost all its hosts
	if changeError != "" {
		eventWarningMessage = fmt.Sprintf("with error: %s", changeError)
	} else if len(ingConfig.Warnings) > 0 {
		eventWarningMessage = fmt.Sprintf("with warning(s): %s", formatWarningMessages(ingConfig.Warnings))
	}

	// we don't need to report anything if eventWarningMessage is empty
	// in that case, the resource was deleted because its class became incorrect
	// (some other Ingress Controller will handle it)
	if eventWarningMessage != "" {
		if deleteErr != nil {
			eventTitle = nl.EventReasonRejectedWithError
			eventWarningMessage = fmt.Sprintf("%s; but was not applied: %v", eventWarningMessage, deleteErr)
		}

		lbc.recorder.Eventf(ingConfig.Ingress, api_v1.EventTypeWarning, eventTitle, "%v was rejected: %v", getResourceKey(&ingConfig.Ingress.ObjectMeta), eventWarningMessage)
		if lbc.reportStatusEnabled() {
			l := lbc.Logger.With(logNamespaceKey, ingConfig.Ingress.Namespace, logKindKey, ingressKind, logNameKey, ingConfig.Ingress.Name)
			err := lbc.statusUpdater.ClearIngressStatus(*ingConfig.Ingress)
			if err != nil {
				nl.Debugf(l, "Error clearing Ingress status: %v", err)
			}
		}
	}

	// for delete, no need to report minions
	// for each minion, a dedicated problem exists
}

func (lbc *LoadBalancerController) updateResourcesStatusAndEvents(resources []Resource, warnings configs.Warnings, operationErr error) {
	for _, r := range resources {
		switch impl := r.(type) {
		case *VirtualServerConfiguration:
			lbc.updateVirtualServerStatusAndEvents(impl, warnings, operationErr)
		case *IngressConfiguration:
			if impl.IsMaster {
				lbc.updateMergeableIngressStatusAndEvents(impl, warnings, operationErr)
			} else {
				lbc.updateRegularIngressStatusAndEvents(impl, warnings, operationErr)
			}
		case *TransportServerConfiguration:
			lbc.updateTransportServerStatusAndEvents(impl, warnings, operationErr)
		}
	}
}

func (lbc *LoadBalancerController) updateMergeableIngressStatusAndEvents(ingConfig *IngressConfiguration, warnings configs.Warnings, operationErr error) {
	eventType := api_v1.EventTypeNormal
	eventTitle := nl.EventReasonAddedOrUpdated
	eventWarningMessage := ""
	eventWarningSuffix := ""

	if len(ingConfig.Warnings) > 0 {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithWarning
		eventWarningMessage = fmt.Sprintf("with warning(s): %s", formatWarningMessages(ingConfig.Warnings))
		eventWarningSuffix = "; "
	}

	if messages, ok := warnings[ingConfig.Ingress]; ok {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithWarning
		eventWarningMessage = fmt.Sprintf("%s%swith warning(s): %v", eventWarningMessage, eventWarningSuffix, formatWarningMessages(messages))
		eventWarningSuffix = "; "
	}

	if operationErr != nil {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithError
		eventWarningMessage = fmt.Sprintf("%s%sbut was not applied: %v", eventWarningMessage, eventWarningSuffix, operationErr)
	}

	eventWarningPrefixed := ""
	if eventWarningMessage != "" {
		eventWarningPrefixed = fmt.Sprintf(" %s", eventWarningMessage)
	}

	msg := fmt.Sprintf("Configuration for %v was added or updated%s", getResourceKey(&ingConfig.Ingress.ObjectMeta), eventWarningPrefixed)
	lbc.recorder.Event(ingConfig.Ingress, eventType, eventTitle, msg)

	for _, fm := range ingConfig.Minions {
		minionEventType := api_v1.EventTypeNormal
		minionEventTitle := nl.EventReasonAddedOrUpdated
		minionEventWarningMessage := ""
		minionEventWarningSuffix := ""

		minionChangeWarnings := ingConfig.ChildWarnings[getResourceKey(&fm.Ingress.ObjectMeta)]

		if len(minionChangeWarnings) > 0 {
			minionEventType = api_v1.EventTypeWarning
			minionEventTitle = nl.EventReasonAddedOrUpdatedWithWarning
			minionEventWarningMessage = fmt.Sprintf("with warning(s): %s", formatWarningMessages(minionChangeWarnings))
			minionEventWarningSuffix = "; "
		}

		if messages, ok := warnings[fm.Ingress]; ok {
			minionEventType = api_v1.EventTypeWarning
			minionEventTitle = nl.EventReasonAddedOrUpdatedWithWarning
			minionEventWarningMessage = fmt.Sprintf("%s%swith warning(s): %v", minionEventWarningMessage, minionEventWarningSuffix, formatWarningMessages(messages))
			minionEventWarningSuffix = "; "
		}

		if operationErr != nil {
			minionEventType = api_v1.EventTypeWarning
			minionEventTitle = nl.EventReasonAddedOrUpdatedWithError
			minionEventWarningMessage = fmt.Sprintf("%s%sbut was not applied: %v", minionEventWarningMessage, minionEventWarningSuffix, operationErr)
		}

		minionEventWarningPrefixed := ""
		if minionEventWarningMessage != "" {
			minionEventWarningPrefixed = fmt.Sprintf(" %s", minionEventWarningMessage)
		}
		minionMsg := fmt.Sprintf("Configuration for %v/%v was added or updated%s", fm.Ingress.Namespace, fm.Ingress.Name, minionEventWarningPrefixed)
		lbc.recorder.Event(fm.Ingress, minionEventType, minionEventTitle, minionMsg)
	}

	if lbc.reportStatusEnabled() {
		ings := []networking.Ingress{*ingConfig.Ingress}

		for _, fm := range ingConfig.Minions {
			ings = append(ings, *fm.Ingress)
		}

		// Defer status updates during startup to avoid serial API calls
		// that block readiness. See flushPendingStatusesAsync().
		if !lbc.isNginxReady {
			lbc.pendingStatusIngresses = append(lbc.pendingStatusIngresses, ings...)
			return
		}

		l := lbc.Logger.With(logNamespaceKey, ingConfig.Ingress.Namespace, logKindKey, ingressKind, logNameKey, ingConfig.Ingress.Name)
		err := lbc.statusUpdater.BulkUpdateIngressStatus(ings)
		if err != nil {
			nl.Errorf(l, "error updating ing status: %v", err)
		}
	}
}

func (lbc *LoadBalancerController) updateRegularIngressStatusAndEvents(ingConfig *IngressConfiguration, warnings configs.Warnings, operationErr error) {
	eventType := api_v1.EventTypeNormal
	eventTitle := nl.EventReasonAddedOrUpdated
	eventWarningMessage := ""

	if len(ingConfig.Warnings) > 0 {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithWarning
		eventWarningMessage = fmt.Sprintf("with warning(s): %s", formatWarningMessages(ingConfig.Warnings))
	}

	if messages, ok := warnings[ingConfig.Ingress]; ok {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithWarning
		eventWarningMessage = appendEventDetail(eventWarningMessage, fmt.Sprintf("with warning(s): %v", formatWarningMessages(messages)))
	}

	if operationErr != nil {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithError
		eventWarningMessage = appendEventDetail(eventWarningMessage, fmt.Sprintf("but was not applied: %v", operationErr))
	}

	msg := strings.TrimSpace(fmt.Sprintf("Configuration for %v was added or updated %s", getResourceKey(&ingConfig.Ingress.ObjectMeta), eventWarningMessage))
	lbc.recorder.Event(ingConfig.Ingress, eventType, eventTitle, msg)

	if lbc.reportStatusEnabled() {
		// Defer status updates during startup to avoid serial API calls
		// that block readiness. See flushPendingStatusesAsync().
		if !lbc.isNginxReady {
			lbc.pendingStatusIngresses = append(lbc.pendingStatusIngresses, *ingConfig.Ingress)
			return
		}

		l := lbc.Logger.With(logNamespaceKey, ingConfig.Ingress.Namespace, logKindKey, ingressKind, logNameKey, ingConfig.Ingress.Name)
		err := lbc.statusUpdater.UpdateIngressStatus(*ingConfig.Ingress)
		if err != nil {
			nl.Errorf(l, "error updating ingress status: %v", err)
		}
	}
}

func (lbc *LoadBalancerController) updateVirtualServerStatusAndEvents(vsConfig *VirtualServerConfiguration, warnings configs.Warnings, operationErr error) {
	lbc.updateVirtualServerOwnStatusAndEvents(vsConfig, warnings, operationErr, false)
	lbc.updateAttachedVirtualServerRoutesStatusAndEvents(vsConfig, warnings, operationErr)
}

// updateVirtualServerOwnStatusAndEvents reports the status and event of the
// VirtualServer itself, without touching its VirtualServerRoutes. When
// statusOnly is set, nothing was applied to NGINX, so the event and status
// message say the status was refreshed instead of claiming the configuration
// was added or updated. The event reason is kept so the reported state is
// unchanged.
func (lbc *LoadBalancerController) updateVirtualServerOwnStatusAndEvents(vsConfig *VirtualServerConfiguration, warnings configs.Warnings, operationErr error, statusOnly bool) {
	eventType := api_v1.EventTypeNormal
	eventTitle := nl.EventReasonAddedOrUpdated
	eventWarningMessage := ""
	state := conf_v1.StateValid

	if len(vsConfig.Warnings) > 0 {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithWarning
		eventWarningMessage = fmt.Sprintf("with warning(s): %s", formatWarningMessages(vsConfig.Warnings))
		state = conf_v1.StateWarning
	}

	if messages, ok := warnings[vsConfig.VirtualServer]; ok {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithWarning
		eventWarningMessage = appendEventDetail(eventWarningMessage, fmt.Sprintf("with warning(s): %v", formatWarningMessages(messages)))
		state = conf_v1.StateWarning
	}

	if operationErr != nil {
		eventType = api_v1.EventTypeWarning
		eventTitle = nl.EventReasonAddedOrUpdatedWithError
		eventWarningMessage = appendEventDetail(eventWarningMessage, fmt.Sprintf("but was not applied: %v", operationErr))
		state = conf_v1.StateInvalid
	}

	msg := strings.TrimSpace(fmt.Sprintf("Configuration for %v was added or updated %s", getResourceKey(&vsConfig.VirtualServer.ObjectMeta), eventWarningMessage))
	if statusOnly {
		msg = strings.TrimSpace(fmt.Sprintf("Configuration for %v is unchanged, status updated %s", getResourceKey(&vsConfig.VirtualServer.ObjectMeta), eventWarningMessage))
	}
	lbc.recorder.Event(vsConfig.VirtualServer, eventType, eventTitle, msg)
	l := lbc.Logger.With(logNamespaceKey, vsConfig.VirtualServer.Namespace, logKindKey, virtualServerKind, logNameKey, vsConfig.VirtualServer.Name)

	if lbc.reportCustomResourceStatusEnabled() {
		// Defer VS status updates during startup to avoid serial API calls
		// that block readiness. See flushPendingStatusesAsync().
		if !lbc.isNginxReady {
			lbc.pendingStatusVSes = append(lbc.pendingStatusVSes, pendingVSStatus{
				vs: vsConfig.VirtualServer, state: state, reason: eventTitle, message: msg,
			})
		} else {
			err := lbc.statusUpdater.UpdateVirtualServerStatus(vsConfig.VirtualServer, state, eventTitle, msg)
			if err != nil {
				nl.Errorf(l, "Error when updating the status for VirtualServer %v/%v: %v", vsConfig.VirtualServer.Namespace, vsConfig.VirtualServer.Name, err)
			}
		}
	}
}

// updateAttachedVirtualServerRoutesStatusAndEvents reports the status and event
// of every VirtualServerRoute attached to the VirtualServer in vsConfig.
func (lbc *LoadBalancerController) updateAttachedVirtualServerRoutesStatusAndEvents(vsConfig *VirtualServerConfiguration, warnings configs.Warnings, operationErr error) {
	for _, vsr := range vsConfig.VirtualServerRoutes {
		vsrEventType := api_v1.EventTypeNormal
		vsrEventTitle := nl.EventReasonAddedOrUpdated
		vsrEventWarningMessage := ""
		vsrState := conf_v1.StateValid

		if messages, ok := warnings[vsr]; ok {
			vsrEventType = api_v1.EventTypeWarning
			vsrEventTitle = nl.EventReasonAddedOrUpdatedWithWarning
			vsrEventWarningMessage = fmt.Sprintf(" with warning(s): %v", formatWarningMessages(messages))
			vsrState = conf_v1.StateWarning
		}

		if operationErr != nil {
			vsrEventType = api_v1.EventTypeWarning
			vsrEventTitle = nl.EventReasonAddedOrUpdatedWithError
			sep := " "
			if vsrEventWarningMessage != "" {
				sep = "; "
			}
			vsrEventWarningMessage = fmt.Sprintf("%s%sbut was not applied: %v", vsrEventWarningMessage, sep, operationErr)
			vsrState = conf_v1.StateInvalid
		}

		msg := fmt.Sprintf("Configuration for %v/%v was added or updated%s", vsr.Namespace, vsr.Name, vsrEventWarningMessage)
		lbc.recorder.Event(vsr, vsrEventType, vsrEventTitle, msg)
		l := lbc.Logger.With(logNamespaceKey, vsr.Namespace, logKindKey, virtualServerRouteKind, logNameKey, vsr.Name)

		if lbc.reportCustomResourceStatusEnabled() {
			vss := lbc.configuration.GetVirtualServersForVirtualServerRoute(vsr)
			if len(vss) == 0 {
				// This VS accepts the VSR, so an empty reverse index is inconsistent; log rather than invent a reference.
				nl.Debugf(l, "VirtualServerRoute %v/%v has no entries in the VS reverse index despite being in VirtualServer %v/%v's accepted route set",
					vsr.Namespace, vsr.Name, vsConfig.VirtualServer.Namespace, vsConfig.VirtualServer.Name)
			}
			// Defer VSR status updates during startup. See flushPendingStatusesAsync().
			if !lbc.isNginxReady {
				lbc.pendingStatusVSRs = append(lbc.pendingStatusVSRs, pendingVSRStatus{
					vsr: vsr, state: vsrState, reason: vsrEventTitle, message: msg, referencedBy: vss,
				})
			} else {
				err := lbc.statusUpdater.UpdateVirtualServerRouteStatusWithReferencedBy(vsr, vsrState, vsrEventTitle, msg, vss)
				if err != nil {
					nl.Errorf(l, "Error when updating the status for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
				}
			}
		}
	}
}

func (lbc *LoadBalancerController) syncVirtualServerRoute(task task) {
	key := task.Key
	var obj interface{}
	var exists bool
	var err error

	ns, n, _ := cache.SplitMetaNamespaceKey(key)
	l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, virtualServerRouteKind, logNameKey, n)
	nsi := lbc.getNamespacedInformer(ns)
	if nsi == nil {
		return
	}
	obj, exists, err = nsi.virtualServerRouteLister.GetByKey(key)
	if err != nil {
		lbc.syncQueue.Requeue(task, err)
		return
	}

	var changes []ResourceChange
	var problems []ConfigurationProblem

	if !exists {
		nl.Debugf(l, "Deleting VirtualServerRoute: %v", key)

		changes, problems = lbc.configuration.DeleteVirtualServerRoute(key)
	} else {
		nl.Debugf(l, "Adding or Updating VirtualServerRoute: %v", key)

		vsr := obj.(*conf_v1.VirtualServerRoute)

		// Must run before AddOrUpdateVirtualServerRoute, which overwrites the
		// baseline this compares against.
		var prevVsr *conf_v1.VirtualServerRoute
		var weightOnly bool
		if lbc.weightChangesDynamicReload {
			prevVsr = lbc.configuration.GetVirtualServerRoute(key)
			if prevVsr != nil {
				// prevVsr was normalized by balanceUpstreamProxies before
				// AddOrUpdateVirtualServerRoute stored it, but vsr is the
				// raw informer object; see the identical comment in
				// syncVirtualServer for why this needs balancing too before
				// the comparison.
				curBalanced := vsr.DeepCopy()
				lbc.configuration.balanceUpstreamProxies(curBalanced.Spec.Upstreams)
				weightOnly = vsrWeightOnlyEligible(prevVsr, curBalanced)
			}
		}

		changes, problems = lbc.configuration.AddOrUpdateVirtualServerRoute(vsr)

		if weightOnly {
			// problems is the global rebuildHosts() output and can hold
			// unrelated orphan/conflict entries for other resources, so it
			// must not gate this halt on its own. On rejection, fall through
			// to processChanges so affected VirtualServers get re-rendered
			// without this VSR, matching the pre-fast-lane behavior of
			// haltIfVSRConfigInvalid.
			//
			// processProblems is called once per branch that returns here,
			// instead of eagerly above, so a fall-through to the
			// processChanges/processProblems pair below never processes the
			// same problems slice twice.
			if vsrSelfProblem(problems, key) {
				lbc.processProblems(problems)
				lbc.processChanges(changes)
				return
			}
			if lbc.applyWeightOnlyVSRChanges(prevVsr, vsr, changes) {
				lbc.processProblems(problems)
				return
			}
		}
	}

	lbc.processChanges(changes)
	lbc.processProblems(problems)
}

// vsrSelfProblem reports whether problems contains a rejection for the
// VirtualServerRoute identified by key. Unlike vsSelfChangeError for
// VirtualServers, AddOrUpdateVirtualServerRoute always appends the VSR's own
// rejection to problems, so this only needs to scope that slice down to key
// -- it can otherwise also hold unrelated orphan/conflict problems for other
// resources from the same rebuildHosts() pass.
func vsrSelfProblem(problems []ConfigurationProblem, key string) bool {
	for _, p := range problems {
		if vsr, ok := p.Object.(*conf_v1.VirtualServerRoute); ok && getResourceKey(&vsr.ObjectMeta) == key {
			return true
		}
	}
	return false
}

// vsrWeightOnlyEligible reports whether curVsr differs from prevVsr only in
// 2-way split weights that actually changed. prevVsr is nil when
// Configuration has no baseline yet, which is never eligible.
//
// A VirtualServerRoute's labels drive routeSelector matching, so a label
// change can attach it to another VirtualServer, or detach it, which needs a
// real render even when the spec is otherwise weight-only-equal -- including
// when a label and a weight change arrive in the same update. The
// VirtualServerRoute UpdateFunc enqueues on a label change for exactly that
// reason, so the fast lane must exclude it too.
func vsrWeightOnlyEligible(prevVsr, curVsr *conf_v1.VirtualServerRoute) bool {
	if prevVsr == nil || curVsr.Status.State == conf_v1.StateInvalid {
		return false
	}
	if !reflect.DeepEqual(prevVsr.Labels, curVsr.Labels) {
		return false
	}
	if !isWeightOnlyVSRDiff(prevVsr, curVsr) {
		return false
	}
	// A weight-only-equal spec pair can also be entirely identical, in which
	// case this sync was triggered by something other than a weight change
	// and there is nothing to apply in place.
	return hasTwoWaySplitWeightChanges(prevVsr.Spec.Subroutes, curVsr.Spec.Subroutes)
}

// applyWeightOnlyVSRChanges applies keyval-only weight updates for every
// VirtualServer affected by a weight-only VirtualServerRoute change, skipping
// template regeneration and the reload. Keyval zone names are VirtualServer
// scoped, so each affected VirtualServer needs its own updates computed
// against its own render.
//
// It returns false, without side effects, unless every change is a plain
// AddOrUpdate of a VirtualServer that actually references vsrNew and there is
// at least one weight update to apply. An
// UpdateStatus or Delete is never treated as one; it takes the fallback path.
// rebuildHosts reports a change for every host whose configuration moved, so
// an unrelated VirtualServer can appear in this set; it needs a real render,
// and its starting split_clients index cannot be derived from this VSR in any
// case. The caller must fall back to processChanges for both that shape and a
// Delete.
func (lbc *LoadBalancerController) applyWeightOnlyVSRChanges(vsrOld, vsrNew *conf_v1.VirtualServerRoute, changes []ResourceChange) bool {
	target := getResourceKey(&vsrNew.ObjectMeta)

	for _, c := range changes {
		if c.Op != AddOrUpdate {
			return false
		}
		impl, ok := c.Resource.(*VirtualServerConfiguration)
		if !ok || !vsConfigReferencesVSR(impl, target) {
			return false
		}
	}

	var allWeightUpdates []configs.WeightUpdate
	for _, c := range changes {
		impl := c.Resource.(*VirtualServerConfiguration)

		vsEx := lbc.createVirtualServerEx(impl.VirtualServer, impl.VirtualServerRoutes, impl.VirtualServerRouteSelectors)
		startingIndex := getStartingSplitClientsIndex(vsrNew, vsEx)
		namer := configs.NewVSVariableNamer(vsEx.VirtualServer)
		allWeightUpdates = append(allWeightUpdates, computeVSRWeightUpdates(vsrOld, vsrNew, startingIndex, namer)...)
	}

	// A fast-lane call that would apply nothing must not end the sync: the
	// caller then falls back to processChanges.
	if len(allWeightUpdates) == 0 {
		return false
	}

	for _, c := range changes {
		lbc.updateVirtualServerStatusAndEvents(c.Resource.(*VirtualServerConfiguration), configs.Warnings{}, nil)
	}

	for _, w := range allWeightUpdates {
		lbc.configurator.UpsertSplitClientsKeyVal(w.Zone, w.Key, w.Value)
	}

	return true
}

// vsConfigReferencesVSR reports whether vsConfig's resolved
// VirtualServerRoute list contains the VirtualServerRoute with the given
// namespace/name key.
func vsConfigReferencesVSR(vsConfig *VirtualServerConfiguration, key string) bool {
	for _, vsr := range vsConfig.VirtualServerRoutes {
		if getResourceKey(&vsr.ObjectMeta) == key {
			return true
		}
	}
	return false
}

func (lbc *LoadBalancerController) syncIngress(task task) {
	key := task.Key
	var ing *networking.Ingress
	var ingExists bool
	var err error

	ns, n, _ := cache.SplitMetaNamespaceKey(key)
	l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, ingressKind, logNameKey, n)
	nsi := lbc.getNamespacedInformer(ns)
	if nsi == nil {
		return
	}
	ing, ingExists, err = nsi.ingressLister.GetByKeySafe(key)
	if err != nil {
		lbc.syncQueue.Requeue(task, err)
		return
	}

	var changes []ResourceChange
	var problems []ConfigurationProblem

	if !ingExists {
		nl.Debugf(l, "Deleting Ingress: %v", key)

		changes, problems = lbc.configuration.DeleteIngress(key)
	} else {
		nl.Debugf(l, "Adding or Updating Ingress: %v", key)

		changes, problems = lbc.configuration.AddOrUpdateIngress(ing)
	}

	lbc.processChanges(changes)
	lbc.processProblems(problems)
}

func (lbc *LoadBalancerController) updateIngressMetrics() {
	counters := lbc.configurator.GetIngressCounts()
	for nType, count := range counters {
		lbc.metricsCollector.SetIngresses(nType, count)
	}
}

func (lbc *LoadBalancerController) updateVirtualServerMetrics() {
	vsCount, vsrCount := lbc.configurator.GetVirtualServerCounts()
	lbc.metricsCollector.SetVirtualServers(vsCount)
	lbc.metricsCollector.SetVirtualServerRoutes(vsrCount)
}

// IsExternalServiceForStatus matches the service specified by the external-service cli arg
func (lbc *LoadBalancerController) IsExternalServiceForStatus(svc *api_v1.Service) bool {
	return lbc.statusUpdater.namespace == svc.Namespace && lbc.statusUpdater.externalServiceName == svc.Name
}

// IsExternalServiceKeyForStatus matches the service key specified by the external-service cli arg
func (lbc *LoadBalancerController) IsExternalServiceKeyForStatus(key string) bool {
	externalSvcKey := fmt.Sprintf("%s/%s", lbc.statusUpdater.namespace, lbc.statusUpdater.externalServiceName)
	return key == externalSvcKey
}

// reportStatusEnabled determines if we should attempt to report status for Ingress resources.
func (lbc *LoadBalancerController) reportStatusEnabled() bool {
	if lbc.reportIngressStatus {
		if lbc.isLeaderElectionEnabled {
			return lbc.leaderElector != nil && lbc.leaderElector.IsLeader()
		}
		return true
	}
	return false
}

// reportCustomResourceStatusEnabled determines if we should attempt to report status for Custom Resources.
func (lbc *LoadBalancerController) reportCustomResourceStatusEnabled() bool {
	if lbc.isLeaderElectionEnabled {
		return lbc.leaderElector != nil && lbc.leaderElector.IsLeader()
	}

	return true
}

// flushPendingStatuses writes all status updates that were deferred during startup.
// statusFlushWorkers is the number of parallel goroutines used to flush
// deferred status updates after startup. 10 workers occupy at most 10
// concurrency seats under K8s API Priority and Fairness (APF). NIC's service-account
// requests land in the "workload-low" priority level, which gets a proportional share
// of those seats. 10 concurrent status writes is well within that budget and
// will be queued (not rejected) by APF's fair-queuing if the level is busy.
//
// Each status update function in status.go has retry-on-conflict logic
// (fetch fresh copy from API + retry) to handle 409 Conflict errors from
// stale resourceVersion gracefully.
//
// Leader safety: when leader election is enabled, runStatusFlush polls
// IsLeader() before writing any status. This ensures the flush waits for
// leadership (up to leaderPollDeadline) rather than skipping CR status
// writes and relying on OnStartedLeading to compensate.
const statusFlushWorkers = 10

// leaderPollInterval is how often runStatusFlush checks for leadership.
const leaderPollInterval = 500 * time.Millisecond

// leaderPollDeadline is the maximum time runStatusFlush will wait for
// leadership before giving up.
const leaderPollDeadline = 60 * time.Second

// flushPendingStatusesAsync snapshots all pending status slices, nils the
// fields on the controller (so the main goroutine can safely reuse them for
// post-startup resources), and flushes the snapshots in a background
// goroutine with a bounded parallel worker pool.
//
// This is called immediately after isNginxReady is set to true so that the
// pod is marked Ready (can serve traffic) while status metadata propagates
// asynchronously.
//
// When leader election is enabled, the background goroutine polls for
// leadership before writing any status. This avoids the need for
// OnStartedLeading to duplicate the flush logic — the flush goroutine
// is the single owner of all startup status writes.
func (lbc *LoadBalancerController) flushPendingStatusesAsync() {
	// Snapshot and nil: after this point the main goroutine owns the nil
	// slices and the background goroutine owns the snapshots exclusively.
	ings := lbc.pendingStatusIngresses
	lbc.pendingStatusIngresses = nil
	vses := lbc.pendingStatusVSes
	lbc.pendingStatusVSes = nil
	vsrs := lbc.pendingStatusVSRs
	lbc.pendingStatusVSRs = nil
	tses := lbc.pendingStatusTSes
	lbc.pendingStatusTSes = nil
	pols := lbc.pendingStatusPolicies
	lbc.pendingStatusPolicies = nil

	go lbc.runStatusFlush(ings, vses, vsrs, tses, pols)
}

// runStatusFlush dispatches all deferred status updates using a bounded parallel
// worker pool. It is run in a dedicated goroutine by flushPendingStatusesAsync.
// When leader election is enabled, it polls for leadership before writing.
// If the pod never becomes leader within leaderPollDeadline (follower pod),
// the flush is skipped. OnStartedLeading will handle status whenever
// leadership is eventually acquired.
func (lbc *LoadBalancerController) runStatusFlush(
	ings []networking.Ingress,
	vses []pendingVSStatus,
	vsrs []pendingVSRStatus,
	tses []pendingTSStatus,
	pols []pendingPolicyStatus,
) {
	if lbc.isLeaderElectionEnabled && !lbc.waitForLeadership() {
		return
	}

	var wg sync.WaitGroup
	// Buffered channel acts as a counting semaphore to cap concurrency.
	sem := make(chan struct{}, statusFlushWorkers)

	if lbc.reportIngressStatus && len(ings) > 0 {
		nl.Debugf(lbc.Logger, "Flushing %d pending ingress status updates (%d workers)", len(ings), statusFlushWorkers)
		for i := range ings {
			ing := ings[i]
			lbc.launchStatusWorker(sem, &wg, fmt.Sprintf("Ingress %v/%v", ing.Namespace, ing.Name), func() error {
				return lbc.statusUpdater.UpdateIngressStatus(ing)
			})
		}
	}

	if lbc.areCustomResourcesEnabled {
		lbc.flushCRStatusWorkers(sem, &wg, vses, vsrs, tses, pols)
	}

	wg.Wait()
	nl.Debugf(lbc.Logger, "Background status flush complete: Ingress=%d VS=%d VSR=%d TS=%d Policy=%d",
		len(ings), len(vses), len(vsrs), len(tses), len(pols))
}

// waitForLeadership polls IsLeader() every leaderPollInterval until the pod
// becomes leader or leaderPollDeadline is exceeded. Returns true when leader,
// false when the deadline expires (follower pod — OnStartedLeading will handle
// status when leadership is eventually acquired).
//
// IsLeader() is goroutine-safe (reads under mutex in the k8s leader elector).
func (lbc *LoadBalancerController) waitForLeadership() bool {
	if lbc.leaderElector != nil && lbc.leaderElector.IsLeader() {
		return true
	}
	nl.Debug(lbc.Logger, "Status flush waiting for leader election")
	deadline := time.After(leaderPollDeadline)
	ticker := time.NewTicker(leaderPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-deadline:
			nl.Warnf(lbc.Logger, "Status flush: leader election deadline exceeded (%v), skipping flush (follower pod). "+
				"OnStartedLeading will handle status when leadership is acquired.", leaderPollDeadline)
			return false
		case <-ticker.C:
			if lbc.leaderElector != nil && lbc.leaderElector.IsLeader() {
				nl.Debug(lbc.Logger, "Status flush: leader confirmed, proceeding with status writes")
				return true
			}
		}
	}
}

// flushCRStatusWorkers dispatches VS, VSR, TS, and Policy status updates
// through the shared worker pool.
func (lbc *LoadBalancerController) flushCRStatusWorkers(
	sem chan struct{},
	wg *sync.WaitGroup,
	vses []pendingVSStatus,
	vsrs []pendingVSRStatus,
	tses []pendingTSStatus,
	pols []pendingPolicyStatus,
) {
	for i := range vses {
		p := vses[i]
		lbc.launchStatusWorker(sem, wg, fmt.Sprintf("VirtualServer %v/%v", p.vs.Namespace, p.vs.Name), func() error {
			return lbc.statusUpdater.UpdateVirtualServerStatus(p.vs, p.state, p.reason, p.message)
		})
	}
	for i := range vsrs {
		p := vsrs[i]
		lbc.launchStatusWorker(sem, wg, fmt.Sprintf("VirtualServerRoute %v/%v", p.vsr.Namespace, p.vsr.Name), func() error {
			return lbc.statusUpdater.UpdateVirtualServerRouteStatusWithReferencedBy(p.vsr, p.state, p.reason, p.message, p.referencedBy)
		})
	}
	for i := range tses {
		p := tses[i]
		lbc.launchStatusWorker(sem, wg, fmt.Sprintf("TransportServer %v/%v", p.ts.Namespace, p.ts.Name), func() error {
			return lbc.statusUpdater.UpdateTransportServerStatus(p.ts, p.state, p.reason, p.message)
		})
	}
	for i := range pols {
		p := pols[i]
		lbc.launchStatusWorker(sem, wg, fmt.Sprintf("Policy %v/%v", p.pol.Namespace, p.pol.Name), func() error {
			return lbc.statusUpdater.UpdatePolicyStatus(p.pol, p.state, p.reason, p.message)
		})
	}
	if len(vses) > 0 || len(vsrs) > 0 || len(tses) > 0 || len(pols) > 0 {
		nl.Debugf(lbc.Logger, "Flushing pending CR status updates (%d workers): VS=%d VSR=%d TS=%d Policy=%d",
			statusFlushWorkers, len(vses), len(vsrs), len(tses), len(pols))
	}
}

// launchStatusWorker acquires one semaphore slot, increments the WaitGroup,
// and starts a goroutine that calls fn and logs any returned error.
func (lbc *LoadBalancerController) launchStatusWorker(sem chan struct{}, wg *sync.WaitGroup, resource string, fn func() error) {
	wg.Add(1)
	sem <- struct{}{}
	go func() {
		defer wg.Done()
		defer func() { <-sem }()
		if err := fn(); err != nil {
			nl.Errorf(lbc.Logger, "error flushing %s status: %v", resource, err)
		}
	}()
}

func (lbc *LoadBalancerController) syncSecret(task task) {
	key := task.Key
	var obj interface{}
	var secretWatched bool
	var err error

	namespace, name, err := ParseNamespaceName(key)
	if err != nil {
		nl.Warnf(lbc.Logger, "Secret key %v is invalid: %v", key, err)
		return
	}
	l := lbc.Logger.With(logNamespaceKey, namespace, logKindKey, secretKind, logNameKey, name)
	nsi := lbc.getNamespacedInformer(namespace)
	if nsi == nil {
		return
	}
	obj, secretWatched, err = nsi.secretLister.GetByKey(key)
	if err != nil {
		lbc.syncQueue.Requeue(task, err)
		return
	}

	resources := lbc.configuration.FindResourcesForSecret(namespace, name)

	var secretPols []*conf_v1.Policy
	if lbc.areCustomResourcesEnabled {
		var polErr error
		secretPols, polErr = lbc.getPoliciesForSecret(namespace, name)
		if polErr != nil {
			lbc.syncQueue.Requeue(task, polErr)
			return
		}
		for _, pol := range secretPols {
			resources = append(resources, lbc.configuration.FindResourcesForPolicy(pol.Namespace, pol.Name)...)
		}

		resources = removeDuplicateResources(resources)
	}

	nl.Debugf(l, "Found %v Resources with Secret %v", len(resources), key)

	if !secretWatched {
		lbc.secretStore.DeleteSecret(key)

		nl.Debugf(l, "Deleting Secret: %v", key)

		if len(resources) > 0 {
			lbc.handleRegularSecretDeletion(resources)
		}
		if lbc.isSpecialSecret(key) {
			lbc.recorder.Eventf(lbc.metadata.pod, api_v1.EventTypeWarning, nl.EventReasonSecretDeleted, "A special secret [%s] was deleted.  Retaining the secret on this pod but this will affect new pods.", key)
			nl.Warnf(l, "A special Secret %v was removed. Retaining the Secret.", key)
		}
		lbc.enqueuePoliciesUsingPLMStorage(key)
		return
	}

	secret := obj.(*api_v1.Secret)

	isReferenced := len(resources) > 0 || len(secretPols) > 0 || lbc.isSpecialSecret(key)
	if isReferenced {
		nl.Debugf(l, "Adding / Updating Secret: %v", key)
		lbc.secretStore.AddOrUpdateSecret(secret)
	} else {
		nl.Debugf(l, "Evicting unreferenced Secret: %v", key)
		lbc.secretStore.DeleteSecret(key)
		lbc.enqueuePoliciesUsingPLMStorage(key)
		return
	}

	specialUpdate := specialSecretUpdate{}
	specialApplied := false

	if lbc.isSpecialSecret(key) {
		specialUpdate, specialApplied = lbc.prepareSpecialSecretUpdate(l, secret)
	}

	if specialApplied && specialUpdate.reload == specialReloadAllConfigs {
		if !lbc.isNginxReady {
			nl.Debugf(l, "Skipping full config update for special Secret %v because the pod is not ready yet", key)
			lbc.enqueuePoliciesUsingPLMStorage(key)
			return
		}
		// updateAllConfigs regenerates every regular resource and performs one reload.
		lbc.updateAllConfigs()
		lbc.enqueuePoliciesUsingPLMStorage(key)
		return
	}

	regularApplied := true
	if len(resources) > 0 {
		forceReload := specialApplied &&
			specialUpdate.reload == specialReloadNGINX

		regularApplied = lbc.handleSecretUpdate(
			l,
			secret,
			resources,
			forceReload,
		)
	} else if specialApplied &&
		specialUpdate.reload == specialReloadNGINX {
		regularApplied = lbc.performNGINXReload(l, secret)
	}

	if specialApplied && regularApplied {
		lbc.recordSpecialSecretUpdated(secret)
	}

	lbc.enqueuePoliciesUsingPLMStorage(key)
}

func (lbc *LoadBalancerController) syncMGMTSecrets(params *configs.MGMTConfigParams) []*api_v1.Secret {
	namespace := lbc.metadata.namespace

	lbc.specialSecrets.licenseSecret = namespacedSecretName(namespace, params.Secrets.License)
	lbc.specialSecrets.trustedCertSecret = namespacedSecretName(namespace, params.Secrets.TrustedCert)
	lbc.specialSecrets.clientAuthSecret = namespacedSecretName(namespace, params.Secrets.ClientAuth)

	params.Secrets.TrustedCRL = ""

	orderedKeys := []string{
		lbc.specialSecrets.licenseSecret,
		lbc.specialSecrets.trustedCertSecret,
		lbc.specialSecrets.clientAuthSecret,
	}
	processed := make(map[string]struct{})
	var prepared []*api_v1.Secret

	for _, key := range orderedKeys {
		if key == "" {
			continue
		}
		if _, exists := processed[key]; exists {
			continue
		}
		processed[key] = struct{}{}

		_, name, err := ParseNamespaceName(key)
		if err != nil {
			nl.Errorf(lbc.Logger, "invalid management Secret key %q: %v", key, err)
			continue
		}

		l := lbc.Logger.With(
			logNamespaceKey, namespace,
			logKindKey, secretKind,
			logNameKey, name,
		)

		secret, err := lbc.client.CoreV1().
			Secrets(namespace).
			Get(context.TODO(), name, meta_v1.GetOptions{})
		if err != nil {
			nl.Errorf(l, "secret %s: %v", key, err)
			continue
		}

		update, ok := lbc.prepareSpecialSecretUpdate(l, secret)
		if !ok {
			continue
		}

		if slices.Contains(update.roles, specialMGMTTrustedCA) {
			if _, hasCRL := secret.Data[configs.CACrlKey]; hasCRL {
				params.Secrets.TrustedCRL = secret.Name
			}
		}

		prepared = append(prepared, secret)
	}

	return prepared
}

func namespacedSecretName(namespace, name string) string {
	if name == "" {
		return ""
	}
	return namespace + "/" + name
}

func removeDuplicateResources(resources []Resource) []Resource {
	encountered := make(map[string]bool)
	var uniqueResources []Resource
	for _, r := range resources {
		key := r.GetKeyWithKind()
		if !encountered[key] {
			encountered[key] = true
			uniqueResources = append(uniqueResources, r)
		}
	}

	return uniqueResources
}

func (lbc *LoadBalancerController) getSecret(key string) (*api_v1.Secret, error) {
	namespace, _, err := ParseNamespaceName(key)
	if err != nil {
		return nil, err
	}
	nsi := lbc.getNamespacedInformer(namespace)
	if nsi == nil || nsi.secretLister == nil {
		return nil, fmt.Errorf("secrets are not watched in namespace %s", namespace)
	}
	obj, exists, err := nsi.secretLister.GetByKey(key)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("secret %s does not exist", key)
	}
	secret, ok := obj.(*api_v1.Secret)
	if !ok {
		return nil, fmt.Errorf("object %s is not a Secret", key)
	}
	return secret, nil
}

func (lbc *LoadBalancerController) isSpecialSecret(key string) bool {
	return len(lbc.specialSecrets.rolesFor(key)) > 0
}

func validateSpecialSecret(
	secret *api_v1.Secret,
	roles []specialSecretRole,
) error {
	var requiresTLS bool
	var requiresLicense bool
	var requiresCA bool

	for _, role := range roles {
		switch role {
		case specialDefaultTLS, specialWildcardTLS, specialMGMTClientAuth:
			requiresTLS = true
		case specialLicense:
			requiresLicense = true
		case specialMGMTTrustedCA:
			requiresCA = true
		}
	}

	if requiresTLS {
		if err := secrets.ValidateTLSSecret(secret); err != nil {
			return fmt.Errorf("TLS role: %w", err)
		}
	}
	if requiresLicense {
		if err := secrets.ValidateLicenseSecret(secret); err != nil {
			return fmt.Errorf("license role: %w", err)
		}
	}
	if requiresCA {
		if err := secrets.ValidateCASecret(secret); err != nil {
			return fmt.Errorf("trusted CA role: %w", err)
		}
	}

	return nil
}

func (lbc *LoadBalancerController) handleRegularSecretDeletion(resources []Resource) {
	resourceExes := lbc.createExtendedResources(resources)

	warnings, addOrUpdateErr := lbc.configurator.AddOrUpdateResources(resourceExes, true)

	lbc.updateResourcesStatusAndEvents(resources, warnings, addOrUpdateErr)
}

func (lbc *LoadBalancerController) handleSecretUpdate(l *slog.Logger, secret *api_v1.Secret, resources []Resource, forceReload bool) bool {
	secretNsName := generateSecretNSName(secret)
	resourceExes := lbc.createExtendedResources(resources)

	reloadIfUnchanged := forceReload || shouldForceReloadOnSecretUpdate(
		lbc.secretStore.ResolvedRoles(secretNsName),
		lbc.configurator.DynamicSSLReloadEnabled(),
	)

	warnings, addOrUpdateErr := lbc.configurator.AddOrUpdateResources(resourceExes, reloadIfUnchanged)
	if addOrUpdateErr != nil {
		nl.Errorf(l, "Error when updating Secret %v: %v", secretNsName, addOrUpdateErr)
		lbc.recorder.Eventf(lbc.metadata.pod, api_v1.EventTypeWarning, nl.EventReasonUpdatedWithError, "%v was updated, but not applied: %v", secretNsName, addOrUpdateErr)
	}

	lbc.updateResourcesStatusAndEvents(resources, warnings, addOrUpdateErr)

	return addOrUpdateErr == nil
}

// shouldForceReloadOnSecretUpdate reports whether NGINX must be reloaded on a secret
// update even if the rendered config bytes are unchanged. The -ssl-dynamic-reload
// optimization only applies to secrets resolved in RoleTLS, whose cert and key paths
// are rendered through a variable and so are re-read per request. Any other role is
// read at config-load time and would remain stale, so a secret resolved in several
// roles forces a reload unless all of them are RoleTLS.
func shouldForceReloadOnSecretUpdate(roles []secrets.SecretRole, dynamicSSLReloadEnabled bool) bool {
	if !dynamicSSLReloadEnabled || len(roles) == 0 {
		return true
	}
	for _, role := range roles {
		if role != secrets.RoleTLS {
			return true
		}
	}
	return false
}

func (lbc *LoadBalancerController) prepareSpecialSecretUpdate(l *slog.Logger, secret *api_v1.Secret) (specialSecretUpdate, bool) {
	secretNsName := generateSecretNSName(secret)
	update := lbc.specialSecrets.updateFor(
		secretNsName,
		lbc.configurator.DynamicSSLReloadEnabled(),
	)

	if len(update.roles) == 0 {
		return update, true
	}

	if err := validateSpecialSecret(secret, update.roles); err != nil {
		nl.Errorf(l, "Couldn't validate the special Secret %v: %v", secretNsName, err)
		lbc.recorder.Eventf(
			lbc.metadata.pod,
			api_v1.EventTypeWarning,
			nl.EventReasonRejected,
			"the special Secret %v was rejected, using the previous version: %v",
			secretNsName,
			err,
		)
		return update, false
	}

	if !lbc.writeSpecialSecrets(l, secret, update) {
		return update, false
	}

	return update, true
}

// writeSpecialSecrets generates content and writes the secret to disk
func (lbc *LoadBalancerController) writeSpecialSecrets(l *slog.Logger, secret *api_v1.Secret, update specialSecretUpdate) bool {
	secretNsName := generateSecretNSName(secret)

	// License is the only writer that returns an error. Run it first so a
	// failure cannot leave the remaining special representations partially updated.
	if slices.Contains(update.roles, specialLicense) {
		if err := lbc.configurator.AddOrUpdateLicenseSecret(secret); err != nil {
			nl.Error(l, err)
			lbc.recorder.Eventf(
				lbc.metadata.pod,
				api_v1.EventTypeWarning,
				nl.EventReasonUpdatedWithError,
				"the license Secret %v was updated, but not applied: %v",
				secretNsName,
				err,
			)
			return false
		}
	}

	if len(update.tlsFileNames) > 0 {
		lbc.configurator.AddOrUpdateSpecialTLSSecrets(
			secret,
			update.tlsFileNames,
		)
	}
	if slices.Contains(update.roles, specialMGMTClientAuth) {
		lbc.configurator.AddOrUpdateMGMTClientAuthSecret(secret)
	}
	if slices.Contains(update.roles, specialMGMTTrustedCA) {
		lbc.configurator.AddOrUpdateCASecret(
			secret,
			fmt.Sprintf("mgmt/%s", configs.CACrtKey),
			fmt.Sprintf("mgmt/%s", configs.CACrlKey),
		)
	}

	return true
}

func (lbc *LoadBalancerController) recordSpecialSecretUpdated(secret *api_v1.Secret) {
	lbc.recorder.Eventf(
		lbc.metadata.pod,
		api_v1.EventTypeNormal,
		nl.EventReasonSecretUpdated,
		"the special Secret %v was updated",
		generateSecretNSName(secret),
	)
}

func (s specialSecrets) rolesFor(key string) []specialSecretRole {
	var roles []specialSecretRole

	if s.defaultServerSecret != "" && key == s.defaultServerSecret {
		roles = append(roles, specialDefaultTLS)
	}
	if s.wildcardTLSSecret != "" && key == s.wildcardTLSSecret {
		roles = append(roles, specialWildcardTLS)
	}
	if s.licenseSecret != "" && key == s.licenseSecret {
		roles = append(roles, specialLicense)
	}
	if s.clientAuthSecret != "" && key == s.clientAuthSecret {
		roles = append(roles, specialMGMTClientAuth)
	}
	if s.trustedCertSecret != "" && key == s.trustedCertSecret {
		roles = append(roles, specialMGMTTrustedCA)
	}

	return roles
}

func (s specialSecrets) updateFor(key string, dynamicSSLReload bool) specialSecretUpdate {
	update := specialSecretUpdate{
		roles: s.rolesFor(key),
	}

	for _, role := range update.roles {
		switch role {
		case specialDefaultTLS:
			update.tlsFileNames = append(
				update.tlsFileNames,
				configs.DefaultServerSecretFileName,
			)
			if !dynamicSSLReload && update.reload < specialReloadNGINX {
				update.reload = specialReloadNGINX
			}

		case specialWildcardTLS:
			update.tlsFileNames = append(
				update.tlsFileNames,
				configs.WildcardSecretFileName,
			)
			if !dynamicSSLReload && update.reload < specialReloadNGINX {
				update.reload = specialReloadNGINX
			}

		case specialLicense, specialMGMTClientAuth:
			if update.reload < specialReloadNGINX {
				update.reload = specialReloadNGINX
			}

		case specialMGMTTrustedCA:
			update.reload = specialReloadAllConfigs
		}
	}

	return update
}

func (lbc *LoadBalancerController) performNGINXReload(l *slog.Logger, secret *api_v1.Secret) bool {
	secretNsName := generateSecretNSName(secret)
	if err := lbc.configurator.Reload(false); err != nil {
		nl.Errorf(l, "error when reloading NGINX when updating the special Secrets: %v", err)
		lbc.recorder.Eventf(lbc.metadata.pod, api_v1.EventTypeWarning, nl.EventReasonUpdatedWithError, "the special Secret %v was updated, but not applied: %v", secretNsName, err)
		return false
	}
	return true
}

func generateSecretNSName(secret *api_v1.Secret) string {
	return secret.Namespace + "/" + secret.Name
}

func getStatusFromEventTitle(eventTitle string) string {
	switch eventTitle {
	case "AddedOrUpdatedWithError", "Rejected", "NoVirtualServersFound", "Missing Secret", "UpdatedWithError":
		return conf_v1.StateInvalid
	case "AddedOrUpdatedWithWarning", "UpdatedWithWarning":
		return conf_v1.StateWarning
	case "AddedOrUpdated", "Updated":
		return conf_v1.StateValid
	}

	return ""
}

// latestEventEmittedByIngressController returns the most recent event reported by this Ingress Controller.
// Events from other reporting controllers are ignored, so found is false when none of them are ours.
// Recurrences are patched onto the existing event object, so LastTimestamp is the occurrence time and
// CreationTimestamp only tracks the first one.
func latestEventEmittedByIngressController(events []api_v1.Event) (api_v1.Event, bool) {
	var latestEvent api_v1.Event
	var found bool

	for _, event := range events {
		if event.ReportingController != EventReporterName {
			continue
		}
		if !found || !event.LastTimestamp.Before(&latestEvent.LastTimestamp) {
			latestEvent = event
			found = true
		}
	}

	return latestEvent, found
}

func (lbc *LoadBalancerController) updateVirtualServersStatusFromEvents() error {
	var allErrs []error
	// Collect under the read lock; the API calls below must not run under it.
	var groups [][]*conf_v1.VirtualServer
	lbc.namespacedInformers.ForEach(func(nsi *namespacedInformer) {
		var group []*conf_v1.VirtualServer
		for _, obj := range nsi.virtualServerLister.List() {
			group = append(group, obj.(*conf_v1.VirtualServer))
		}
		groups = append(groups, group)
	})

	for _, group := range groups {
		for _, vs := range group {

			if !lbc.HasCorrectIngressClass(vs) {
				nl.Debugf(lbc.Logger, "Ignoring VirtualServer %v based on class %v", vs.Name, vs.Spec.IngressClass)
				continue
			}

			events, err := lbc.client.CoreV1().Events(vs.Namespace).List(context.TODO(),
				meta_v1.ListOptions{FieldSelector: fmt.Sprintf("involvedObject.name=%v,involvedObject.uid=%v", vs.Name, vs.UID)})
			if err != nil {
				allErrs = append(allErrs, fmt.Errorf("error trying to get events for VirtualServer %v/%v: %w", vs.Namespace, vs.Name, err))
				break
			}

			latestEvent, found := latestEventEmittedByIngressController(events.Items)
			if !found {
				continue
			}

			err = lbc.statusUpdater.UpdateVirtualServerStatus(vs, getStatusFromEventTitle(latestEvent.Reason), latestEvent.Reason, latestEvent.Message)
			if err != nil {
				allErrs = append(allErrs, err)
			}
		}
	}

	if len(allErrs) > 0 {
		return fmt.Errorf("not all VirtualServers statuses were updated: %v", allErrs)
	}

	return nil
}

func (lbc *LoadBalancerController) updateVirtualServerRoutesStatusFromEvents() error {
	var allErrs []error
	// Collect under the read lock; the API calls below must not run under it.
	var groups [][]*conf_v1.VirtualServerRoute
	lbc.namespacedInformers.ForEach(func(nsi *namespacedInformer) {
		var group []*conf_v1.VirtualServerRoute
		for _, obj := range nsi.virtualServerRouteLister.List() {
			group = append(group, obj.(*conf_v1.VirtualServerRoute))
		}
		groups = append(groups, group)
	})

	for _, group := range groups {
		for _, vsr := range group {

			if !lbc.HasCorrectIngressClass(vsr) {
				nl.Debugf(lbc.Logger, "Ignoring VirtualServerRoute %v based on class %v", vsr.Name, vsr.Spec.IngressClass)
				continue
			}

			events, err := lbc.client.CoreV1().Events(vsr.Namespace).List(context.TODO(),
				meta_v1.ListOptions{FieldSelector: fmt.Sprintf("involvedObject.name=%v,involvedObject.uid=%v", vsr.Name, vsr.UID)})
			if err != nil {
				allErrs = append(allErrs, fmt.Errorf("error trying to get events for VirtualServerRoute %v/%v: %w", vsr.Namespace, vsr.Name, err))
				break
			}

			latestEvent, found := latestEventEmittedByIngressController(events.Items)
			if !found {
				continue
			}

			err = lbc.statusUpdater.UpdateVirtualServerRouteStatus(vsr, getStatusFromEventTitle(latestEvent.Reason), latestEvent.Reason, latestEvent.Message)
			if err != nil {
				allErrs = append(allErrs, err)
			}
		}
	}

	if len(allErrs) > 0 {
		return fmt.Errorf("not all VirtualServerRoutes statuses were updated: %v", allErrs)
	}

	return nil
}

func getIPAddressesFromEndpoints(endpoints []podEndpoint) []string {
	var endps []string
	for _, ep := range endpoints {
		endps = append(endps, ep.Address)
	}
	return endps
}

func mergeWarningsMaps(dst, src configs.Warnings) configs.Warnings {
	if src == nil {
		return dst
	}

	if dst == nil {
		return src
	}

	for key, value := range src {
		dst[key] = value
	}

	return dst
}

// mergeIngressPolicyWarnings merges PolicyWarnings from IngressEx objects into IngressConfiguration.
// It returns a new IngressConfiguration with warnings properly merged from the master and all minions.
func mergeIngressPolicyWarnings(ingConfig *IngressConfiguration, masterEx *configs.IngressEx, minionExes []*configs.IngressEx) *IngressConfiguration {
	result := *ingConfig

	// Copy base warnings
	result.Warnings = append([]string{}, ingConfig.Warnings...)

	// Add master policy warnings
	if len(masterEx.PolicyWarnings) > 0 {
		result.Warnings = append(result.Warnings, masterEx.PolicyWarnings...)
	}

	// Initialize or prepare ChildWarnings
	if result.ChildWarnings == nil {
		result.ChildWarnings = make(map[string][]string)
	} else if len(minionExes) > 0 {
		// Only clone if we have minions with warnings to add
		needsClone := false
		for _, minionEx := range minionExes {
			if len(minionEx.PolicyWarnings) > 0 {
				needsClone = true
				break
			}
		}
		if needsClone {
			result.ChildWarnings = maps.Clone(ingConfig.ChildWarnings)
			for key, warnings := range result.ChildWarnings {
				result.ChildWarnings[key] = append([]string{}, warnings...)
			}
		}
	}

	// Add minion policy warnings
	for _, minionEx := range minionExes {
		if len(minionEx.PolicyWarnings) == 0 {
			continue
		}

		key := getResourceKey(&minionEx.Ingress.ObjectMeta)
		result.ChildWarnings[key] = append(result.ChildWarnings[key], minionEx.PolicyWarnings...)
	}

	return &result
}

// mergeExtendedResourceWarnings merges PolicyWarnings from ExtendedResources back into Resources.
// It returns a new slice of Resources with warnings properly merged for Ingress resources.
func mergeExtendedResourceWarnings(resources []Resource, exResources configs.ExtendedResources) []Resource {
	result := make([]Resource, 0, len(resources))

	// Track indices for each extended resource type
	ingressIdx := 0
	mergeableIdx := 0

	for _, r := range resources {
		switch impl := r.(type) {
		case *IngressConfiguration:
			if impl.IsMaster {
				// Get corresponding MergeableIngresses
				if mergeableIdx < len(exResources.MergeableIngresses) {
					mergeableIng := exResources.MergeableIngresses[mergeableIdx]
					merged := mergeIngressPolicyWarnings(impl, mergeableIng.Master, mergeableIng.Minions)
					result = append(result, merged)
					mergeableIdx++
				} else {
					result = append(result, impl)
				}
			} else {
				// Get corresponding IngressEx
				if ingressIdx < len(exResources.IngressExes) {
					ingEx := exResources.IngressExes[ingressIdx]
					merged := mergeIngressPolicyWarnings(impl, ingEx, nil)
					result = append(result, merged)
					ingressIdx++
				} else {
					result = append(result, impl)
				}
			}
		default:
			// Other resource types pass through unchanged
			result = append(result, r)
		}
	}

	return result
}

func (lbc *LoadBalancerController) createMergeableIngresses(ingConfig *IngressConfiguration) *configs.MergeableIngresses {
	// for master Ingress, validMinionPaths are nil
	masterIngressEx := lbc.createIngressEx(ingConfig.Ingress, ingConfig.ValidHosts, nil)

	var minions []*configs.IngressEx

	for _, m := range ingConfig.Minions {
		minions = append(minions, lbc.createIngressEx(m.Ingress, ingConfig.ValidHosts, m.ValidPaths))
	}

	return &configs.MergeableIngresses{
		Master:  masterIngressEx,
		Minions: minions,
	}
}

//nolint:gocyclo // complexity is pre-existing; refactoring planned as a follow-up
func (lbc *LoadBalancerController) createIngressEx(ing *networking.Ingress, validHosts map[string]bool, validMinionPaths map[string]bool) *configs.IngressEx {
	var endps []string
	ingEx := &configs.IngressEx{
		Ingress:          ing,
		ValidHosts:       validHosts,
		ValidMinionPaths: validMinionPaths,
	}

	ingEx.SecretRefs = make(map[secrets.SecretRefKey]*secrets.SecretReference)
	l := lbc.Logger.With(logNamespaceKey, ing.GetNamespace(), logKindKey, ingressKind, logNameKey, ing.GetName())

	for _, tls := range ing.Spec.TLS {
		secretName := tls.SecretName
		if secretName == "" {
			// No secretName specified. Skip the store lookup to avoid a spurious
			// "secret doesn't exist" warning on every sync of this Ingress.
			// If --wildcard-tls-secret is configured, NGINX config generation will
			// fall back to the wildcard TLS secret for this host.
			continue
		}
		secretKey := ing.Namespace + "/" + secretName

		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleTLS)
		if secretRef.Error != nil {
			nl.Warnf(l, "Error trying to get the secret %v for Ingress %v: %v", secretName, ing.Name, secretRef.Error)
		}

		ingEx.SecretRefs[secrets.RefKey(secretKey, secrets.RoleTLS)] = secretRef
	}

	if basicAuth, exists := ingEx.Ingress.Annotations[configs.BasicAuthSecretAnnotation]; exists {
		secretName := basicAuth
		secretKey := ing.Namespace + "/" + secretName

		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleHtpasswd)
		if secretRef.Error != nil {
			nl.Warnf(l, "Error trying to get the secret %v for Ingress %v/%v: %v", secretName, ing.Namespace, ing.Name, secretRef.Error)
		}

		ingEx.SecretRefs[secrets.RefKey(secretKey, secrets.RoleHtpasswd)] = secretRef
	}

	var policies []*conf_v1.Policy
	if lbc.areCustomResourcesEnabled {
		var policyRefs []conf_v1.PolicyReference
		if orgPolicies := ingEx.Ingress.Annotations[configs.PoliciesAnnotation]; orgPolicies != "" {
			policyRefs = append(policyRefs, k8spolicies.GetPolicyRefsFromAnnotation(orgPolicies, ing.Namespace)...)
		}
		if plusPolicies := ingEx.Ingress.Annotations[configs.PoliciesAnnotationPlus]; plusPolicies != "" {
			policyRefs = append(policyRefs, k8spolicies.GetPolicyRefsFromAnnotation(plusPolicies, ing.Namespace)...)
		}
		var policyErrors []error
		policies, policyErrors = lbc.getPolicies(policyRefs, ing.Namespace)
		if len(policyErrors) > 0 {
			for _, err := range policyErrors {
				msg := fmt.Sprintf("Policy error for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
				nl.Warnf(l, "%s", msg)
				ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
			}
		}
		if err := lbc.addIngressMTLSSecretRefs(ingEx.SecretRefs, policies); err != nil {
			msg := fmt.Sprintf("Policy error for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
			nl.Warnf(l, "%s", msg)
			ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
		}
		if err := lbc.addEgressMTLSSecretRefs(ingEx.SecretRefs, policies); err != nil {
			msg := fmt.Sprintf("Policy error for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
			nl.Warnf(l, "%s", msg)
			ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
		}
		if err := lbc.addOIDCNativeSecretRefs(ingEx.SecretRefs, policies); err != nil {
			msg := fmt.Sprintf("Policy error for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
			nl.Warnf(lbc.Logger, "%s", msg)
			ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
		}
		if err := lbc.addOIDCNativeTrustedCertSecretRefs(ingEx.SecretRefs, policies); err != nil {
			msg := fmt.Sprintf("Policy error for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
			nl.Warnf(lbc.Logger, "%s", msg)
			ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
		}
	} else if ingEx.Ingress.Annotations[configs.PoliciesAnnotation] != "" || ingEx.Ingress.Annotations[configs.PoliciesAnnotationPlus] != "" {
		msg := fmt.Sprintf("Ingress %v/%v has a policies annotation but custom resources are not enabled; policies will be ignored", ing.Namespace, ing.Name)
		nl.Warnf(l, "%s", msg)
		ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
	}

	if lbc.isNginxPlus && lbc.appProtectEnabled {
		ingEx.ApPolRefs = make(map[string]*unstructured.Unstructured)
		ingEx.LogConfRefs = make(map[string]*unstructured.Unstructured)
		if err := lbc.addWAFPolicyRefs(ingEx.ApPolRefs, ingEx.LogConfRefs, policies); err != nil {
			msg := fmt.Sprintf("Policy error for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
			nl.Warnf(l, "%s", msg)
			ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
		}
	}

	if lbc.isNginxPlus {
		if jwtKey, exists := ingEx.Ingress.Annotations[configs.JWTKeyAnnotation]; exists {
			secretName := jwtKey
			secretKey := ing.Namespace + "/" + secretName

			secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleJWK)
			if secretRef.Error != nil {
				nl.Warnf(l, "Error trying to get the secret %v for Ingress %v/%v: %v", secretName, ing.Namespace, ing.Name, secretRef.Error)
			}

			ingEx.SecretRefs[secrets.RefKey(secretKey, secrets.RoleJWK)] = secretRef
		}
		if lbc.appProtectEnabled && !lbc.plmEnabled {
			if apPolicyAntn, exists := ingEx.Ingress.Annotations[configs.AppProtectPolicyAnnotation]; exists {
				policy, err := lbc.getAppProtectPolicy(ing)
				if err != nil {
					nl.Warnf(l, "Error Getting App Protect policy %v for Ingress %v/%v: %v", apPolicyAntn, ing.Namespace, ing.Name, err)
				} else {
					ingEx.AppProtectPolicy = policy
				}
			}

			if apLogConfAntn, exists := ingEx.Ingress.Annotations[configs.AppProtectLogConfAnnotation]; exists {
				logConf, err := lbc.getAppProtectLogConfAndDst(ing)
				if err != nil {
					nl.Warnf(l, "Error Getting App Protect Log Config %v for Ingress %v/%v: %v", apLogConfAntn, ing.Namespace, ing.Name, err)
				} else {
					ingEx.AppProtectLogs = logConf
				}
			}
		} else if lbc.appProtectEnabled && lbc.plmEnabled &&
			(ingEx.Ingress.Annotations[configs.AppProtectPolicyAnnotation] != "" ||
				ingEx.Ingress.Annotations[configs.AppProtectLogConfAnnotation] != "") {
			msg := fmt.Sprintf("Ingress %v/%v uses legacy App Protect annotations, which are not supported when PLM is enabled", ing.Namespace, ing.Name)
			nl.Warnf(lbc.Logger, "%s", msg)
			ingEx.PolicyWarnings = append(ingEx.PolicyWarnings, msg)
		}

		if lbc.appProtectDosEnabled {
			if dosProtectedAnnotationValue, exists := ingEx.Ingress.Annotations[configs.AppProtectDosProtectedAnnotation]; exists {
				dosResEx, err := lbc.dosConfiguration.GetValidDosEx(ing.Namespace, dosProtectedAnnotationValue)
				if err != nil {
					nl.Warnf(l, "Error Getting Dos Protected Resource %v for Ingress %v/%v: %v", dosProtectedAnnotationValue, ing.Namespace, ing.Name, err)
				}
				if dosResEx != nil {
					ingEx.DosEx = dosResEx
				}
			}
		}

		if lbc.configurator != nil && lbc.configurator.CfgParams != nil {
			ingEx.ZoneSync = lbc.configurator.CfgParams.ZoneSync.Enable
		}
	}

	// Resolve ExternalAuth trusted cert secrets for Ingress policies
	if err := lbc.addExternalAuthTrustedCertSecretRefs(ingEx.SecretRefs, policies); err != nil {
		nl.Warnf(l, "Error getting ExternalAuth trusted cert secrets for Ingress %v/%v: %v", ing.Namespace, ing.Name, err)
	}

	ingEx.Endpoints = make(map[string][]string)
	ingEx.ServiceAppProtocols = make(map[string]string)
	ingEx.HealthChecks = make(map[string]*api_v1.Probe)
	ingEx.ExternalNameSvcs = make(map[string]bool)
	ingEx.Policies = createPolicyMap(policies)
	ingEx.PodsByIP = make(map[string]configs.PodInfo)
	hasUseClusterIP := ingEx.Ingress.Annotations[configs.UseClusterIPAnnotation] == "true"

	if ing.Spec.DefaultBackend != nil {
		podEndps := []podEndpoint{}
		var external bool
		svc, err := lbc.getServiceForIngressBackend(ing.Spec.DefaultBackend, ing.Namespace)
		if err != nil {
			nl.Warnf(l, "Error getting service %v: %v", ing.Spec.DefaultBackend.Service.Name, err)
		} else {
			podEndps, external, err = lbc.getEndpointsForIngressBackend(ing.Spec.DefaultBackend, svc)
			if err == nil && external && lbc.isNginxPlus {
				ingEx.ExternalNameSvcs[svc.Name] = true
			}
		}

		if err != nil {
			nl.Warnf(l, "Error retrieving endpoints for the service %v: %v", ing.Spec.DefaultBackend.Service.Name, err)
		}

		if svc != nil && !external && hasUseClusterIP {
			if ing.Spec.DefaultBackend.Service.Port.Number == 0 {
				for _, port := range svc.Spec.Ports {
					if port.Name == ing.Spec.DefaultBackend.Service.Port.Name {
						ing.Spec.DefaultBackend.Service.Port.Number = port.Port
						break
					}
				}
			}
			endps = []string{ipv6SafeAddrPort(svc.Spec.ClusterIP, ing.Spec.DefaultBackend.Service.Port.Number)}
		} else {
			endps = getIPAddressesFromEndpoints(podEndps)
		}

		// endps is empty if there was any error before this point
		ingEx.Endpoints[ing.Spec.DefaultBackend.Service.Name+configs.GetBackendPortAsString(ing.Spec.DefaultBackend.Service.Port)] = endps

		if appProtocol := lbc.getAppProtocolForServiceBackend(svc, ing.Spec.DefaultBackend.Service.Port); appProtocol != "" {
			ingEx.ServiceAppProtocols[ing.Spec.DefaultBackend.Service.Name+configs.GetBackendPortAsString(ing.Spec.DefaultBackend.Service.Port)] = appProtocol
		}

		if lbc.isNginxPlus && lbc.isHealthCheckEnabled(ing) {
			healthCheck := lbc.getHealthChecksForIngressBackend(ing.Spec.DefaultBackend, ing.Namespace)
			if healthCheck != nil {
				ingEx.HealthChecks[ing.Spec.DefaultBackend.Service.Name+configs.GetBackendPortAsString(ing.Spec.DefaultBackend.Service.Port)] = healthCheck
			}
		}

		if (lbc.isNginxPlus && lbc.isPrometheusEnabled) || lbc.isLatencyMetricsEnabled {
			for _, endpoint := range podEndps {
				ingEx.PodsByIP[endpoint.Address] = configs.PodInfo{
					Name:         endpoint.PodName,
					MeshPodOwner: endpoint.MeshPodOwner,
				}
			}
		}
	}

	for _, rule := range ing.Spec.Rules {
		if !validHosts[rule.Host] {
			nl.Debugf(l, "Skipping host %s for Ingress %s", rule.Host, ing.Name)
			continue
		}

		// check if rule has any paths
		if rule.IngressRuleValue.HTTP == nil {
			continue
		}

		for _, path := range rule.HTTP.Paths {
			path := path // address gosec G601
			podEndps := []podEndpoint{}
			if validMinionPaths != nil && !validMinionPaths[path.Path] {
				nl.Debugf(l, "Skipping path %s for minion Ingress %s", path.Path, ing.Name)
				continue
			}

			var external bool
			svc, err := lbc.getServiceForIngressBackend(&path.Backend, ing.Namespace)
			if err != nil {
				nl.Debugf(l, "Error getting service %v: %v", &path.Backend.Service.Name, err)
			} else {
				podEndps, external, err = lbc.getEndpointsForIngressBackend(&path.Backend, svc)
				if err == nil && external && lbc.isNginxPlus {
					ingEx.ExternalNameSvcs[svc.Name] = true
				}
			}

			if err != nil {
				nl.Warnf(l, "Error retrieving endpoints for the service %v: %v", path.Backend.Service.Name, err)
			}

			if svc != nil && !external && hasUseClusterIP {
				if path.Backend.Service.Port.Number == 0 {
					for _, port := range svc.Spec.Ports {
						if port.Name == path.Backend.Service.Port.Name {
							path.Backend.Service.Port.Number = port.Port
							break
						}
					}
				}
				endps = []string{ipv6SafeAddrPort(svc.Spec.ClusterIP, path.Backend.Service.Port.Number)}
			} else {
				endps = getIPAddressesFromEndpoints(podEndps)
			}

			// endps is empty if there was any error before this point
			ingEx.Endpoints[path.Backend.Service.Name+configs.GetBackendPortAsString(path.Backend.Service.Port)] = endps

			if appProtocol := lbc.getAppProtocolForServiceBackend(svc, path.Backend.Service.Port); appProtocol != "" {
				ingEx.ServiceAppProtocols[path.Backend.Service.Name+configs.GetBackendPortAsString(path.Backend.Service.Port)] = appProtocol
			}

			// Pull active health checks from k8 api
			if lbc.isNginxPlus && lbc.isHealthCheckEnabled(ing) {
				healthCheck := lbc.getHealthChecksForIngressBackend(&path.Backend, ing.Namespace)
				if healthCheck != nil {
					ingEx.HealthChecks[path.Backend.Service.Name+configs.GetBackendPortAsString(path.Backend.Service.Port)] = healthCheck
				}
			}

			if lbc.isNginxPlus || lbc.isLatencyMetricsEnabled {
				for _, endpoint := range podEndps {
					ingEx.PodsByIP[endpoint.Address] = configs.PodInfo{
						Name:         endpoint.PodName,
						MeshPodOwner: endpoint.MeshPodOwner,
					}
				}
			}
		}
	}

	lbc.generateExternalAuthEndpoints(policies, ingEx.Endpoints)

	return ingEx
}

// nolint:gocyclo
func (lbc *LoadBalancerController) createVirtualServerEx(virtualServer *conf_v1.VirtualServer, virtualServerRoutes []*conf_v1.VirtualServerRoute, selectorMap map[string][]string) *configs.VirtualServerEx {
	virtualServerEx := configs.VirtualServerEx{
		VirtualServer:               virtualServer,
		VirtualServerSelectorRoutes: selectorMap,
		SecretRefs:                  make(map[secrets.SecretRefKey]*secrets.SecretReference),
		ApPolRefs:                   make(map[string]*unstructured.Unstructured),
		LogConfRefs:                 make(map[string]*unstructured.Unstructured),
		DosProtectedEx:              make(map[string]*configs.DosEx),
	}
	if lbc.configurator != nil && lbc.configurator.CfgParams != nil {
		virtualServerEx.ZoneSync = lbc.configurator.CfgParams.ZoneSync.Enable
	}

	l := lbc.Logger.With(logNamespaceKey, virtualServer.GetNamespace(), logKindKey, virtualServerKind, logNameKey, virtualServer.GetName())

	resource := lbc.configuration.hosts[virtualServer.Spec.Host]
	if vsc, ok := resource.(*VirtualServerConfiguration); ok {
		virtualServerEx.HTTPPort = vsc.HTTPPort
		virtualServerEx.HTTPSPort = vsc.HTTPSPort
		virtualServerEx.HTTPIPv4 = vsc.HTTPIPv4
		virtualServerEx.HTTPIPv6 = vsc.HTTPIPv6
		virtualServerEx.HTTPSIPv4 = vsc.HTTPSIPv4
		virtualServerEx.HTTPSIPv6 = vsc.HTTPSIPv6
		virtualServerEx.ChallengeRoutes = vsc.ChallengeRoutes
	}

	if virtualServer.Spec.TLS != nil && virtualServer.Spec.TLS.Secret != "" {
		scrtKey := virtualServer.Namespace + "/" + virtualServer.Spec.TLS.Secret

		scrtRef := lbc.secretStore.GetSecret(scrtKey, secrets.RoleTLS)
		if scrtRef.Error != nil {
			nl.Warnf(l, "Error trying to get the secret %v for VirtualServer %v: %v", scrtKey, virtualServer.Name, scrtRef.Error)
		}

		virtualServerEx.SecretRefs[secrets.RefKey(scrtKey, secrets.RoleTLS)] = scrtRef
	}

	policies, policyErrors := lbc.getPolicies(virtualServer.Spec.Policies, virtualServer.Namespace)
	for _, err := range policyErrors {
		nl.Warnf(l, "Error getting policy for VirtualServer %s/%s: %v", virtualServer.Namespace, virtualServer.Name, err)
	}

	err := lbc.addJWTSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting JWT secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addBasicSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting Basic Auth secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addIngressMTLSSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting IngressMTLS secret for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addEgressMTLSSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting EgressMTLS secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addJWTTrustedCertSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting JWT trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addOIDCSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting OIDC secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addOIDCNativeSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(lbc.Logger, "Error getting OIDCNative secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addOIDCNativeTrustedCertSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(lbc.Logger, "Error getting OIDCNative trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addOIDCTrustedCertSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting OIDC trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addExternalAuthTrustedCertSecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting ExternalAuth trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}
	err = lbc.addAPIKeySecretRefs(virtualServerEx.SecretRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting APIKey secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}

	err = lbc.addWAFPolicyRefs(virtualServerEx.ApPolRefs, virtualServerEx.LogConfRefs, policies)
	if err != nil {
		nl.Warnf(l, "Error getting App Protect resource for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
	}

	if virtualServer.Spec.Dos != "" {
		dosEx, err := lbc.dosConfiguration.GetValidDosEx(virtualServer.Namespace, virtualServer.Spec.Dos)
		if err != nil {
			nl.Warnf(l, "Error getting App Protect Dos resource for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}
		if dosEx != nil {
			virtualServerEx.DosProtectedEx[""] = dosEx
		}
	}

	endpoints := make(map[string][]string)
	serviceAppProtocols := make(map[string]string)
	externalNameSvcs := make(map[string]bool)
	podsByIP := make(map[string]configs.PodInfo)

	for _, u := range virtualServer.Spec.Upstreams {
		serviceNamespace, serviceName := configs.ParseServiceReference(u.Service, virtualServer.Namespace)
		endpointsKey := configs.GenerateEndpointsKey(serviceNamespace, serviceName, u.Subselector, u.Port)

		var endps []string
		if u.UseClusterIP {
			s, err := lbc.getServiceForUpstream(serviceNamespace, serviceName, u.Port)
			if err != nil {
				nl.Warnf(l, "Error getting Service for Upstream %v: %v", u.Service, err)
			} else {
				endps = append(endps, ipv6SafeAddrPort(s.Spec.ClusterIP, int32(u.Port)))
			}

		} else {
			var podEndps []podEndpoint
			var err error

			if len(u.Subselector) > 0 {
				podEndps, err = lbc.getEndpointsForSubselector(serviceNamespace, serviceName, u.Port, u.Subselector)
			} else {
				var external bool
				podEndps, external, err = lbc.getEndpointsForUpstream(serviceNamespace, serviceName, u.Port)

				if err == nil && external && lbc.isNginxPlus {
					externalNameSvcs[configs.GenerateExternalNameSvcKey(serviceNamespace, serviceName)] = true
				}
			}

			if err != nil {
				nl.Warnf(l, "Error getting Endpoints for Upstream %v: %v", u.Name, err)
			}

			endps = getIPAddressesFromEndpoints(podEndps)

			if (lbc.isNginxPlus && lbc.isPrometheusEnabled) || lbc.isLatencyMetricsEnabled {
				for _, endpoint := range podEndps {
					podsByIP[endpoint.Address] = configs.PodInfo{
						Name:         endpoint.PodName,
						MeshPodOwner: endpoint.MeshPodOwner,
					}
				}
			}
		}

		lbc.generateBackupEndpoints(l, virtualServer.Namespace, u, endpoints, externalNameSvcs)
		endpoints[endpointsKey] = endps

		if appProtocol := lbc.getAppProtocolForUpstream(serviceNamespace, serviceName, u.Port); appProtocol != "" {
			serviceAppProtocols[endpointsKey] = appProtocol
		}
	}

	for _, r := range virtualServer.Spec.Routes {
		vsRoutePolicies, policyErrors := lbc.getPolicies(r.Policies, virtualServer.Namespace)
		for _, err := range policyErrors {
			nl.Warnf(l, "Error getting policy for VirtualServer %s/%s: %v", virtualServer.Namespace, virtualServer.Name, err)
		}
		policies = append(policies, vsRoutePolicies...)

		err = lbc.addJWTSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting JWT secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}
		err = lbc.addBasicSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting Basic Auth secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}
		err = lbc.addEgressMTLSSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting EgressMTLS secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}
		err = lbc.addJWTTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting JWT trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		err = lbc.addWAFPolicyRefs(virtualServerEx.ApPolRefs, virtualServerEx.LogConfRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting WAF policies for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		if r.Dos != "" {
			routeDosEx, err := lbc.dosConfiguration.GetValidDosEx(virtualServer.Namespace, r.Dos)
			if err != nil {
				nl.Warnf(l, "Error getting App Protect Dos resource for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
			}
			virtualServerEx.DosProtectedEx[r.Path] = routeDosEx
		}

		err = lbc.addOIDCSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting OIDC secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		err = lbc.addOIDCNativeSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(lbc.Logger, "Error getting OIDCNative secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		err = lbc.addOIDCNativeTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(lbc.Logger, "Error getting OIDCNative trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		err = lbc.addOIDCTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting OIDC trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		err = lbc.addExternalAuthTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting ExternalAuth trusted cert secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

		err = lbc.addAPIKeySecretRefs(virtualServerEx.SecretRefs, vsRoutePolicies)
		if err != nil {
			nl.Warnf(l, "Error getting APIKey secrets for VirtualServer %v/%v: %v", virtualServer.Namespace, virtualServer.Name, err)
		}

	}

	for _, vsr := range virtualServerRoutes {
		for _, sr := range vsr.Spec.Subroutes {
			vsrSubroutePolicies, policyErrors := lbc.getPolicies(sr.Policies, vsr.Namespace)
			for _, err := range policyErrors {
				nl.Warnf(l, "Error getting policy for VirtualServerRoute %s/%s: %v", vsr.Namespace, vsr.Name, err)
			}
			policies = append(policies, vsrSubroutePolicies...)

			err = lbc.addJWTSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting JWT secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addBasicSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting Basic Auth secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addEgressMTLSSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting EgressMTLS secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}
			err = lbc.addJWTTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting JWT trusted cert secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addOIDCSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting OIDC secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addOIDCNativeSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(lbc.Logger, "Error getting OIDCNative secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addOIDCNativeTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(lbc.Logger, "Error getting OIDCNative trusted cert secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addOIDCTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting OIDC trusted cert secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addExternalAuthTrustedCertSecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting ExternalAuth trusted cert secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addAPIKeySecretRefs(virtualServerEx.SecretRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting APIKey secrets for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			err = lbc.addWAFPolicyRefs(virtualServerEx.ApPolRefs, virtualServerEx.LogConfRefs, vsrSubroutePolicies)
			if err != nil {
				nl.Warnf(l, "Error getting WAF policies for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
			}

			if sr.Dos != "" {
				routeDosEx, err := lbc.dosConfiguration.GetValidDosEx(vsr.Namespace, sr.Dos)
				if err != nil {
					nl.Warnf(l, "Error getting App Protect Dos resource for VirtualServerRoute %v/%v: %v", vsr.Namespace, vsr.Name, err)
				}
				virtualServerEx.DosProtectedEx[sr.Path] = routeDosEx
			}
		}

		lbc.resolveVSRUpstreamEndpoints(l, virtualServer.Namespace, vsr, endpoints, externalNameSvcs, podsByIP, serviceAppProtocols)
	}

	for _, cr := range virtualServerEx.ChallengeRoutes {
		lbc.resolveVSRUpstreamEndpoints(l, virtualServer.Namespace, cr, endpoints, externalNameSvcs, podsByIP, serviceAppProtocols)
	}

	lbc.generateExternalAuthEndpoints(policies, endpoints)

	virtualServerEx.Endpoints = endpoints
	virtualServerEx.ServiceAppProtocols = serviceAppProtocols
	virtualServerEx.VirtualServerRoutes = virtualServerRoutes
	virtualServerEx.ExternalNameSvcs = externalNameSvcs
	virtualServerEx.Policies = createPolicyMap(policies)
	virtualServerEx.PodsByIP = podsByIP

	return &virtualServerEx
}

// generateBackupEndpoints determines if backup and backup port are defined for the Upstream.
// If they are, it generates a backup server entry for the upstream. The backup Service is of type ExternalName
// and is looked up in vsNamespace, the namespace of the owning VirtualServer.
func (lbc *LoadBalancerController) generateBackupEndpoints(l *slog.Logger, vsNamespace string, u conf_v1.Upstream, endpoints map[string][]string, externalNameSvcs map[string]bool) {
	if u.Backup == "" || u.BackupPort == nil {
		return
	}
	backupEndpointsKey := configs.GenerateEndpointsKey(vsNamespace, u.Backup, u.Subselector, *u.BackupPort)
	backupEndps, external, err := lbc.getEndpointsForUpstream(vsNamespace, u.Backup, *u.BackupPort)
	if err != nil {
		nl.Warnf(l, "Error getting Endpoints for Upstream %v: %v", u.Name, err)
	}
	if err == nil && external {
		externalNameSvcs[configs.GenerateExternalNameSvcKey(vsNamespace, u.Backup)] = true
	}
	bendps := getIPAddressesFromEndpoints(backupEndps)
	endpoints[backupEndpointsKey] = bendps
}

// resolveVSRUpstreamEndpoints resolves the endpoints of every upstream of a VirtualServerRoute
// (including synthetic ACME challenge routes) and records them in the given maps.
// vsNamespace is the namespace of the owning VirtualServer, used to look up backup Services.
func (lbc *LoadBalancerController) resolveVSRUpstreamEndpoints(
	l *slog.Logger,
	vsNamespace string,
	vsr *conf_v1.VirtualServerRoute,
	endpoints map[string][]string,
	externalNameSvcs map[string]bool,
	podsByIP map[string]configs.PodInfo,
	serviceAppProtocols map[string]string,
) {
	for _, u := range vsr.Spec.Upstreams {
		serviceNamespace, serviceName := configs.ParseServiceReference(u.Service, vsr.Namespace)
		endpointsKey := configs.GenerateEndpointsKey(serviceNamespace, serviceName, u.Subselector, u.Port)

		var endps []string
		if u.UseClusterIP {
			s, err := lbc.getServiceForUpstream(serviceNamespace, serviceName, u.Port)
			if err != nil {
				nl.Warnf(l, "Error getting Service for Upstream %v: %v", u.Service, err)
			} else {
				endps = append(endps, fmt.Sprintf("%s:%d", s.Spec.ClusterIP, u.Port))
			}

		} else {
			var podEndps []podEndpoint
			var err error
			if len(u.Subselector) > 0 {
				podEndps, err = lbc.getEndpointsForSubselector(serviceNamespace, serviceName, u.Port, u.Subselector)
			} else {
				var external bool
				podEndps, external, err = lbc.getEndpointsForUpstream(serviceNamespace, serviceName, u.Port)

				if err == nil && external && lbc.isNginxPlus {
					externalNameSvcs[configs.GenerateExternalNameSvcKey(serviceNamespace, serviceName)] = true
				}
			}
			if err != nil {
				nl.Warnf(l, "Error getting Endpoints for Upstream %v: %v", u.Name, err)
			}

			endps = getIPAddressesFromEndpoints(podEndps)

			if lbc.isNginxPlus || lbc.isLatencyMetricsEnabled {
				for _, endpoint := range podEndps {
					podsByIP[endpoint.Address] = configs.PodInfo{
						Name:         endpoint.PodName,
						MeshPodOwner: endpoint.MeshPodOwner,
					}
				}
			}
		}

		lbc.generateBackupEndpoints(l, vsNamespace, u, endpoints, externalNameSvcs)
		endpoints[endpointsKey] = endps

		if appProtocol := lbc.getAppProtocolForUpstream(serviceNamespace, serviceName, u.Port); appProtocol != "" {
			serviceAppProtocols[endpointsKey] = appProtocol
		}
	}
}

func (lbc *LoadBalancerController) generateExternalAuthEndpoints(policies []*conf_v1.Policy, endpoints map[string][]string) {
	for _, p := range policies {
		if p.Spec.ExternalAuth == nil || p.Spec.ExternalAuth.AuthServiceName == "" {
			continue
		}

		ns, name := configs.ParseServiceReference(p.Spec.ExternalAuth.AuthServiceName, p.Namespace)
		svc, err := lbc.getServiceFromInformer(ns, name)
		l := lbc.Logger.With(logNamespaceKey, ns, logKindKey, serviceKind, logNameKey, name)
		if err != nil {
			nl.Warnf(l, "Error getting Service for ExternalAuth %v in policy %v/%v: %v", p.Spec.ExternalAuth.AuthServiceName, p.Namespace, p.Name, err)
			// Explicitly mark endpoint keys as empty so the warning propagates
			// to VS/VSR status. The external auth service is required; its
			// absence must surface as a user-visible warning.
			for _, port := range externalAuthFallbackPorts(p) {
				key := fmt.Sprintf("%s/%s:%d", ns, name, port)
				endpoints[key] = []string{}
			}
			continue
		}

		ports := collectAuthPorts(p, svc)
		for _, port := range ports {
			if port <= 0 || port > math.MaxUint16 {
				continue
			}
			endps, _, err := lbc.getEndpointsForUpstream(ns, name, uint16(port))
			if err != nil {
				nl.Warnf(l, "Error getting Endpoints for ExternalAuth service %v in policy %v/%v: %v", p.Spec.ExternalAuth.AuthServiceName, p.Namespace, p.Name, err)
				// Service exists but has no ready endpoints; mark empty so
				// the warning propagates to VS/VSR status.
				endpoints[fmt.Sprintf("%s/%s:%d", ns, name, port)] = []string{}
				continue
			}
			endpoints[fmt.Sprintf("%s/%s:%d", ns, name, port)] = getIPAddressesFromEndpoints(endps)
		}
	}
}

// externalAuthFallbackPorts returns the ports to use for an ExternalAuth policy
// when the referenced Service cannot be found. It uses AuthServicePorts if
// specified; otherwise it falls back to 443 (SSL) or 80 (default), matching
// the logic in virtualServerConfigurator.getExAuthServicePort.
func externalAuthFallbackPorts(p *conf_v1.Policy) []int32 {
	if len(p.Spec.ExternalAuth.AuthServicePorts) > 0 {
		ports := make([]int32, 0, len(p.Spec.ExternalAuth.AuthServicePorts))
		for _, port := range p.Spec.ExternalAuth.AuthServicePorts {
			if port > 0 && port <= math.MaxInt32 {
				ports = append(ports, int32(port))
			}
		}
		return ports
	}
	if p.Spec.ExternalAuth.SSLEnabled {
		return []int32{443}
	}
	return []int32{80}
}

// collectAuthPorts returns the list of ports to resolve for an ExternalAuth policy.
// If AuthServicePorts is specified on the policy, those are used; otherwise the ports
// are read from the Kubernetes Service definition.
func collectAuthPorts(p *conf_v1.Policy, svc *api_v1.Service) []int32 {
	if len(p.Spec.ExternalAuth.AuthServicePorts) > 0 {
		ports := make([]int32, 0, len(p.Spec.ExternalAuth.AuthServicePorts))
		for _, port := range p.Spec.ExternalAuth.AuthServicePorts {
			if port > 0 && port <= math.MaxInt32 {
				ports = append(ports, int32(port))
			}
		}
		return ports
	}
	ports := make([]int32, 0, len(svc.Spec.Ports))
	for _, port := range svc.Spec.Ports {
		ports = append(ports, port.Port)
	}
	return ports
}

func createPolicyMap(policies []*conf_v1.Policy) map[string]*conf_v1.Policy {
	result := make(map[string]*conf_v1.Policy)

	for _, p := range policies {
		key := fmt.Sprintf("%s/%s", p.Namespace, p.Name)
		result[key] = p
	}

	return result
}

func (lbc *LoadBalancerController) policyValidationConfig() validation.PolicyValidationConfig {
	cfg := validation.PolicyValidationConfig{
		IsPlus:           lbc.isNginxPlus,
		EnableOIDC:       lbc.enableOIDC,
		EnableAppProtect: lbc.appProtectEnabled,
		PageSize:         os.Getpagesize(),
	}
	if lbc.configuration != nil {
		cfg.EnableSnippets = lbc.configuration.snippetsEnabled
	}
	return cfg
}

// getAllPolicies reads nsi.policyLister directly (the informer cache), not the
// task-ordered Configuration.policies store that getPolicies below uses. That's
// deliberate: this feeds discovery only — "which resources might need
// re-rendering" (findVirtualServersUsingRatelimitScaling, the WAF/AppProtect
// cross-references in appprotect_waf.go) — never a config input. Over-inclusion
// here just triggers an idempotent re-render; under-inclusion would miss a
// needed update. getPolicies, which supplies the actual policy data a
// VirtualServer/Ingress config is generated from, must stay task-ordered — see
// the Configuration.policies field doc.
func (lbc *LoadBalancerController) getAllPolicies() []*conf_v1.Policy {
	var policies []*conf_v1.Policy

	// Validation is in-memory, so this is safe under the read lock.
	lbc.namespacedInformers.ForEach(func(nsi *namespacedInformer) {
		for _, obj := range nsi.policyLister.List() {
			pol := obj.(*conf_v1.Policy)

			l := lbc.Logger.With(logNamespaceKey, pol.Namespace, logKindKey, policyKind, logNameKey, pol.Name)
			err := validation.ValidatePolicy(pol, lbc.policyValidationConfig())
			if err != nil {
				nl.Debugf(l, "Skipping invalid Policy %s/%s: %v", pol.Namespace, pol.Name, err)
				continue
			}

			policies = append(policies, pol)
		}
	})

	return policies
}

// getPolicies resolves Policy references into Policy objects for config
// generation (VirtualServer/VirtualServerRoute/Ingress policy attachment).
// It reads Configuration.policies — a task-ordered snapshot written by
// syncPolicy — rather than the policy informer cache directly, so that a
// resource resync triggered by an unrelated task (e.g. an EndpointSlice
// event) can never observe a Policy change before its own syncPolicy task
// has processed it. See the Configuration.policies field doc for why that
// matters on NGINX Plus.
func (lbc *LoadBalancerController) getPolicies(policies []conf_v1.PolicyReference, ownerNamespace string) ([]*conf_v1.Policy, []error) {
	var result []*conf_v1.Policy
	var errors []error

	for _, p := range policies {
		polNamespace := p.Namespace
		if polNamespace == "" {
			polNamespace = ownerNamespace
		}

		policyKey := fmt.Sprintf("%s/%s", polNamespace, p.Name)

		// getNamespacedInformer still gates on the namespace being watched —
		// a distinct error from the policy simply not existing yet.
		nsi := lbc.getNamespacedInformer(polNamespace)
		if nsi == nil {
			errors = append(errors, fmt.Errorf("failed to get namespace %s", polNamespace))
			continue
		}

		policy := lbc.configuration.GetPolicy(policyKey)
		if policy == nil {
			errors = append(errors, fmt.Errorf("policy %s doesn't exist", policyKey))
			continue
		}

		if !lbc.HasCorrectIngressClass(policy) {
			errors = append(errors, fmt.Errorf("referenced policy %s has incorrect ingress class: %s (controller ingress class: %s)", policyKey, policy.Spec.IngressClass, lbc.ingressClass))
			continue
		}

		if err := validation.ValidatePolicy(policy, lbc.policyValidationConfig()); err != nil {
			errors = append(errors, fmt.Errorf("policy %s is invalid: %w", policyKey, err))
			continue
		}

		result = append(result, policy)
	}

	return result, errors
}

func (lbc *LoadBalancerController) addJWTSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.JWTAuth == nil {
			continue
		}

		if pol.Spec.JWTAuth.JwksURI != "" {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.JWTAuth.Secret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleJWK)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleJWK)] = secretRef

		if secretRef.Error != nil {
			return secretRef.Error
		}
	}

	return nil
}

func (lbc *LoadBalancerController) addBasicSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.BasicAuth == nil {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.BasicAuth.Secret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleHtpasswd)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleHtpasswd)] = secretRef

		if secretRef.Error != nil {
			return secretRef.Error
		}
	}

	return nil
}

func (lbc *LoadBalancerController) addIngressMTLSSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.IngressMTLS == nil {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.IngressMTLS.ClientCertSecret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleCA)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)] = secretRef

		return secretRef.Error
	}

	return nil
}

func (lbc *LoadBalancerController) addEgressMTLSSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.EgressMTLS == nil {
			continue
		}
		// Resolve both client and trusted CA secrets up front so policy validation and template rendering share the same inputs.
		if pol.Spec.EgressMTLS.TLSSecret != "" {
			secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.EgressMTLS.TLSSecret)
			secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleTLS)

			secretRefs[secrets.RefKey(secretKey, secrets.RoleTLS)] = secretRef

			if secretRef.Error != nil {
				return secretRef.Error
			}
		}
		if pol.Spec.EgressMTLS.TrustedCertSecret != "" {
			secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.EgressMTLS.TrustedCertSecret)
			secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleCA)

			secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)] = secretRef

			if secretRef.Error != nil {
				return secretRef.Error
			}
		}
	}

	return nil
}

func (lbc *LoadBalancerController) addJWTTrustedCertSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.JWTAuth == nil {
			continue
		}
		if pol.Spec.JWTAuth.TrustedCertSecret != "" {
			secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.JWTAuth.TrustedCertSecret)
			secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleCA)

			secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)] = secretRef

			if secretRef.Error != nil {
				return secretRef.Error
			}
		}
	}

	return nil
}

func (lbc *LoadBalancerController) addOIDCSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.OIDC == nil {
			continue
		}

		if pol.Spec.OIDC.PKCEEnable {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.OIDC.ClientSecret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleOIDC)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleOIDC)] = secretRef

		if secretRef.Error != nil {
			return secretRef.Error
		}
	}
	return nil
}

func (lbc *LoadBalancerController) addOIDCNativeSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.OIDCNative == nil || pol.Spec.OIDCNative.ClientSecret == "" {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.OIDCNative.ClientSecret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleOIDC)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleOIDC)] = secretRef

		if secretRef.Error != nil {
			return secretRef.Error
		}
	}
	return nil
}

func (lbc *LoadBalancerController) addOIDCNativeTrustedCertSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.OIDCNative == nil || pol.Spec.OIDCNative.TrustedCertSecret == "" {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.OIDCNative.TrustedCertSecret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleCA)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)] = secretRef

		if secretRef.Error != nil {
			return secretRef.Error
		}
	}
	return nil
}

func (lbc *LoadBalancerController) addOIDCTrustedCertSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.OIDC == nil {
			continue
		}
		if pol.Spec.OIDC.TrustedCertSecret != "" {
			secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.OIDC.TrustedCertSecret)
			secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleCA)

			secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)] = secretRef

			if secretRef.Error != nil {
				return secretRef.Error
			}
		}
	}

	return nil
}

func (lbc *LoadBalancerController) addExternalAuthTrustedCertSecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.ExternalAuth == nil {
			continue
		}
		if pol.Spec.ExternalAuth.TrustedCertSecret != "" {
			secretNS, secretName := configs.ParseServiceReference(pol.Spec.ExternalAuth.TrustedCertSecret, pol.Namespace)
			secretKey := fmt.Sprintf("%v/%v", secretNS, secretName)
			secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleCA)

			secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)] = secretRef

			if secretRef.Error != nil {
				return secretRef.Error
			}
		}
	}

	return nil
}

func (lbc *LoadBalancerController) addAPIKeySecretRefs(secretRefs map[secrets.SecretRefKey]*secrets.SecretReference, policies []*conf_v1.Policy) error {
	for _, pol := range policies {
		if pol.Spec.APIKey == nil {
			continue
		}

		secretKey := fmt.Sprintf("%v/%v", pol.Namespace, pol.Spec.APIKey.ClientSecret)
		secretRef := lbc.secretStore.GetSecret(secretKey, secrets.RoleAPIKey)

		secretRefs[secrets.RefKey(secretKey, secrets.RoleAPIKey)] = secretRef

		if secretRef.Error != nil {
			return secretRef.Error
		}

	}
	return nil
}

func (lbc *LoadBalancerController) getPoliciesForSecret(secretNamespace string, secretName string) ([]*conf_v1.Policy, error) {
	secretKey := fmt.Sprintf("%v/%v", secretNamespace, secretName)
	found := make(map[string]*conf_v1.Policy)

	var groups [][]interface{}
	var indexErr error
	lbc.namespacedInformers.ForEach(func(nsi *namespacedInformer) {
		if indexErr != nil || nsi.policySecretIndexer == nil {
			return
		}
		objects, err := nsi.policySecretIndexer.ByIndex(
			policySecretIndex,
			secretKey,
		)
		if err != nil {
			indexErr = err
			return
		}
		groups = append(groups, objects)
	})
	if indexErr != nil {
		return nil, fmt.Errorf(
			"failed to find policies referencing secret %s: %w",
			secretKey,
			indexErr,
		)
	}

	for _, objects := range groups {
		for _, obj := range objects {
			pol, ok := obj.(*conf_v1.Policy)
			if !ok {
				return nil, fmt.Errorf(
					"policy secret index returned unexpected object %T",
					obj,
				)
			}

			if err := validation.ValidatePolicy(
				pol,
				lbc.policyValidationConfig(),
			); err != nil {
				continue
			}

			found[pol.Namespace+"/"+pol.Name] = pol
		}
	}

	keys := slices.Sorted(maps.Keys(found))
	result := make([]*conf_v1.Policy, 0, len(keys))
	for _, key := range keys {
		result = append(result, found[key])
	}

	return result, nil
}

func (lbc *LoadBalancerController) getTransportServerBackupEndpointsAndKey(transportServer *conf_v1.TransportServer, u conf_v1.TransportServerUpstream, externalNameSvcs map[string]bool) ([]string, string) {
	backupEndpointsKey := configs.GenerateEndpointsKey(transportServer.Namespace, u.Backup, nil, *u.BackupPort)
	backupEndps, external, err := lbc.getEndpointsForUpstream(transportServer.Namespace, u.Backup, *u.BackupPort)
	if err != nil {
		nl.Warnf(lbc.Logger, "Error getting Endpoints for Upstream %v: %v", u.Name, err)
	}
	if err == nil && external {
		externalNameSvcs[configs.GenerateExternalNameSvcKey(transportServer.Namespace, u.Backup)] = true
	}
	bendps := getIPAddressesFromEndpoints(backupEndps)
	return bendps, backupEndpointsKey
}

func (lbc *LoadBalancerController) getEndpointsForUpstream(namespace string, upstreamService string, upstreamPort uint16) (endps []podEndpoint, isExternal bool, err error) {
	svc, err := lbc.getServiceForUpstream(namespace, upstreamService, upstreamPort)
	if err != nil {
		return nil, false, fmt.Errorf("error getting service %v: %w", upstreamService, err)
	}

	backend := &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: upstreamService,
			Port: networking.ServiceBackendPort{
				Number: int32(upstreamPort),
			},
		},
	}

	endps, isExternal, err = lbc.getEndpointsForIngressBackend(backend, svc)
	if err != nil {
		return nil, false, fmt.Errorf("error retrieving endpoints for the service %v: %w", upstreamService, err)
	}

	return endps, isExternal, err
}

func (lbc *LoadBalancerController) getEndpointsForSubselector(namespace string, serviceName string, servicePort uint16, subselector map[string]string) (endps []podEndpoint, err error) {
	svc, err := lbc.getServiceForUpstream(namespace, serviceName, servicePort)
	if err != nil {
		return nil, fmt.Errorf("error getting service %v: %w", serviceName, err)
	}

	var targetPort int32

	for _, port := range svc.Spec.Ports {
		if port.Port == int32(servicePort) {
			targetPort, err = lbc.getTargetPort(port, svc)
			if err != nil {
				return nil, fmt.Errorf("error determining target port for port %v in service %v: %w", servicePort, svc.Name, err)
			}
			break
		}
	}

	if targetPort == 0 {
		return nil, fmt.Errorf("no port %v in service %s", servicePort, svc.Name)
	}

	endps, err = lbc.getEndpointsForServiceWithSubselector(targetPort, subselector, svc)
	if err != nil {
		return nil, fmt.Errorf("error retrieving endpoints for the service %v: %w", serviceName, err)
	}

	return endps, err
}

func (lbc *LoadBalancerController) getEndpointsForServiceWithSubselector(targetPort int32, subselector map[string]string, svc *api_v1.Service) (endps []podEndpoint, err error) {
	var pods []*api_v1.Pod
	nsi := lbc.getNamespacedInformer(svc.Namespace)
	pods, err = nsi.podLister.ListByNamespace(svc.Namespace, labels.Merge(svc.Spec.Selector, subselector).AsSelector())
	if err != nil {
		return nil, fmt.Errorf("error getting pods in namespace %v that match the selector %v: %w", svc.Namespace, labels.Merge(svc.Spec.Selector, subselector), err)
	}

	var svcEndpointSlices []discovery_v1.EndpointSlice
	svcEndpointSlices, err = nsi.endpointSliceLister.GetServiceEndpointSlices(svc)
	if err != nil {
		nl.Debugf(lbc.Logger, "Error getting endpointslices for service %s from the cache: %v", svc.Name, err)
		return nil, err
	}

	endps = getEndpointsFromEndpointSlicesForSubselectedPods(targetPort, pods, svcEndpointSlices, func(eps []discovery_v1.Endpoint) []discovery_v1.Endpoint {
		return lbc.applyTopologyHints(svc, targetPort, eps)
	})
	return endps, nil
}

// selectEndpointSlicesForPort returns EndpointSlices that match given targetPort.
func selectEndpointSlicesForPort(targetPort int32, esx []discovery_v1.EndpointSlice) []discovery_v1.EndpointSlice {
	eps := make([]discovery_v1.EndpointSlice, 0, len(esx))
	for _, es := range esx {
		for _, p := range es.Ports {
			if p.Port == nil {
				continue
			}
			if *p.Port == targetPort {
				eps = append(eps, es)
			}
		}
	}
	return eps
}

// filterReadyEndpointsFrom returns ready Endpoints from given EndpointSlices.
func filterReadyEndpointsFrom(esx []discovery_v1.EndpointSlice) []discovery_v1.Endpoint {
	epx := make([]discovery_v1.Endpoint, 0, len(esx))
	for _, es := range esx {
		for _, e := range es.Endpoints {
			if e.Conditions.Ready == nil {
				continue
			}
			if *e.Conditions.Ready {
				epx = append(epx, e)
			}
		}
	}
	return epx
}

// filterEndpointsByTopologyHints narrows endpoints using the topology hints
// that the EndpointSlice controller populates when a Service sets
// spec.trafficDistribution. It mirrors kube-proxy's topologyModeFromHints:
//
//   - If every endpoint has a node hint and at least one is hinted for
//     nodeName, only endpoints hinted for nodeName are returned (PreferSameNode).
//   - Otherwise, if every endpoint has a zone hint and at least one is hinted
//     for zone, only endpoints hinted for zone are returned (PreferSameZone).
//   - Otherwise all endpoints are returned unchanged.
//
// Requiring hints on every endpoint matters: hints are written asynchronously,
// so a partially hinted set is a transient state, and filtering on it would
// send all traffic to whichever endpoints happened to be updated first.
//
// The endpoints passed in must be the final candidate set (ready, and already
// narrowed by any subselector) so that the fallback is evaluated against the
// endpoints that will actually be used.
//
// The returned mode is the traffic distribution that was applied
// (api_v1.ServiceTrafficDistributionPreferSameNode or PreferSameZone), or ""
// if the endpoints were returned unfiltered.
func filterEndpointsByTopologyHints(endpoints []discovery_v1.Endpoint, nodeName, zone string) (filtered []discovery_v1.Endpoint, mode string) {
	if len(endpoints) == 0 || (nodeName == "" && zone == "") {
		return endpoints, ""
	}

	allHaveNodeHints, hasEndpointForNode := true, false
	allHaveZoneHints, hasEndpointForZone := true, false

	for _, ep := range endpoints {
		if ep.Hints == nil || len(ep.Hints.ForNodes) == 0 {
			allHaveNodeHints = false
		} else if endpointHintedForNode(ep, nodeName) {
			hasEndpointForNode = true
		}
		if ep.Hints == nil || len(ep.Hints.ForZones) == 0 {
			allHaveZoneHints = false
		} else if endpointHintedForZone(ep, zone) {
			hasEndpointForZone = true
		}
	}

	switch {
	case allHaveNodeHints && hasEndpointForNode:
		return slices.DeleteFunc(slices.Clone(endpoints), func(ep discovery_v1.Endpoint) bool {
			return !endpointHintedForNode(ep, nodeName)
		}), api_v1.ServiceTrafficDistributionPreferSameNode
	case allHaveZoneHints && hasEndpointForZone:
		return slices.DeleteFunc(slices.Clone(endpoints), func(ep discovery_v1.Endpoint) bool {
			return !endpointHintedForZone(ep, zone)
		}), api_v1.ServiceTrafficDistributionPreferSameZone
	default:
		return endpoints, ""
	}
}

// applyTopologyHints applies filterEndpointsByTopologyHints for the
// controller's node and zone when -enable-topology-aware-routing is set, and
// logs the decision at debug level for Services whose endpoints carry hints.
func (lbc *LoadBalancerController) applyTopologyHints(svc *api_v1.Service, targetPort int32, endpoints []discovery_v1.Endpoint) []discovery_v1.Endpoint {
	if !lbc.topologyAwareRouting {
		return endpoints
	}

	filtered, mode := filterEndpointsByTopologyHints(endpoints, lbc.metadata.nodeName, lbc.metadata.zone)

	hinted := slices.ContainsFunc(endpoints, func(ep discovery_v1.Endpoint) bool {
		return ep.Hints != nil && (len(ep.Hints.ForNodes) > 0 || len(ep.Hints.ForZones) > 0)
	})
	if hinted {
		if mode == "" {
			mode = "none, hints ignored"
		}
		nl.Debugf(lbc.Logger, "Service %s/%s target port %d: topology mode %s (node %q, zone %q), using %d of %d ready endpoints",
			svc.Namespace, svc.Name, targetPort, mode, lbc.metadata.nodeName, lbc.metadata.zone, len(filtered), len(endpoints))
	}
	return filtered
}

func endpointHintedForNode(ep discovery_v1.Endpoint, nodeName string) bool {
	if nodeName == "" || ep.Hints == nil {
		return false
	}
	return slices.ContainsFunc(ep.Hints.ForNodes, func(fn discovery_v1.ForNode) bool { return fn.Name == nodeName })
}

func endpointHintedForZone(ep discovery_v1.Endpoint, zone string) bool {
	if zone == "" || ep.Hints == nil {
		return false
	}
	return slices.ContainsFunc(ep.Hints.ForZones, func(fz discovery_v1.ForZone) bool { return fz.Name == zone })
}

// getEndpointsFromEndpointSlicesForSubselectedPods returns the ready endpoints
// of the Service that belong to the subselected pods. applyTopology, if not
// nil, is applied after narrowing to the subselected pods, so that the "no
// endpoint for this node/zone" fallback is evaluated against the pods the
// upstream will actually use rather than the whole Service.
func getEndpointsFromEndpointSlicesForSubselectedPods(targetPort int32, pods []*api_v1.Pod, svcEndpointSlices []discovery_v1.EndpointSlice, applyTopology func([]discovery_v1.Endpoint) []discovery_v1.Endpoint) []podEndpoint {
	// Endpoints are matched to pods by IP. Several pods can share an IP (host
	// network pods on the same node), so keep all of them.
	podsByIP := make(map[string][]*api_v1.Pod, len(pods))
	for _, pod := range pods {
		podsByIP[pod.Status.PodIP] = append(podsByIP[pod.Status.PodIP], pod)
	}
	hasPod := func(addr string) bool {
		_, ok := podsByIP[addr]
		return ok
	}

	endpoints := slices.DeleteFunc(filterReadyEndpointsFrom(selectEndpointSlicesForPort(targetPort, svcEndpointSlices)), func(ep discovery_v1.Endpoint) bool {
		return !slices.ContainsFunc(ep.Addresses, hasPod)
	})
	if applyTopology != nil {
		endpoints = applyTopology(endpoints)
	}

	endpointSet := make(map[podEndpoint]struct{})
	for _, endpoint := range endpoints {
		for _, address := range endpoint.Addresses {
			for _, pod := range podsByIP[address] {
				ownerType, ownerName := getPodOwnerTypeAndName(pod)
				endpointSet[podEndpoint{
					Address: ipv6SafeAddrPort(address, targetPort),
					PodName: getPodName(endpoint.TargetRef),
					MeshPodOwner: configs.MeshPodOwner{
						OwnerType: ownerType,
						OwnerName: ownerName,
					},
				}] = struct{}{}
			}
		}
	}
	return slices.Collect(maps.Keys(endpointSet))
}

func ipv6SafeAddrPort(addr string, port int32) string {
	return net.JoinHostPort(addr, strconv.Itoa(int(port)))
}

func getPodName(pod *api_v1.ObjectReference) string {
	if pod != nil {
		return pod.Name
	}
	return ""
}

func (lbc *LoadBalancerController) getHealthChecksForIngressBackend(backend *networking.IngressBackend, namespace string) *api_v1.Probe {
	svc, err := lbc.getServiceForIngressBackend(backend, namespace)
	if err != nil {
		nl.Debugf(lbc.Logger, "Error getting service %v: %v", backend.Service.Name, err)
		return nil
	}
	svcPort := lbc.getServicePortForIngressPort(backend.Service.Port, svc)
	if svcPort == nil {
		return nil
	}
	var pods []*api_v1.Pod
	nsi := lbc.getNamespacedInformer(svc.Namespace)
	pods, err = nsi.podLister.ListByNamespace(svc.Namespace, labels.Set(svc.Spec.Selector).AsSelector())
	if err != nil {
		nl.Debugf(lbc.Logger, "Error fetching pods for namespace %v: %v", svc.Namespace, err)
		return nil
	}
	return findProbeForPods(pods, svcPort)
}

func findProbeForPods(pods []*api_v1.Pod, svcPort *api_v1.ServicePort) *api_v1.Probe {
	if len(pods) > 0 {
		pod := pods[0]
		for _, container := range pod.Spec.Containers {
			for _, port := range container.Ports {
				if compareContainerPortAndServicePort(port, *svcPort) {
					// only http ReadinessProbes are useful for us
					if container.ReadinessProbe != nil && container.ReadinessProbe.ProbeHandler.HTTPGet != nil && container.ReadinessProbe.PeriodSeconds > 0 {
						return container.ReadinessProbe
					}
				}
			}
		}
	}
	return nil
}

func compareContainerPortAndServicePort(containerPort api_v1.ContainerPort, svcPort api_v1.ServicePort) bool {
	targetPort := svcPort.TargetPort
	if (targetPort == intstr.IntOrString{}) {
		return svcPort.Port > 0 && svcPort.Port == containerPort.ContainerPort
	}
	switch targetPort.Type {
	case intstr.String:
		return targetPort.StrVal == containerPort.Name && svcPort.Protocol == containerPort.Protocol
	case intstr.Int:
		return targetPort.IntVal > 0 && targetPort.IntVal == containerPort.ContainerPort
	}
	return false
}

func (lbc *LoadBalancerController) getExternalEndpointsForIngressBackend(backend *networking.IngressBackend, svc *api_v1.Service) []podEndpoint {
	address := fmt.Sprintf("%s:%d", svc.Spec.ExternalName, backend.Service.Port.Number)
	endpoints := []podEndpoint{
		{
			Address: address,
			PodName: "",
		},
	}
	return endpoints
}

func (lbc *LoadBalancerController) getEndpointsForIngressBackend(backend *networking.IngressBackend, svc *api_v1.Service) (result []podEndpoint, isExternal bool, err error) {
	var endpointSlices []discovery_v1.EndpointSlice
	nsi := lbc.getNamespacedInformer(svc.Namespace)
	if nsi == nil {
		err = fmt.Errorf("namespace %s is not watched", svc.Namespace)
	} else {
		endpointSlices, err = nsi.endpointSliceLister.GetServiceEndpointSlices(svc)
	}
	if err != nil {
		if svc.Spec.Type == api_v1.ServiceTypeExternalName {
			if !lbc.isNginxPlus {
				return nil, false, fmt.Errorf("type ExternalName Services feature is only available in NGINX Plus")
			}
			result = lbc.getExternalEndpointsForIngressBackend(backend, svc)
			return result, true, nil
		}
		nl.Debugf(lbc.Logger, "Error getting endpoints for service %s from the cache: %v", svc.Name, err)
		return nil, false, err
	}

	result, err = lbc.getEndpointsForPortFromEndpointSlices(endpointSlices, backend.Service.Port, svc)
	if err != nil {
		nl.Debugf(lbc.Logger, "Error getting endpointslices for service %s port %v: %v", svc.Name, configs.GetBackendPortAsString(backend.Service.Port), err)
		return nil, false, err
	}
	return result, false, nil
}

func (lbc *LoadBalancerController) getEndpointsForPortFromEndpointSlices(endpointSlices []discovery_v1.EndpointSlice, backendPort networking.ServiceBackendPort, svc *api_v1.Service) ([]podEndpoint, error) {
	var targetPort int32
	var err error

	for _, port := range svc.Spec.Ports {
		if (backendPort.Name == "" && port.Port == backendPort.Number) || port.Name == backendPort.Name {
			targetPort, err = lbc.getTargetPort(port, svc)
			if err != nil {
				return nil, fmt.Errorf("error determining target port for port %v in Ingress: %w", backendPort, err)
			}
			break
		}
	}

	if targetPort == 0 {
		return nil, fmt.Errorf("no port %v in service %s", backendPort, svc.Name)
	}

	makePodEndpoints := func(port int32, epx []discovery_v1.Endpoint) []podEndpoint {
		endpointSet := make(map[podEndpoint]struct{})

		for _, ep := range epx {
			for _, addr := range ep.Addresses {
				address := ipv6SafeAddrPort(addr, port)
				podEndpoint := podEndpoint{
					Address: address,
				}
				if ep.TargetRef != nil {
					parentType, parentName := lbc.getPodOwnerTypeAndNameFromAddress(ep.TargetRef.Namespace, ep.TargetRef.Name)
					podEndpoint.OwnerType = parentType
					podEndpoint.OwnerName = parentName
					podEndpoint.PodName = ep.TargetRef.Name
				}
				endpointSet[podEndpoint] = struct{}{}
			}
		}
		return slices.Collect(maps.Keys(endpointSet))
	}

	readyEndpoints := filterReadyEndpointsFrom(selectEndpointSlicesForPort(targetPort, endpointSlices))
	endpoints := makePodEndpoints(targetPort, lbc.applyTopologyHints(svc, targetPort, readyEndpoints))
	if len(endpoints) == 0 {
		return nil, fmt.Errorf("no endpointslices for target port %v in service %s", targetPort, svc.Name)
	}
	return endpoints, nil
}

func (lbc *LoadBalancerController) getPodOwnerTypeAndNameFromAddress(ns, name string) (parentType, parentName string) {
	var obj interface{}
	var exists bool
	var err error

	nsi := lbc.getNamespacedInformer(ns)
	if nsi == nil {
		return "", ""
	}
	obj, exists, err = nsi.podLister.GetByKey(fmt.Sprintf("%s/%s", ns, name))
	if err != nil {
		nl.Warnf(lbc.Logger, "could not get pod by key %s/%s: %v", ns, name, err)
		return "", ""
	}
	if exists {
		pod := obj.(*api_v1.Pod)
		return getPodOwnerTypeAndName(pod)
	}
	return "", ""
}

func getPodOwnerTypeAndName(pod *api_v1.Pod) (parentType, parentName string) {
	parentType = "deployment"
	for _, owner := range pod.GetOwnerReferences() {
		parentName = owner.Name
		if owner.Controller != nil && *owner.Controller {
			if owner.Kind == "StatefulSet" || owner.Kind == "DaemonSet" {
				parentType = strings.ToLower(owner.Kind)
			}
			if owner.Kind == "ReplicaSet" && strings.HasSuffix(owner.Name, pod.Labels["pod-template-hash"]) {
				parentName = strings.TrimSuffix(owner.Name, "-"+pod.Labels["pod-template-hash"])
			}
		}
	}
	return parentType, parentName
}

func (lbc *LoadBalancerController) getServicePortForIngressPort(backendPort networking.ServiceBackendPort, svc *api_v1.Service) *api_v1.ServicePort {
	for _, port := range svc.Spec.Ports {
		if (backendPort.Name == "" && port.Port == backendPort.Number) || port.Name == backendPort.Name {
			return &port
		}
	}
	return nil
}

// getAppProtocolForServiceBackend returns the appProtocol of the Service port selected by
// backendPort, or "" when the Service is nil, the port does not exist, or appProtocol is unset.
// The value is used to infer the upstream HTTP version: "kubernetes.io/h2c" implies HTTP/2.
func (lbc *LoadBalancerController) getAppProtocolForServiceBackend(svc *api_v1.Service, backendPort networking.ServiceBackendPort) string {
	if svc == nil {
		return ""
	}
	svcPort := lbc.getServicePortForIngressPort(backendPort, svc)
	if svcPort == nil || svcPort.AppProtocol == nil {
		return ""
	}
	return *svcPort.AppProtocol
}

// getAppProtocolForUpstream returns the appProtocol of the Service port backing a
// VirtualServer or VirtualServerRoute upstream, or "" when it cannot be determined.
func (lbc *LoadBalancerController) getAppProtocolForUpstream(namespace string, serviceName string, port uint16) string {
	svc, err := lbc.getServiceForUpstream(namespace, serviceName, port)
	if err != nil {
		return ""
	}
	return lbc.getAppProtocolForServiceBackend(svc, networking.ServiceBackendPort{Number: int32(port)})
}

func (lbc *LoadBalancerController) getTargetPort(svcPort api_v1.ServicePort, svc *api_v1.Service) (int32, error) {
	if (svcPort.TargetPort == intstr.IntOrString{}) {
		return svcPort.Port, nil
	}

	if svcPort.TargetPort.Type == intstr.Int {
		return int32(svcPort.TargetPort.IntValue()), nil
	}

	var pods []*api_v1.Pod
	var err error
	nsi := lbc.getNamespacedInformer(svc.Namespace)
	if nsi == nil {
		return 0, fmt.Errorf("namespace %s is not watched", svc.Namespace)
	}
	pods, err = nsi.podLister.ListByNamespace(svc.Namespace, labels.Set(svc.Spec.Selector).AsSelector())
	if err != nil {
		return 0, fmt.Errorf("error getting pod information: %w", err)
	}

	if len(pods) == 0 {
		return 0, fmt.Errorf("no pods of service %s", svc.Name)
	}

	pod := pods[0]

	portNum, err := findPort(pod, svcPort)
	if err != nil {
		return 0, fmt.Errorf("error finding named port %v in pod %s: %w", svcPort, pod.Name, err)
	}

	return portNum, nil
}

func (lbc *LoadBalancerController) getServiceForUpstream(namespace string, upstreamService string, upstreamPort uint16) (*api_v1.Service, error) {
	backend := &networking.IngressBackend{
		Service: &networking.IngressServiceBackend{
			Name: upstreamService,
			Port: networking.ServiceBackendPort{
				Number: int32(upstreamPort),
			},
		},
	}
	return lbc.getServiceForIngressBackend(backend, namespace)
}

func (lbc *LoadBalancerController) getServiceForIngressBackend(backend *networking.IngressBackend, namespace string) (*api_v1.Service, error) {
	svcKey := namespace + "/" + backend.Service.Name
	var svcObj interface{}
	var svcExists bool
	var err error

	nsi := lbc.getNamespacedInformer(namespace)
	if nsi == nil {
		return nil, fmt.Errorf("namespace %s is not watched", namespace)
	}
	svcObj, svcExists, err = nsi.svcLister.GetByKey(svcKey)
	if err != nil {
		return nil, err
	}

	if svcExists {
		return svcObj.(*api_v1.Service), nil
	}

	return nil, fmt.Errorf("service %s doesn't exist", svcKey)
}

// getServiceFromInformer retrieves a Service from the informer cache by namespace and name.
// This should be used instead of direct Kubernetes API calls for consistency and reliability.
func (lbc *LoadBalancerController) getServiceFromInformer(namespace, serviceName string) (*api_v1.Service, error) {
	nsi := lbc.getNamespacedInformer(namespace)
	if nsi == nil {
		return nil, fmt.Errorf("namespace %s is not watched", namespace)
	}

	svcKey := namespace + "/" + serviceName
	svcObj, svcExists, err := nsi.svcLister.GetByKey(svcKey)
	if err != nil {
		return nil, err
	}

	if !svcExists {
		return nil, fmt.Errorf("service %s doesn't exist", svcKey)
	}

	return svcObj.(*api_v1.Service), nil
}

// HasCorrectIngressClass checks if resource ingress class annotation (if exists) or ingressClass string for VS/VSR is matching with Ingress Controller class
func (lbc *LoadBalancerController) HasCorrectIngressClass(obj interface{}) bool {
	var class string
	switch obj := obj.(type) {
	case *conf_v1.VirtualServer:
		class = obj.Spec.IngressClass
	case *conf_v1.VirtualServerRoute:
		class = obj.Spec.IngressClass
	case *conf_v1.TransportServer:
		class = obj.Spec.IngressClass
	case *conf_v1.Policy:
		class = obj.Spec.IngressClass
	case *networking.Ingress:
		class = obj.Annotations[ingressClassKey]
		if class == "" && obj.Spec.IngressClassName != nil {
			class = *obj.Spec.IngressClassName
		} else if class != "" {
			// the annotation takes precedence over the field
			nl.Warnf(lbc.Logger, "Using the DEPRECATED annotation 'kubernetes.io/ingress.class'. The 'ingressClassName' field will be ignored.")
		}
		return class == lbc.ingressClass

	default:
		return false
	}

	return class == lbc.ingressClass || class == ""
}

// isHealthCheckEnabled checks if health checks are enabled so we can only query pods if enabled.
func (lbc *LoadBalancerController) isHealthCheckEnabled(ing *networking.Ingress) bool {
	if healthCheckEnabled, exists, err := configs.GetMapKeyAsBool(ing.Annotations, "nginx.com/health-checks", ing); exists {
		if err != nil {
			nl.Error(lbc.Logger, err)
		}
		return healthCheckEnabled
	}
	return false
}

func formatWarningMessages(w []string) string {
	return strings.Join(w, "; ")
}

// appendEventDetail adds detail to msg, separated by "; " only when msg already has content.
func appendEventDetail(msg, detail string) string {
	if msg == "" {
		return detail
	}
	return msg + "; " + detail
}

// IsNginxReady returns ready status of NGINX
func (lbc *LoadBalancerController) IsNginxReady() bool {
	return lbc.isNginxReady
}

func isWeightOnlyVSDiff(prev, cur *conf_v1.VirtualServer) bool {
	prevZeroed := prev.DeepCopy()
	curZeroed := cur.DeepCopy()
	zeroOutVirtualServerSplitWeights(prevZeroed)
	zeroOutVirtualServerSplitWeights(curZeroed)
	return reflect.DeepEqual(prevZeroed.Spec, curZeroed.Spec)
}

func isWeightOnlyVSRDiff(prev, cur *conf_v1.VirtualServerRoute) bool {
	prevZeroed := prev.DeepCopy()
	curZeroed := cur.DeepCopy()
	zeroOutVirtualServerRouteSplitWeights(prevZeroed)
	zeroOutVirtualServerRouteSplitWeights(curZeroed)
	return reflect.DeepEqual(prevZeroed.Spec, curZeroed.Spec)
}

func computeVSWeightUpdates(prev, cur *conf_v1.VirtualServer) []configs.WeightUpdate {
	if !routesShapeMatch(prev.Spec.Routes, cur.Spec.Routes) {
		return nil
	}
	return appendRouteWeightUpdates(nil, prev.Spec.Routes, cur.Spec.Routes, configs.NewVSVariableNamer(cur), 0)
}

func computeVSRWeightUpdates(prev, cur *conf_v1.VirtualServerRoute, startingIndex int, namer *configs.VariableNamer) []configs.WeightUpdate {
	if !routesShapeMatch(prev.Spec.Subroutes, cur.Spec.Subroutes) {
		return nil
	}
	return appendRouteWeightUpdates(nil, prev.Spec.Subroutes, cur.Spec.Subroutes, namer, startingIndex)
}

// routesShapeMatch reports whether two route slices have identical
// match-and-split structure. The weight-update walks below index the two
// slices positionally, so a shape mismatch would panic the sync goroutine
// instead of falling back to a full reload; this is the guard that prevents
// that.
func routesShapeMatch(oldRoutes, newRoutes []conf_v1.Route) bool {
	if len(oldRoutes) != len(newRoutes) {
		return false
	}
	for i := range newRoutes {
		if len(oldRoutes[i].Matches) != len(newRoutes[i].Matches) {
			return false
		}
		if len(oldRoutes[i].Splits) != len(newRoutes[i].Splits) {
			return false
		}
		for j := range newRoutes[i].Matches {
			if len(oldRoutes[i].Matches[j].Splits) != len(newRoutes[i].Matches[j].Splits) {
				return false
			}
		}
	}
	return true
}

// hasTwoWaySplitWeightChanges reports whether any 2-way split's weights
// actually differ between the two route slices. A weight-only spec diff
// (see isWeightOnlyVSDiff / isWeightOnlyVSRDiff) is not the same thing as a
// weight change: two specs can be weight-only-equal and yet identical, which
// happens whenever a resource is synced for a reason other than its own
// weights.
func hasTwoWaySplitWeightChanges(prevRoutes, curRoutes []conf_v1.Route) bool {
	if !routesShapeMatch(prevRoutes, curRoutes) {
		return false
	}

	for i, curRoute := range curRoutes {
		prevRoute := prevRoutes[i]

		for j, curMatch := range curRoute.Matches {
			prevMatch := prevRoute.Matches[j]
			if len(curMatch.Splits) == 2 &&
				(curMatch.Splits[0].Weight != prevMatch.Splits[0].Weight ||
					curMatch.Splits[1].Weight != prevMatch.Splits[1].Weight) {
				return true
			}
		}

		if len(curRoute.Splits) == 2 &&
			(curRoute.Splits[0].Weight != prevRoute.Splits[0].Weight ||
				curRoute.Splits[1].Weight != prevRoute.Splits[1].Weight) {
			return true
		}
	}

	return false
}

func appendRouteWeightUpdates(updates []configs.WeightUpdate, prevRoutes, curRoutes []conf_v1.Route, namer *configs.VariableNamer, splitClientsIndex int) []configs.WeightUpdate {
	for i, routeNew := range curRoutes {
		routeOld := prevRoutes[i]
		for j, matchNew := range routeNew.Matches {
			matchOld := routeOld.Matches[j]
			if len(matchNew.Splits) == 2 {
				if matchNew.Splits[0].Weight != matchOld.Splits[0].Weight || matchNew.Splits[1].Weight != matchOld.Splits[1].Weight {
					updates = append(updates, configs.WeightUpdate{
						Zone:  namer.GetNameOfKeyvalZoneForSplitClientIndex(splitClientsIndex),
						Key:   namer.GetNameOfKeyvalKeyForSplitClientIndex(splitClientsIndex),
						Value: namer.GetNameOfKeyOfMapForWeights(splitClientsIndex, matchNew.Splits[0].Weight, matchNew.Splits[1].Weight),
					})
				}
				splitClientsIndex += splitClientAmountWhenWeightChangesDynamicReload
			} else if len(matchNew.Splits) > 0 {
				splitClientsIndex++
			}
		}
		if len(routeNew.Splits) == 2 {
			if routeNew.Splits[0].Weight != routeOld.Splits[0].Weight || routeNew.Splits[1].Weight != routeOld.Splits[1].Weight {
				updates = append(updates, configs.WeightUpdate{
					Zone:  namer.GetNameOfKeyvalZoneForSplitClientIndex(splitClientsIndex),
					Key:   namer.GetNameOfKeyvalKeyForSplitClientIndex(splitClientsIndex),
					Value: namer.GetNameOfKeyOfMapForWeights(splitClientsIndex, routeNew.Splits[0].Weight, routeNew.Splits[1].Weight),
				})
			}
			splitClientsIndex += splitClientAmountWhenWeightChangesDynamicReload
		} else if len(routeNew.Splits) > 0 {
			splitClientsIndex++
		}
	}
	return updates
}

// getStartingSplitClientsIndex returns the split_clients index that vsr's
// first subroute occupies within vsEx's overall sequence: the referencing
// VirtualServer's own routes first, then every VirtualServerRoute ahead of vsr
// in vsEx.VirtualServerRoutes.
func getStartingSplitClientsIndex(vsr *conf_v1.VirtualServerRoute, vsEx *configs.VirtualServerEx) int {
	var startingSplitClientsIndex int

	for _, r := range vsEx.VirtualServer.Spec.Routes {
		for _, match := range r.Matches {
			if len(match.Splits) == 2 {
				startingSplitClientsIndex += splitClientAmountWhenWeightChangesDynamicReload
			} else if len(match.Splits) > 0 {
				startingSplitClientsIndex++
			}
		}
		if len(r.Splits) == 2 {
			startingSplitClientsIndex += splitClientAmountWhenWeightChangesDynamicReload
		} else if len(r.Splits) > 0 {
			startingSplitClientsIndex++
		}

	}

	target := getResourceKey(&vsr.ObjectMeta)

	for _, vsRoute := range vsEx.VirtualServerRoutes {
		// Compare namespace/name, not name alone. A VirtualServer can
		// reference VirtualServerRoutes in other namespaces, and routeSelector
		// matches across all of them, so this list can hold two VSRs with the
		// same name. Stopping at the first name match would return another
		// VSR's offset and send weight updates to its keyval zone.
		if getResourceKey(&vsRoute.ObjectMeta) == target {
			return startingSplitClientsIndex
		}
		for _, r := range vsRoute.Spec.Subroutes {
			for _, match := range r.Matches {
				if len(match.Splits) == 2 {
					startingSplitClientsIndex += splitClientAmountWhenWeightChangesDynamicReload
				} else if len(match.Splits) > 0 {
					startingSplitClientsIndex++
				}
			}
			if len(r.Splits) == 2 {
				startingSplitClientsIndex += splitClientAmountWhenWeightChangesDynamicReload
			} else if len(r.Splits) > 0 {
				startingSplitClientsIndex++
			}
		}
	}

	return startingSplitClientsIndex
}

func (lbc *LoadBalancerController) createCombinedDeploymentHeadlessServiceName() string {
	owner := lbc.metadata.pod.ObjectMeta.OwnerReferences[0]
	name := owner.Name
	if strings.ToLower(owner.Kind) == "replicaset" {
		if dash := strings.LastIndex(name, "-"); dash != -1 {
			name = name[:dash] // Remove hash
		}
	}
	combinedDeployment := fmt.Sprintf("%s-%s", name, strings.ToLower(owner.Kind))
	return combinedDeployment
}

func (lbc *LoadBalancerController) isPodMarkedForDeletion() bool {
	// Check if the controller is shutting down
	if lbc.ShuttingDown {
		nl.Debugf(lbc.Logger, "SIGTERM already received, controller is shutting down")
		return true
	}
	podName := lbc.metadata.pod.Name
	podNamespace := lbc.metadata.pod.Namespace
	pod, err := lbc.client.CoreV1().Pods(podNamespace).Get(context.Background(), podName, meta_v1.GetOptions{})
	if err == nil && pod.DeletionTimestamp != nil {
		l := lbc.Logger.With(logNamespaceKey, podNamespace, logKindKey, "Pod", logNameKey, podName)
		nl.Debugf(l, "Pod %s/%s is marked for deletion", podNamespace, podName)
		return true
	}

	return false
}

// watchErrorTracker reports forbidden list and watch errors once per informer
// until it completes a list. State belongs to the informer so a replacement
// informer, for example when a namespace is re-watched, starts with a clean state.
type watchErrorTracker struct {
	logger *slog.Logger
}

func newWatchErrorTracker(logger *slog.Logger) *watchErrorTracker {
	return &watchErrorTracker{logger: logger}
}

type watchErrorState struct {
	reported atomic.Bool
}

func (s *watchErrorState) shouldReport() bool {
	return s.reported.CompareAndSwap(false, true)
}

func (s *watchErrorState) reset() {
	s.reported.Store(false)
}

func (t *watchErrorTracker) handler(resource schema.GroupResource, namespace string, state *watchErrorState) cache.WatchErrorHandlerWithContext {
	if state == nil {
		state = &watchErrorState{}
	}
	return func(ctx context.Context, r *cache.Reflector, err error) {
		if !apierrors.IsForbidden(err) {
			cache.DefaultWatchErrorHandler(ctx, r, err)
			return
		}
		if state.shouldReport() {
			nl.Errorf(t.logger, "missing permission: list and watch %s in %s; check the Role or ClusterRole bound to the NIC ServiceAccount: %v",
				resource.String(), namespaceDescription(namespace), err)
		}
	}
}

// setWatchErrorHandler must run before the informer starts. A nil tracker
// leaves client-go's default handler in place.
func (t *watchErrorTracker) setWatchErrorHandler(informer cache.SharedIndexInformer, resource schema.GroupResource, namespace string, state *watchErrorState) error {
	if t == nil {
		return nil
	}
	return informer.SetWatchErrorHandlerWithContext(t.handler(resource, namespace, state))
}

func namespaceDescription(namespace string) string {
	if namespace == "" {
		return "all namespaces"
	}
	return "namespace " + namespace
}

type listResult interface {
	runtime.Object
	GetContinue() string
}

type resourceListWatcher[L listResult] interface {
	List(ctx context.Context, opts meta_v1.ListOptions) (L, error)
	Watch(ctx context.Context, opts meta_v1.ListOptions) (watch.Interface, error)
}

// observeList reports a completed list even if its resource version is unchanged.
// client-go's pager calls List for each page; only the final page completes the list.
func observeList[L listResult](
	ctx context.Context,
	listFn func(context.Context, meta_v1.ListOptions) (L, error),
	opts meta_v1.ListOptions,
	onListComplete func(),
) (L, error) {
	list, err := listFn(ctx, opts)
	if err == nil && onListComplete != nil && list.GetContinue() == "" {
		onListComplete()
	}
	return list, err
}

// A WatchList completes its list at the initial-events-end bookmark. An
// ordinary watch can reconnect without listing and does not re-arm reporting.
func observeWatch(
	ctx context.Context,
	watchFn func(context.Context, meta_v1.ListOptions) (watch.Interface, error),
	opts meta_v1.ListOptions,
	onListComplete func(),
) (watch.Interface, error) {
	w, err := watchFn(ctx, opts)
	if err == nil && w != nil && onListComplete != nil && opts.SendInitialEvents != nil && *opts.SendInitialEvents {
		return newWatchListObserver(w, onListComplete), nil
	}
	return w, err
}

type watchListObserver struct {
	inner    watch.Interface
	out      chan watch.Event
	stopped  chan struct{}
	stopOnce sync.Once
}

func newWatchListObserver(inner watch.Interface, onListComplete func()) watch.Interface {
	w := &watchListObserver{
		inner:   inner,
		out:     make(chan watch.Event),
		stopped: make(chan struct{}),
	}
	go w.run(onListComplete)
	return w
}

func (w *watchListObserver) ResultChan() <-chan watch.Event {
	return w.out
}

func (w *watchListObserver) Stop() {
	w.stopOnce.Do(func() {
		close(w.stopped)
		w.inner.Stop()
	})
}

func (w *watchListObserver) run(onListComplete func()) {
	defer close(w.out)
	observed := false
	for {
		select {
		case <-w.stopped:
			return
		case event, ok := <-w.inner.ResultChan():
			if !ok {
				return
			}
			if !observed && isInitialEventsEndBookmark(event) {
				select {
				case <-w.stopped:
					return
				default:
				}
				observed = true
				onListComplete()
			}
			select {
			case w.out <- event:
			case <-w.stopped:
				return
			}
		}
	}
}

func isInitialEventsEndBookmark(event watch.Event) bool {
	if event.Type != watch.Bookmark || event.Object == nil {
		return false
	}
	accessor, err := meta.Accessor(event.Object)
	if err != nil {
		return false
	}
	return accessor.GetAnnotations()[meta_v1.InitialEventsAnnotationKey] == "true"
}

func newObservedInformer[L listResult](
	lw resourceListWatcher[L],
	client any,
	exampleObj runtime.Object,
	resyncPeriod time.Duration,
	tweakListOptions func(*meta_v1.ListOptions),
	onListComplete func(),
) cache.SharedIndexInformer {
	listerWatcher := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, opts meta_v1.ListOptions) (runtime.Object, error) {
			if tweakListOptions != nil {
				tweakListOptions(&opts)
			}
			return observeList(ctx, lw.List, opts, onListComplete)
		},
		WatchFuncWithContext: func(ctx context.Context, opts meta_v1.ListOptions) (watch.Interface, error) {
			if tweakListOptions != nil {
				tweakListOptions(&opts)
			}
			return observeWatch(ctx, lw.Watch, opts, onListComplete)
		},
	}
	return cache.NewSharedIndexInformerWithOptions(
		cache.ToListWatcherWithWatchListSemantics(listerWatcher, client),
		exampleObj,
		cache.SharedIndexInformerOptions{
			ResyncPeriod: resyncPeriod,
			Indexers:     cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
		},
	)
}

func newCoreInformer[L listResult](
	nsi *namespacedInformer,
	factory informers.SharedInformerFactory,
	exampleObj runtime.Object,
	resource schema.GroupResource,
	tweakListOptions func(*meta_v1.ListOptions),
	listWatcher func(kubernetes.Interface, string) resourceListWatcher[L],
) (cache.SharedIndexInformer, error) {
	state := &watchErrorState{}
	informer := factory.InformerFor(exampleObj, func(client kubernetes.Interface, resyncPeriod time.Duration) cache.SharedIndexInformer {
		return newObservedInformer(listWatcher(client, nsi.namespace), client, exampleObj, resyncPeriod, tweakListOptions, state.reset)
	})
	if err := nsi.setWatchErrorHandler(informer, resource, state); err != nil {
		return nil, err
	}
	return informer, nil
}

func newConfInformer[L listResult](
	nsi *namespacedInformer,
	exampleObj runtime.Object,
	resource schema.GroupResource,
	listWatcher func(k8s_nginx.Interface, string) resourceListWatcher[L],
) (cache.SharedIndexInformer, error) {
	state := &watchErrorState{}
	informer := nsi.confSharedInformerFactory.InformerFor(exampleObj, func(client k8s_nginx.Interface, resyncPeriod time.Duration) cache.SharedIndexInformer {
		return newObservedInformer(listWatcher(client, nsi.namespace), client, exampleObj, resyncPeriod, nil, state.reset)
	})
	if err := nsi.setWatchErrorHandler(informer, resource, state); err != nil {
		return nil, err
	}
	return informer, nil
}

// Each dynamic client wrapper is used by one namespace's informer factory
// or by the IngressLink informer. State is shared only within each resource.
type observedDynamicClient struct {
	inner  dynamic.Interface
	mu     sync.Mutex
	states map[schema.GroupVersionResource]*watchErrorState
}

func newObservedDynamicClient(inner dynamic.Interface) *observedDynamicClient {
	return &observedDynamicClient{
		inner:  inner,
		states: make(map[schema.GroupVersionResource]*watchErrorState),
	}
}

func (c *observedDynamicClient) stateFor(gvr schema.GroupVersionResource) *watchErrorState {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.states[gvr]
	if !ok {
		s = &watchErrorState{}
		c.states[gvr] = s
	}
	return s
}

func (c *observedDynamicClient) IsWatchListSemanticsUnSupported() bool {
	return watchlist.DoesClientNotSupportWatchListSemantics(c.inner)
}

func (c *observedDynamicClient) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &observedNamespaceableResource{
		NamespaceableResourceInterface: c.inner.Resource(resource),
		onListComplete:                 c.stateFor(resource).reset,
	}
}

type observedNamespaceableResource struct {
	dynamic.NamespaceableResourceInterface
	onListComplete func()
}

// Dynamic informers call Namespace even for an all-namespaces watch.
func (r *observedNamespaceableResource) Namespace(ns string) dynamic.ResourceInterface {
	return &observedDynamicResource{
		ResourceInterface: r.NamespaceableResourceInterface.Namespace(ns),
		onListComplete:    r.onListComplete,
	}
}

type observedDynamicResource struct {
	dynamic.ResourceInterface
	onListComplete func()
}

func (r *observedDynamicResource) List(ctx context.Context, opts meta_v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return observeList(ctx, r.ResourceInterface.List, opts, r.onListComplete)
}

func (r *observedDynamicResource) Watch(ctx context.Context, opts meta_v1.ListOptions) (watch.Interface, error) {
	return observeWatch(ctx, r.ResourceInterface.Watch, opts, r.onListComplete)
}
