package configs

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	nl "github.com/nginx/kubernetes-ingress/internal/logger"
	"github.com/nginx/kubernetes-ingress/internal/nginx"
	"github.com/nginx/kubernetes-ingress/internal/nsutils"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	nginx502Server             = "unix:/var/lib/nginx/nginx-502-server.sock"
	internalLocationPrefix     = "internal_location_"
	nginx418Server             = "unix:/var/lib/nginx/nginx-418-server.sock"
	specContext                = "spec"
	routeContext               = "route"
	subRouteContext            = "subroute"
	keyvalZoneBasePath         = "/etc/nginx/state_files"
	splitClientsKeyValZoneSize = "100k"
	// splitClientAmountWhenWeightChangesDynamicReload is how far a
	// split_clients index advances per 2-way split when
	// DynamicWeightChangesReload is on. It must match the `i <= 100` loop
	// bound in generateSplitsForWeightChangesDynamicReload (the real ground
	// truth) and its duplicate in internal/k8s/controller.go, or dynamic
	// weight updates target the wrong keyval zone. Changing one without the
	// others is not a compile error.
	splitClientAmountWhenWeightChangesDynamicReload = 101
	defaultLogOutput                                = "syslog:server=localhost:514"
	// oidcNativeSessionZoneSize is the shared memory allocated to each
	// auto-generated OIDCNative session store keyval zone.
	oidcNativeSessionZoneSize = "10m"
	// oidcNativeSessionSyncDefaultTimeout is the fallback timeout applied to
	// the session store keyval zone when zone-sync is enabled and the user
	// hasn't set sessionTimeout on the policy. NGINX Plus requires `timeout=`
	// whenever `sync` is on.
	oidcNativeSessionSyncDefaultTimeout = "8h"
)

var grpcConflictingErrors = map[int]bool{
	400: true,
	401: true,
	403: true,
	404: true,
	405: true,
	408: true,
	413: true,
	414: true,
	415: true,
	426: true,
	429: true,
	495: true,
	496: true,
	497: true,
	500: true,
	501: true,
	502: true,
	503: true,
	504: true,
}

var incompatibleLBMethodsForSlowStart = map[string]bool{
	"random":                          true,
	"ip_hash":                         true,
	"random two":                      true,
	"random two least_conn":           true,
	"random two least_time=header":    true,
	"random two least_time=last_byte": true,
}

// MeshPodOwner contains the type and name of the K8s resource that owns the pod.
// This owner information is needed for NGINX Service Mesh metrics.
type MeshPodOwner struct {
	// OwnerType is one of the following: statefulset, daemonset, deployment.
	OwnerType string
	// OwnerName is the name of the statefulset, daemonset, or deployment.
	OwnerName string
}

// PodInfo contains the name of the Pod and the MeshPodOwner information
// which is used for NGINX Service Mesh metrics.
type PodInfo struct {
	Name string
	MeshPodOwner
}

// VirtualServerEx holds a VirtualServer along with the resources that are referenced in this VirtualServer.
type VirtualServerEx struct {
	VirtualServer *conf_v1.VirtualServer
	HTTPPort      int
	HTTPSPort     int
	HTTPIPv4      string
	HTTPIPv6      string
	HTTPSIPv4     string
	HTTPSIPv6     string
	Endpoints     map[string][]string
	// ServiceAppProtocols holds the appProtocol of the Service port backing each upstream,
	// keyed identically to Endpoints. Absent or unset appProtocols are not stored.
	ServiceAppProtocols         map[string]string
	VirtualServerRoutes         []*conf_v1.VirtualServerRoute
	VirtualServerSelectorRoutes map[string][]string
	ExternalNameSvcs            map[string]bool
	Policies                    map[string]*conf_v1.Policy
	PodsByIP                    map[string]PodInfo
	SecretRefs                  map[secrets.SecretRefKey]*secrets.SecretReference
	ApPolRefs                   map[string]*unstructured.Unstructured
	LogConfRefs                 map[string]*unstructured.Unstructured
	DosProtectedRefs            map[string]*unstructured.Unstructured
	DosProtectedEx              map[string]*DosEx
	ZoneSync                    bool
	// ChallengeRoutes holds synthetic VirtualServerRoutes for cert-manager ACME HTTP-01 challenges.
	// They are rendered without policies and are not part of VirtualServerRoutes.
	ChallengeRoutes []*conf_v1.VirtualServerRoute
}

func (vsx *VirtualServerEx) String() string {
	if vsx == nil {
		return "<nil>"
	}

	if vsx.VirtualServer == nil {
		return "VirtualServerEx has no VirtualServer"
	}

	return fmt.Sprintf("%s/%s", vsx.VirtualServer.Namespace, vsx.VirtualServer.Name)
}

// appProtectPolicyResources holds file names of APPolicy and APLogConf resources referenced by policies.
type appProtectPolicyResources struct {
	Policies map[string]string
	LogConfs map[string]string
}

func newAppProtectPolicyResources() *appProtectPolicyResources {
	return &appProtectPolicyResources{
		Policies: make(map[string]string),
		LogConfs: make(map[string]string),
	}
}

// GenerateEndpointsKey generates a key for the Endpoints map in VirtualServerEx.
func GenerateEndpointsKey(
	serviceNamespace string,
	serviceName string,
	subselector map[string]string,
	port uint16,
) string {
	if len(subselector) > 0 {
		return fmt.Sprintf("%s/%s_%s:%d", serviceNamespace, serviceName, labels.Set(subselector).String(), port)
	}
	return fmt.Sprintf("%s/%s:%d", serviceNamespace, serviceName, port)
}

// ParseServiceReference returns the namespace and name from a service reference.
func ParseServiceReference(serviceRef, defaultNamespace string) (namespace, serviceName string) {
	return ParseResourceReference(serviceRef, defaultNamespace)
}

// ParseResourceReference returns the namespace and name from a resource reference.
func ParseResourceReference(resourceRef, defaultNamespace string) (namespace, resourceName string) {
	if nsutils.HasNamespace(resourceRef) {
		parts := strings.Split(resourceRef, "/")
		if len(parts) == 2 {
			return parts[0], parts[1]
		}
	}
	return defaultNamespace, resourceRef
}

type upstreamNamer struct {
	prefix    string
	namespace string
}

// NewUpstreamNamerForVirtualServer creates a new namer.
//
//nolint:revive
func NewUpstreamNamerForVirtualServer(virtualServer *conf_v1.VirtualServer) *upstreamNamer {
	return &upstreamNamer{
		prefix:    fmt.Sprintf("vs_%s_%s", virtualServer.Namespace, virtualServer.Name),
		namespace: virtualServer.Namespace,
	}
}

// NewUpstreamNamerForVirtualServerRoute creates a new namer.
//
//nolint:revive
func NewUpstreamNamerForVirtualServerRoute(virtualServer *conf_v1.VirtualServer, virtualServerRoute *conf_v1.VirtualServerRoute) *upstreamNamer {
	return &upstreamNamer{
		prefix: fmt.Sprintf(
			"vs_%s_%s_vsr_%s_%s",
			virtualServer.Namespace,
			virtualServer.Name,
			virtualServerRoute.Namespace,
			virtualServerRoute.Name,
		),
		namespace: virtualServerRoute.Namespace,
	}
}

func (namer *upstreamNamer) GetNameForUpstreamFromAction(action *conf_v1.Action) string {
	var upstream string
	if action.Proxy != nil && action.Proxy.Upstream != "" {
		upstream = action.Proxy.Upstream
	} else {
		upstream = action.Pass
	}

	return fmt.Sprintf("%s_%s", namer.prefix, upstream)
}

func (namer *upstreamNamer) GetNameForUpstream(upstream string) string {
	return fmt.Sprintf("%s_%s", namer.prefix, upstream)
}

// VariableNamer is a namer which generates unique variable names for a VirtualServer.
type VariableNamer struct {
	safeNsName string
}

// NewVSVariableNamer creates a new namer for a VirtualServer.
func NewVSVariableNamer(virtualServer *conf_v1.VirtualServer) *VariableNamer {
	safeNsName := jwtVariableSafe(fmt.Sprintf("%s_%s", virtualServer.Namespace, virtualServer.Name))
	return &VariableNamer{
		safeNsName: safeNsName,
	}
}

// GetNameOfKeyvalZoneForSplitClientIndex returns a unique name for a keyval zone for split clients.
func (namer *VariableNamer) GetNameOfKeyvalZoneForSplitClientIndex(index int) string {
	return fmt.Sprintf("vs_%s_keyval_zone_split_clients_%d", namer.safeNsName, index)
}

// GetNameOfKeyvalForSplitClientIndex returns a unique name for a keyval for split clients.
func (namer *VariableNamer) GetNameOfKeyvalForSplitClientIndex(index int) string {
	return fmt.Sprintf("$vs_%s_keyval_split_clients_%d", namer.safeNsName, index)
}

// GetNameOfKeyvalKeyForSplitClientIndex returns a unique name for a keyval key for split clients.
func (namer *VariableNamer) GetNameOfKeyvalKeyForSplitClientIndex(index int) string {
	return fmt.Sprintf("\"vs_%s_keyval_key_split_clients_%d\"", namer.safeNsName, index)
}

// GetNameOfMapForSplitClientIndex returns a unique name for a map for split clients.
func (namer *VariableNamer) GetNameOfMapForSplitClientIndex(index int) string {
	return fmt.Sprintf("$vs_%s_map_split_clients_%d", namer.safeNsName, index)
}

// GetNameOfKeyOfMapForWeights returns a unique name for a key of a map for split clients.
func (namer *VariableNamer) GetNameOfKeyOfMapForWeights(index int, i int, j int) string {
	return fmt.Sprintf("\"vs_%s_split_clients_%d_%d_%d\"", namer.safeNsName, index, i, j)
}

// GetNameOfSplitClientsForWeights gets the name of the split clients for a particular combination of weights and scIndex.
func (namer *VariableNamer) GetNameOfSplitClientsForWeights(index int, i int, j int) string {
	return fmt.Sprintf("$vs_%s_split_clients_%d_%d_%d", namer.safeNsName, index, i, j)
}

// GetNameForSplitClientVariable gets the name of a split client variable for a particular scIndex.
func (namer *VariableNamer) GetNameForSplitClientVariable(index int) string {
	return fmt.Sprintf("$vs_%s_splits_%d", namer.safeNsName, index)
}

// GetNameForVariableForMatchesRouteMap gets the name of a matches route map
func (namer *VariableNamer) GetNameForVariableForMatchesRouteMap(
	matchesIndex int,
	matchIndex int,
	conditionIndex int,
) string {
	return fmt.Sprintf("$vs_%s_matches_%d_match_%d_cond_%d", namer.safeNsName, matchesIndex, matchIndex, conditionIndex)
}

// GetNameForVariableForMatchesRouteMainMap gets the name of a matches route main map
func (namer *VariableNamer) GetNameForVariableForMatchesRouteMainMap(matchesIndex int) string {
	return fmt.Sprintf("$vs_%s_matches_%d", namer.safeNsName, matchesIndex)
}

func newHealthCheckWithDefaults(upstream conf_v1.Upstream, upstreamName string, cfgParams *ConfigParams) *version2.HealthCheck {
	uri := "/"
	if isGRPC(upstream.Type) {
		uri = ""
	}

	return &version2.HealthCheck{
		Name:                upstreamName,
		URI:                 uri,
		Interval:            "5s",
		Jitter:              "0s",
		KeepaliveTime:       "60s",
		Fails:               1,
		Passes:              1,
		ProxyPass:           fmt.Sprintf("%v://%v", generateProxyPassProtocol(upstream.TLS.Enable), upstreamName),
		ProxyConnectTimeout: generateTimeWithDefault(upstream.ProxyConnectTimeout, cfgParams.ProxyConnectTimeout),
		ProxyReadTimeout:    generateTimeWithDefault(upstream.ProxyReadTimeout, cfgParams.ProxyReadTimeout),
		ProxySendTimeout:    generateTimeWithDefault(upstream.ProxySendTimeout, cfgParams.ProxySendTimeout),
		Headers:             make(map[string]string),
		GRPCPass:            generateGRPCPass(isGRPC(upstream.Type), upstream.TLS.Enable, upstreamName),
		IsGRPC:              isGRPC(upstream.Type),
	}
}

// VirtualServerConfigurator generates a VirtualServer configuration
type virtualServerConfigurator struct {
	cfgParams                  *ConfigParams
	isPlus                     bool
	isWildcardEnabled          bool
	isResolverConfigured       bool
	isTLSPassthrough           bool
	enableSnippets             bool
	warnings                   Warnings
	isIPV6Disabled             bool
	DynamicSSLReloadEnabled    bool
	StaticSSLPath              string
	CABundlePath               string
	DynamicWeightChangesReload bool
	bundleValidator            bundleValidator
	IngressControllerReplicas  int
	appProtectLoadModule       bool
	plmEnabled                 bool
}

func (vsc *virtualServerConfigurator) addWarningf(obj runtime.Object, msgFmt string, args ...interface{}) {
	vsc.warnings.AddWarningf(obj, msgFmt, args...)
}

func (vsc *virtualServerConfigurator) addWarnings(obj runtime.Object, msgs []string) {
	for _, msg := range msgs {
		vsc.warnings.AddWarning(obj, msg)
	}
}

func (vsc *virtualServerConfigurator) clearWarnings() {
	vsc.warnings = make(map[runtime.Object][]string)
}

// newVirtualServerConfigurator creates a new VirtualServerConfigurator
func newVirtualServerConfigurator(
	cfgParams *ConfigParams,
	isPlus bool,
	isResolverConfigured bool,
	staticParams *StaticConfigParams,
	isWildcardEnabled bool,
	bundleValidator bundleValidator,
) *virtualServerConfigurator {
	if bundleValidator == nil {
		bundleValidator = newInternalBundleValidator(staticParams.AppProtectBundlePath)
	}
	return &virtualServerConfigurator{
		cfgParams:                  cfgParams,
		isPlus:                     isPlus,
		isWildcardEnabled:          isWildcardEnabled,
		isResolverConfigured:       isResolverConfigured,
		isTLSPassthrough:           staticParams.TLSPassthrough,
		enableSnippets:             staticParams.EnableSnippets,
		warnings:                   make(map[runtime.Object][]string),
		isIPV6Disabled:             staticParams.DisableIPV6,
		DynamicSSLReloadEnabled:    staticParams.DynamicSSLReload,
		StaticSSLPath:              staticParams.StaticSSLPath,
		CABundlePath:               staticParams.DefaultCABundle,
		DynamicWeightChangesReload: staticParams.DynamicWeightChangesReload,
		bundleValidator:            bundleValidator,
		appProtectLoadModule:       staticParams.MainAppProtectLoadModule,
		plmEnabled:                 staticParams.PLMEnabled,
	}
}

func (vsc *virtualServerConfigurator) generateEndpointsForUpstream(
	owner runtime.Object,
	namespace string,
	upstream conf_v1.Upstream,
	virtualServerEx *VirtualServerEx,
) []string {
	serviceNamespace, serviceName := ParseServiceReference(upstream.Service, namespace)
	endpointsKey := GenerateEndpointsKey(serviceNamespace, serviceName, upstream.Subselector, upstream.Port)
	externalNameSvcKey := GenerateExternalNameSvcKey(namespace, upstream.Service)
	endpoints := virtualServerEx.Endpoints[endpointsKey]
	if endpoints != nil && len(endpoints) == 0 {
		vsc.addWarningf(owner, "No endpoints found for service %v", upstream.Service)
	}
	if !vsc.isPlus && len(endpoints) == 0 {
		return []string{nginx502Server}
	}

	_, isExternalNameSvc := virtualServerEx.ExternalNameSvcs[externalNameSvcKey]
	if isExternalNameSvc && !vsc.isResolverConfigured {
		msgFmt := "Type ExternalName service %v in upstream %v will be ignored. To use ExternaName services, a resolver must be configured in the ConfigMap"
		vsc.addWarningf(owner, msgFmt, upstream.Service, upstream.Name)
		endpoints = []string{}
	}

	return endpoints
}

func (vsc *virtualServerConfigurator) generateBackupEndpointsForUpstream(
	owner runtime.Object,
	namespace string,
	upstream conf_v1.Upstream,
	virtualServerEx *VirtualServerEx,
) []string {
	if upstream.Backup == "" || upstream.BackupPort == nil {
		return []string{}
	}
	externalNameSvcKey := GenerateExternalNameSvcKey(namespace, upstream.Backup)
	_, isExternalNameSvc := virtualServerEx.ExternalNameSvcs[externalNameSvcKey]
	if isExternalNameSvc && !vsc.isResolverConfigured {
		msgFmt := "Type ExternalName service %v in upstream %v will be ignored. To use ExternaName services, a resolver must be configured in the ConfigMap"
		vsc.addWarningf(owner, msgFmt, upstream.Backup, upstream.Name)
		return []string{}
	}

	backupEndpointsKey := GenerateEndpointsKey(namespace, upstream.Backup, upstream.Subselector, *upstream.BackupPort)
	backupEndpoints := virtualServerEx.Endpoints[backupEndpointsKey]
	if len(backupEndpoints) == 0 {
		return []string{}
	}
	return backupEndpoints
}

// GenerateVirtualServerConfig generates a full configuration for a VirtualServer
func (vsc *virtualServerConfigurator) GenerateVirtualServerConfig(
	vsEx *VirtualServerEx,
	apResources *appProtectPolicyResources,
	dosResources map[string]*appProtectDosResource,
) (version2.VirtualServerConfig, Warnings) {
	vsc.clearWarnings()

	var maps []version2.Map
	useCustomListeners := false

	if vsEx.VirtualServer.Spec.Listener != nil {
		useCustomListeners = true
	}

	sslConfig := vsc.generateSSLConfig(vsEx.VirtualServer, vsEx.VirtualServer.Spec.TLS, vsEx.VirtualServer.Namespace, vsEx.SecretRefs)
	http2 := generateBool(vsEx.VirtualServer.Spec.HTTP2, vsc.cfgParams.HTTP2)
	tlsRedirectConfig := generateTLSRedirectConfig(vsEx.VirtualServer.Spec.TLS)

	policyOpts := policyOptions{
		tls:                 sslConfig != nil,
		zoneSync:            vsEx.ZoneSync,
		secretRefs:          vsEx.SecretRefs,
		apResources:         apResources,
		defaultCABundle:     vsc.CABundlePath,
		replicas:            vsc.IngressControllerReplicas,
		plmEnabled:          vsc.plmEnabled,
		oidcNativeLocations: make(map[string]oidcNativeLocationOwner),
	}

	ownerDetails := policyOwnerDetails{
		owner:           vsEx.VirtualServer,
		ownerName:       vsEx.VirtualServer.Name,
		ownerNamespace:  vsEx.VirtualServer.Namespace,
		parentNamespace: vsEx.VirtualServer.Namespace,
		parentName:      vsEx.VirtualServer.Name,
		parentType:      "vs",
	}
	jwtClaims := make(jwtClaimRegistry)

	policiesCfg, warnings := generatePolicies(vsc.cfgParams.Context, ownerDetails, vsEx.VirtualServer.Spec.Policies, vsEx.Policies, specContext, "/", policyOpts, vsc.bundleValidator, jwtClaims)
	if len(warnings) > 0 {
		vsc.mergeWarnings(warnings)
	}
	if policiesCfg.OIDC != nil {
		// Store the OIDC policy name and built config for reuse in further calls to generatePolicies
		// for routes and subroutes.
		policyOpts.oidcPolicyName = policiesCfg.OIDC.PolicyName
		policyOpts.oidcConfig = policiesCfg.OIDC
	}
	if policiesCfg.JWTAuth.JWKSEnabled {
		jwtAuthKey := policiesCfg.JWTAuth.Auth.Key
		policiesCfg.JWTAuth.List = make(map[string]*version2.JWTAuth)
		policiesCfg.JWTAuth.List[jwtAuthKey] = policiesCfg.JWTAuth.Auth
	}

	if policiesCfg.APIKey.Enabled {
		apiMapName := policiesCfg.APIKey.Key.MapName
		policiesCfg.APIKey.ClientMap = make(map[string][]apiKeyClient)
		policiesCfg.APIKey.ClientMap[apiMapName] = policiesCfg.APIKey.Clients
	}

	maps = append(maps, policiesCfg.JWTAuth.Maps...)

	if len(policiesCfg.RateLimit.GroupMaps) > 0 {
		maps = append(maps, policiesCfg.RateLimit.GroupMaps...)
	}

	if len(policiesCfg.RateLimit.PolicyGroupMaps) > 0 {
		maps = append(maps, policiesCfg.RateLimit.PolicyGroupMaps...)
	}

	if policiesCfg.CORSMap != nil {
		maps = append(maps, *policiesCfg.CORSMap)
	}

	dosCfg := generateDosCfg(dosResources[""])

	// crUpstreams maps an UpstreamName to its conf_v1.Upstream as they are generated
	// necessary for generateLocation to know what Upstream each Location references
	crUpstreams := make(map[string]conf_v1.Upstream)

	virtualServerUpstreamNamer := NewUpstreamNamerForVirtualServer(vsEx.VirtualServer)
	var upstreams []version2.Upstream
	var statusMatches []version2.StatusMatch
	var healthChecks []version2.HealthCheck
	var limitReqZones []version2.LimitReqZone
	var limitConnZones []version2.LimitConnZone
	var authJWTClaimSets []version2.AuthJWTClaimSet
	var cacheZones []version2.CacheZone
	var oidcProviders []version2.OIDCProvider

	limitReqZones = append(limitReqZones, policiesCfg.RateLimit.Zones...)
	limitConnZones = append(limitConnZones, policiesCfg.ConnectionLimit.Zones...)
	// Authorization claim sets go first: de-duplication keeps the first per variable, and a colliding
	// rate limit must not displace them.
	authJWTClaimSets = append(authJWTClaimSets, policiesCfg.JWTAuth.ClaimSets...)
	authJWTClaimSets = append(authJWTClaimSets, policiesCfg.RateLimit.AuthJWTClaimSets...)
	if policiesCfg.OIDCProvider != nil {
		oidcProviders = append(oidcProviders, *policiesCfg.OIDCProvider)
	}

	// Add cache zone from global policy if present
	addCacheZone(&cacheZones, policiesCfg.Cache)

	// generate upstreams for VirtualServer
	for _, u := range vsEx.VirtualServer.Spec.Upstreams {
		upstreams, healthChecks, statusMatches = generateUpstreams(
			http2,
			vsc,
			u,
			vsEx.VirtualServer,
			vsEx.VirtualServer.Namespace,
			virtualServerUpstreamNamer,
			vsEx,
			upstreams,
			crUpstreams,
			healthChecks,
			statusMatches,
		)
	}
	// generate upstreams for each VirtualServerRoute
	for _, vsr := range vsEx.VirtualServerRoutes {
		upstreamNamer := NewUpstreamNamerForVirtualServerRoute(vsEx.VirtualServer, vsr)
		for _, u := range vsr.Spec.Upstreams {
			upstreams, healthChecks, statusMatches = generateUpstreams(
				http2,
				vsc,
				u,
				vsr,
				vsr.Namespace,
				upstreamNamer,
				vsEx,
				upstreams,
				crUpstreams,
				healthChecks,
				statusMatches,
			)
		}
	}
	// generate upstreams for each ACME challenge route
	for _, cr := range vsEx.ChallengeRoutes {
		upstreamNamer := NewUpstreamNamerForVirtualServerRoute(vsEx.VirtualServer, cr)
		for _, u := range cr.Spec.Upstreams {
			upstreams, healthChecks, statusMatches = generateUpstreams(
				http2,
				vsc,
				u,
				cr,
				cr.Namespace,
				upstreamNamer,
				vsEx,
				upstreams,
				crUpstreams,
				healthChecks,
				statusMatches,
			)
		}
	}

	var locations []version2.Location
	var internalRedirectLocations []version2.InternalRedirectLocation
	var returnLocations []version2.ReturnLocation
	var splitClients []version2.SplitClient
	var errorPageLocations []version2.ErrorPageLocation
	var keyValZones []version2.KeyValZone
	var keyVals []version2.KeyVal
	var twoWaySplitClients []version2.TwoWaySplitClients
	vsrErrorPagesFromVs := make(map[string][]conf_v1.ErrorPage)
	vsrErrorPagesRouteIndex := make(map[string]int)
	vsrLocationSnippetsFromVs := make(map[string]string)
	// VirtualServer routes and VirtualServerRoute subroutes both render as location blocks.
	// Track route-level values explicitly so subroutes can fall back to their logical parent route.
	vsrAddHeaderInheritFromVs := make(map[string]string)
	vsrPoliciesFromVs := make(map[string][]conf_v1.PolicyReference)
	isVSR := false
	matchesRoutes := 0
	var jwtRoutes []jwtRoutingRoute

	VariableNamer := NewVSVariableNamer(vsEx.VirtualServer)

	// Track generated ExternalAuth proxy URLs to avoid duplicate upstream/location generation
	generatedExternalAuthURLs := make(map[string]bool)
	// authLocationPolicies records, for each internal auth path, the Policy its generated auth location was built for.
	authLocationPolicies := make(map[string]string)
	generatedOAuth2Location := false

	// generate config for external auth if referenced in policiesCfg, adds an upstream for the
	// external auth server and a location for the external auth requests
	if policiesCfg.ExternalAuth != nil {
		generatedExternalAuthURLs[policiesCfg.ExternalAuth.URI.InternalPath] = true
		authLocationPolicies[policiesCfg.ExternalAuth.URI.InternalPath] = listPolicy(policiesCfg.ExternalAuth)
		proxyURLUpstreamName := policiesCfg.ExternalAuth.URI.Upstream
		proxyURLUpstream := conf_v1.Upstream{
			Name:    proxyURLUpstreamName,
			Service: policiesCfg.ExternalAuth.URI.Service,
			Port:    vsc.getExAuthServicePort(policiesCfg, vsEx),
		}

		proxyPassUpstream := virtualServerUpstreamNamer.GetNameForUpstream(proxyURLUpstreamName)

		locations = append(locations, vsc.generateExternalAuthLocation(policiesCfg, proxyPassUpstream))

		upstreams, healthChecks, statusMatches = generateUpstreams(
			http2,
			vsc,
			proxyURLUpstream,
			vsEx.VirtualServer,
			vsEx.VirtualServer.Namespace,
			virtualServerUpstreamNamer,
			vsEx,
			upstreams,
			crUpstreams,
			healthChecks,
			statusMatches,
		)

		// generate config for external auth signin URL if configured
		if policiesCfg.ExternalAuth.SigninURL != "" {
			generatedExternalAuthURLs[policiesCfg.ExternalAuth.SigninURL] = true

			if !generatedOAuth2Location {
				locations = append(locations, vsc.generateExternalAuthOAuth2Location(policiesCfg, proxyPassUpstream))
				generatedOAuth2Location = true
			}
		}
	}

	// specHasOIDC records whether the VirtualServer spec itself carries an OIDC policy.
	// It is used below to inherit spec-level OIDC to routes that don't define their own,
	// without allowing a route-level OIDC assignment to bleed into subsequent routes.
	specHasOIDC := policiesCfg.OIDC != nil

	// generates config for VirtualServer routes
	for _, r := range vsEx.VirtualServer.Spec.Routes {
		errorPages := generateErrorPageDetails(r.ErrorPages, errorPageLocations, vsEx.VirtualServer)
		errorPageLocations = append(errorPageLocations, generateErrorPageLocations(errorPages.index, errorPages.pages)...)

		// ignore routes that reference VirtualServerRoute
		if r.Route != "" {
			name := r.Route
			if !nsutils.HasNamespace(name) {
				name = fmt.Sprintf("%v/%v", vsEx.VirtualServer.Namespace, r.Route)
			}

			// store route location snippet for the referenced VirtualServerRoute in case they don't define their own
			if r.LocationSnippets != "" {
				vsrLocationSnippetsFromVs[name] = r.LocationSnippets
			}

			// store route add_header_inherit for the referenced VirtualServerRoute in case subroutes don't define their own
			if r.AddHeaderInherit != "" {
				vsrAddHeaderInheritFromVs[name] = r.AddHeaderInherit
			}

			// store route error pages and route index for the referenced VirtualServerRoute in case they don't define their own
			if len(r.ErrorPages) > 0 {
				vsrErrorPagesFromVs[name] = errorPages.pages
				vsrErrorPagesRouteIndex[name] = errorPages.index
			}

			// store route policies for the referenced VirtualServerRoute in case they don't define their own
			if len(r.Policies) > 0 {
				vsrPoliciesFromVs[name] = r.Policies
			}

			continue
		} else if r.RouteSelector != nil {

			selector := &metav1.LabelSelector{
				MatchLabels: r.RouteSelector.MatchLabels,
			}
			sel, err := metav1.LabelSelectorAsSelector(selector)
			if err != nil {
				vsc.addWarningf(vsEx.VirtualServer, "Invalid routeSelector in route with path %v: %v", r.Path, err)
				continue
			}

			selectorKey := sel.String()
			vsrKeys := vsEx.VirtualServerSelectorRoutes[selectorKey]

			// store route location snippet for the referenced VirtualServerRoute in case they don't define their own
			if r.LocationSnippets != "" {
				for _, name := range vsrKeys {
					vsrLocationSnippetsFromVs[name] = r.LocationSnippets
				}
			}

			// store route add_header_inherit for the referenced VirtualServerRoute in case subroutes don't define their own
			if r.AddHeaderInherit != "" {
				for _, name := range vsrKeys {
					vsrAddHeaderInheritFromVs[name] = r.AddHeaderInherit
				}
			}

			// store route error pages and route index for the referenced VirtualServerRoute in case they don't define their own
			if len(r.ErrorPages) > 0 {
				for _, name := range vsrKeys {
					vsrErrorPagesFromVs[name] = errorPages.pages
					vsrErrorPagesRouteIndex[name] = errorPages.index
				}
			}

			// store route policies for the referenced VirtualServerRoute in case they don't define their own
			if len(r.Policies) > 0 {
				for _, name := range vsrKeys {
					vsrPoliciesFromVs[name] = r.Policies
				}
			}

			continue
		}

		vsLocSnippets := r.LocationSnippets
		ownerDetails := policyOwnerDetails{
			owner:           vsEx.VirtualServer,
			ownerName:       vsEx.VirtualServer.Name,
			ownerNamespace:  vsEx.VirtualServer.Namespace,
			parentNamespace: vsEx.VirtualServer.Namespace,
			parentName:      vsEx.VirtualServer.Name,
			parentType:      "vs",
		}
		routePoliciesCfg, warnings := generatePolicies(vsc.cfgParams.Context, ownerDetails, r.Policies, vsEx.Policies, routeContext, r.Path, policyOpts, vsc.bundleValidator, jwtClaims)

		// Inherit spec-level CORS if route doesn't have its own CORS policy
		if len(routePoliciesCfg.CORSHeaders) == 0 && len(policiesCfg.CORSHeaders) > 0 {
			routePoliciesCfg.CORSHeaders = policiesCfg.CORSHeaders
		}

		if len(warnings) > 0 {
			vsc.mergeWarnings(warnings)
		}
		if routePoliciesCfg.OIDC != nil {
			// Store the OIDC policy name and built config for reuse in further calls to generatePolicies for subroutes.
			policyOpts.oidcPolicyName = routePoliciesCfg.OIDC.PolicyName
			policyOpts.oidcConfig = routePoliciesCfg.OIDC
			// Keep policiesCfg.OIDC up to date so Server.OIDC is populated for server-block helper generation.
			policiesCfg.OIDC = routePoliciesCfg.OIDC
		} else if specHasOIDC && routePoliciesCfg.OIDCProvider == nil {
			// Inherit the spec-level OIDC to routes that don't define their own.
			// Using the specHasOIDC boolean (set before the loop) avoids reading the potentially
			// mutated policiesCfg.OIDC, which would otherwise cause a route-level OIDC to leak
			// into subsequent routes that do not reference the policy.
			routePoliciesCfg.OIDC = policiesCfg.OIDC
		}
		if routePoliciesCfg.JWTAuth.JWKSEnabled {
			policiesCfg.JWTAuth.JWKSEnabled = routePoliciesCfg.JWTAuth.JWKSEnabled

			if policiesCfg.JWTAuth.List == nil {
				policiesCfg.JWTAuth.List = make(map[string]*version2.JWTAuth)
			}

			jwtAuthKey := routePoliciesCfg.JWTAuth.Auth.Key
			if _, exists := policiesCfg.JWTAuth.List[jwtAuthKey]; !exists {
				policiesCfg.JWTAuth.List[jwtAuthKey] = routePoliciesCfg.JWTAuth.Auth
			}
		}
		if routePoliciesCfg.APIKey.Enabled {
			policiesCfg.APIKey.Enabled = routePoliciesCfg.APIKey.Enabled
			apiMapName := routePoliciesCfg.APIKey.Key.MapName
			if policiesCfg.APIKey.ClientMap == nil {
				policiesCfg.APIKey.ClientMap = make(map[string][]apiKeyClient)
			}
			if _, exists := policiesCfg.APIKey.ClientMap[apiMapName]; !exists {
				policiesCfg.APIKey.ClientMap[apiMapName] = routePoliciesCfg.APIKey.Clients
			}
		}

		// generate config for route-level external auth if referenced in routePoliciesCfg,
		// adds an upstream for the external auth server and a location for the external auth requests
		if routePoliciesCfg.ExternalAuth != nil {
			if !generatedExternalAuthURLs[routePoliciesCfg.ExternalAuth.URI.InternalPath] {
				generatedExternalAuthURLs[routePoliciesCfg.ExternalAuth.URI.InternalPath] = true
				authLocationPolicies[routePoliciesCfg.ExternalAuth.URI.InternalPath] = listPolicy(routePoliciesCfg.ExternalAuth)
				proxyURLUpstreamName := routePoliciesCfg.ExternalAuth.URI.Upstream
				proxyURLUpstream := conf_v1.Upstream{
					Name:    proxyURLUpstreamName,
					Service: routePoliciesCfg.ExternalAuth.URI.Service,
					Port:    vsc.getExAuthServicePort(routePoliciesCfg, vsEx),
				}

				proxyPassUpstream := virtualServerUpstreamNamer.GetNameForUpstream(proxyURLUpstreamName)

				locations = append(locations, vsc.generateExternalAuthLocation(routePoliciesCfg, proxyPassUpstream))

				upstreams, healthChecks, statusMatches = generateUpstreams(
					http2,
					vsc,
					proxyURLUpstream,
					vsEx.VirtualServer,
					vsEx.VirtualServer.Namespace,
					virtualServerUpstreamNamer,
					vsEx,
					upstreams,
					crUpstreams,
					healthChecks,
					statusMatches,
				)

				// generate config for route-level external auth signin URL if configured
				if routePoliciesCfg.ExternalAuth.SigninURL != "" {
					generatedExternalAuthURLs[routePoliciesCfg.ExternalAuth.SigninURL] = true

					if !generatedOAuth2Location {
						locations = append(locations, vsc.generateExternalAuthOAuth2Location(routePoliciesCfg, proxyPassUpstream))
						generatedOAuth2Location = true
					}
				}
			} else {
				vsc.addWarningf(vsEx.VirtualServer, "Duplicate external auth URI %s on this VirtualServer; external auth URI for route %s will be ignored.", routePoliciesCfg.ExternalAuth.URI.Path, r.Path)
			}
		}

		if len(routePoliciesCfg.RateLimit.GroupMaps) > 0 {
			maps = append(maps, routePoliciesCfg.RateLimit.GroupMaps...)
		}

		if len(routePoliciesCfg.RateLimit.PolicyGroupMaps) > 0 {
			maps = append(maps, routePoliciesCfg.RateLimit.PolicyGroupMaps...)
		}

		if routePoliciesCfg.CORSMap != nil {
			maps = append(maps, *routePoliciesCfg.CORSMap)
		}

		limitReqZones = append(limitReqZones, routePoliciesCfg.RateLimit.Zones...)
		limitConnZones = append(limitConnZones, routePoliciesCfg.ConnectionLimit.Zones...)
		authJWTClaimSets = append(authJWTClaimSets, routePoliciesCfg.JWTAuth.ClaimSets...)
		authJWTClaimSets = append(authJWTClaimSets, routePoliciesCfg.RateLimit.AuthJWTClaimSets...)
		maps = append(maps, routePoliciesCfg.JWTAuth.Maps...)
		if routePoliciesCfg.OIDCProvider != nil {
			oidcProviders = append(oidcProviders, *routePoliciesCfg.OIDCProvider)
		}

		// Add cache zone from route policy if present
		addCacheZone(&cacheZones, routePoliciesCfg.Cache)

		dosRouteCfg := generateDosCfg(dosResources[r.Path])
		policyHeaders := jwtPolicyProxyHeaders(routePoliciesCfg, policiesCfg, vsc.cfgParams.DisableForwardedHeaders)

		rc := locationContext{
			upstreamNamer:  virtualServerUpstreamNamer,
			crUpstreams:    crUpstreams,
			cfgParams:      vsc.cfgParams,
			errorPages:     errorPages,
			originalPath:   r.Path,
			locSnippets:    vsLocSnippets,
			enableSnippets: vsc.enableSnippets,
			isVSR:          isVSR,
			warnings:       vsc.warnings,
			policyHeaders:  policyHeaders,
		}

		if len(r.Matches) > 0 {
			cfg := generateMatchesConfig(rc, r, VariableNamer, matchesRoutes, len(splitClients), len(returnLocations),
				vsc.DynamicWeightChangesReload, ownerDetails)
			addPoliciesCfgToLocations(routePoliciesCfg, cfg.Locations)
			addDosConfigToLocations(dosRouteCfg, cfg.Locations)
			addAddHeaderInheritToLocations(r.AddHeaderInherit, cfg.Locations)

			maps = append(maps, cfg.Maps...)
			locations = append(locations, cfg.Locations...)
			if routeHasJWTConditions(r) {
				jwtRoutes, internalRedirectLocations = vsc.addJWTRoutingRoute(jwtRoutes, cfg, r.Path, vsEx.VirtualServer,
					routePoliciesCfg, policiesCfg, generateErrorPages(errorPages.index, errorPages.pages), dosRouteCfg, r.AddHeaderInherit,
					internalRedirectLocations, locations, len(maps))
			} else {
				internalRedirectLocations = append(internalRedirectLocations, cfg.InternalRedirectLocation)
			}
			returnLocations = append(returnLocations, cfg.ReturnLocations...)
			splitClients = append(splitClients, cfg.SplitClients...)
			keyValZones = append(keyValZones, cfg.KeyValZones...)
			keyVals = append(keyVals, cfg.KeyVals...)
			twoWaySplitClients = append(twoWaySplitClients, cfg.TwoWaySplitClients...)
			matchesRoutes++
		} else if len(r.Splits) > 0 {
			cfg := generateDefaultSplitsConfig(rc, r, VariableNamer, len(splitClients), len(returnLocations), vsc.DynamicWeightChangesReload)
			addPoliciesCfgToLocations(routePoliciesCfg, cfg.Locations)
			addDosConfigToLocations(dosRouteCfg, cfg.Locations)
			addAddHeaderInheritToLocations(r.AddHeaderInherit, cfg.Locations)
			splitClients = append(splitClients, cfg.SplitClients...)
			locations = append(locations, cfg.Locations...)
			internalRedirectLocations = append(internalRedirectLocations, cfg.InternalRedirectLocation)
			returnLocations = append(returnLocations, cfg.ReturnLocations...)
			maps = append(maps, cfg.Maps...)
			keyValZones = append(keyValZones, cfg.KeyValZones...)
			keyVals = append(keyVals, cfg.KeyVals...)
			twoWaySplitClients = append(twoWaySplitClients, cfg.TwoWaySplitClients...)
		} else {
			loc, returnLoc := generateLocation(rc, r.Path, r.Action, false, len(returnLocations))
			addPoliciesCfgToLocation(routePoliciesCfg, &loc)
			loc.Dos = dosRouteCfg
			loc.AddHeaderInherit = r.AddHeaderInherit

			locations = append(locations, loc)
			if returnLoc != nil {
				returnLocations = append(returnLocations, *returnLoc)
			}
		}
	}

	// generate config for subroutes of each VirtualServerRoute
	for _, vsr := range vsEx.VirtualServerRoutes {
		isVSR := true
		upstreamNamer := NewUpstreamNamerForVirtualServerRoute(vsEx.VirtualServer, vsr)
		for _, r := range vsr.Spec.Subroutes {
			errorPages := generateErrorPageDetails(r.ErrorPages, errorPageLocations, vsr)
			errorPageLocations = append(errorPageLocations, generateErrorPageLocations(errorPages.index, errorPages.pages)...)
			vsrNamespaceName := fmt.Sprintf("%v/%v", vsr.Namespace, vsr.Name)
			// use the VirtualServer error pages if the route does not define any
			if r.ErrorPages == nil {
				if vsErrorPages, ok := vsrErrorPagesFromVs[vsrNamespaceName]; ok {
					errorPages.pages = vsErrorPages
					errorPages.index = vsrErrorPagesRouteIndex[vsrNamespaceName]
				}
			}

			locSnippets := r.LocationSnippets
			// use the VirtualServer location snippet if the route does not define any
			if r.LocationSnippets == "" {
				locSnippets = vsrLocationSnippetsFromVs[vsrNamespaceName]
			}

			// NGINX cannot model VS route -> VSR subroute inheritance natively because both become
			// sibling locations in the generated config. Apply the NIC logical hierarchy here instead:
			// VSR subroute -> VS route -> VS spec -> ConfigMap.
			addHeaderInherit := r.AddHeaderInherit
			if addHeaderInherit == "" {
				addHeaderInherit = vsrAddHeaderInheritFromVs[vsrNamespaceName]
			}

			var ownerDetails policyOwnerDetails
			var policyRefs []conf_v1.PolicyReference
			var context string
			if len(r.Policies) == 0 {
				// use the VirtualServer route policies if the route does not define any
				ownerDetails = policyOwnerDetails{
					owner:           vsEx.VirtualServer,
					ownerName:       vsEx.VirtualServer.Name,
					ownerNamespace:  vsEx.VirtualServer.Namespace,
					parentNamespace: vsEx.VirtualServer.Namespace,
					parentName:      vsEx.VirtualServer.Name,
					parentType:      "vs",
				}
				policyRefs = vsrPoliciesFromVs[vsrNamespaceName]
				context = routeContext
			} else {
				ownerDetails = policyOwnerDetails{
					owner:           vsr,
					ownerName:       vsr.Name,
					ownerNamespace:  vsr.Namespace,
					parentNamespace: vsEx.VirtualServer.Namespace,
					parentName:      vsEx.VirtualServer.Name,
					parentType:      "vs",
					ownerType:       "vsr",
				}
				policyRefs = r.Policies
				context = subRouteContext
			}
			routePoliciesCfg, warnings := generatePolicies(vsc.cfgParams.Context, ownerDetails, policyRefs, vsEx.Policies, context, r.Path, policyOpts, vsc.bundleValidator, jwtClaims)
			if len(warnings) > 0 {
				vsc.mergeWarnings(warnings)
			}

			// Inherit spec-level CORS if route doesn't have its own CORS policy
			if len(routePoliciesCfg.CORSHeaders) == 0 && len(policiesCfg.CORSHeaders) > 0 {
				routePoliciesCfg.CORSHeaders = policiesCfg.CORSHeaders
			}

			if routePoliciesCfg.OIDC != nil {
				// Store the OIDC policy name and built config for reuse in further calls to generatePolicies for subroutes.
				policyOpts.oidcPolicyName = routePoliciesCfg.OIDC.PolicyName
				policyOpts.oidcConfig = routePoliciesCfg.OIDC
				// Keep policiesCfg.OIDC up to date so Server.OIDC is populated for server-block helper generation.
				policiesCfg.OIDC = routePoliciesCfg.OIDC
			} else if specHasOIDC && routePoliciesCfg.OIDCProvider == nil {
				// Inherit the spec-level OIDC to subroutes that don't define their own.
				// Using the specHasOIDC boolean (set before the route loop) avoids reading the potentially
				// mutated policiesCfg.OIDC, which would otherwise cause a route-level OIDC to leak
				// into subsequent subroutes that do not reference the policy.
				routePoliciesCfg.OIDC = policiesCfg.OIDC
			}
			if routePoliciesCfg.JWTAuth.JWKSEnabled {
				policiesCfg.JWTAuth.JWKSEnabled = routePoliciesCfg.JWTAuth.JWKSEnabled

				if policiesCfg.JWTAuth.List == nil {
					policiesCfg.JWTAuth.List = make(map[string]*version2.JWTAuth)
				}

				jwtAuthKey := routePoliciesCfg.JWTAuth.Auth.Key
				if _, exists := policiesCfg.JWTAuth.List[jwtAuthKey]; !exists {
					policiesCfg.JWTAuth.List[jwtAuthKey] = routePoliciesCfg.JWTAuth.Auth
				}
			}
			if routePoliciesCfg.APIKey.Enabled {
				policiesCfg.APIKey.Enabled = routePoliciesCfg.APIKey.Enabled
				apiMapName := routePoliciesCfg.APIKey.Key.MapName
				if policiesCfg.APIKey.ClientMap == nil {
					policiesCfg.APIKey.ClientMap = make(map[string][]apiKeyClient)
				}
				if _, exists := policiesCfg.APIKey.ClientMap[apiMapName]; !exists {
					policiesCfg.APIKey.ClientMap[apiMapName] = routePoliciesCfg.APIKey.Clients
				}
			}

			// generate config for subroute-level external auth if referenced in routePoliciesCfg,
			// adds an upstream for the external auth server and a location for the external auth requests
			if routePoliciesCfg.ExternalAuth != nil {
				if !generatedExternalAuthURLs[routePoliciesCfg.ExternalAuth.URI.InternalPath] {
					generatedExternalAuthURLs[routePoliciesCfg.ExternalAuth.URI.InternalPath] = true
					authLocationPolicies[routePoliciesCfg.ExternalAuth.URI.InternalPath] = listPolicy(routePoliciesCfg.ExternalAuth)
					proxyURLUpstreamName := routePoliciesCfg.ExternalAuth.URI.Upstream
					proxyURLUpstream := conf_v1.Upstream{
						Name:    proxyURLUpstreamName,
						Service: routePoliciesCfg.ExternalAuth.URI.Service,
						Port:    vsc.getExAuthServicePort(routePoliciesCfg, vsEx),
					}

					proxyPassUpstream := upstreamNamer.GetNameForUpstream(proxyURLUpstreamName)

					locations = append(locations, vsc.generateExternalAuthLocation(routePoliciesCfg, proxyPassUpstream))

					upstreams, healthChecks, statusMatches = generateUpstreams(
						http2,
						vsc,
						proxyURLUpstream,
						vsr,
						vsr.Namespace,
						upstreamNamer,
						vsEx,
						upstreams,
						crUpstreams,
						healthChecks,
						statusMatches,
					)
					// generate config for subroute-level external auth signin URL if configured
					if routePoliciesCfg.ExternalAuth.SigninURL != "" {
						generatedExternalAuthURLs[routePoliciesCfg.ExternalAuth.SigninURL] = true

						if !generatedOAuth2Location {
							locations = append(locations, vsc.generateExternalAuthOAuth2Location(routePoliciesCfg, proxyPassUpstream))
							generatedOAuth2Location = true
						}
					}
				} else {
					vsc.addWarningf(vsEx.VirtualServer, "Duplicate external auth URI %s on this VirtualServer; external auth URI for route %s will be ignored.", routePoliciesCfg.ExternalAuth.URI.Path, r.Path)
				}
			}

			if len(routePoliciesCfg.RateLimit.GroupMaps) > 0 {
				maps = append(maps, routePoliciesCfg.RateLimit.GroupMaps...)
			}

			if len(routePoliciesCfg.RateLimit.PolicyGroupMaps) > 0 {
				maps = append(maps, routePoliciesCfg.RateLimit.PolicyGroupMaps...)
			}

			if routePoliciesCfg.CORSMap != nil {
				maps = append(maps, *routePoliciesCfg.CORSMap)
			}

			limitReqZones = append(limitReqZones, routePoliciesCfg.RateLimit.Zones...)
			limitConnZones = append(limitConnZones, routePoliciesCfg.ConnectionLimit.Zones...)
			authJWTClaimSets = append(authJWTClaimSets, routePoliciesCfg.JWTAuth.ClaimSets...)
			authJWTClaimSets = append(authJWTClaimSets, routePoliciesCfg.RateLimit.AuthJWTClaimSets...)
			maps = append(maps, routePoliciesCfg.JWTAuth.Maps...)
			if routePoliciesCfg.OIDCProvider != nil {
				oidcProviders = append(oidcProviders, *routePoliciesCfg.OIDCProvider)
			}

			// Add cache zone from subroute policy if present
			addCacheZone(&cacheZones, routePoliciesCfg.Cache)

			dosRouteCfg := generateDosCfg(dosResources[r.Path])
			policyHeaders := jwtPolicyProxyHeaders(routePoliciesCfg, policiesCfg, vsc.cfgParams.DisableForwardedHeaders)

			rc := locationContext{
				upstreamNamer:  upstreamNamer,
				crUpstreams:    crUpstreams,
				cfgParams:      vsc.cfgParams,
				errorPages:     errorPages,
				originalPath:   r.Path,
				locSnippets:    locSnippets,
				enableSnippets: vsc.enableSnippets,
				isVSR:          isVSR,
				vsrName:        vsr.Name,
				vsrNamespace:   vsr.Namespace,
				warnings:       vsc.warnings,
				policyHeaders:  policyHeaders,
			}

			if len(r.Matches) > 0 {
				// ownerDetails names the parent VirtualServer: claim variables are per VirtualServer.
				cfg := generateMatchesConfig(rc, r, VariableNamer, matchesRoutes, len(splitClients), len(returnLocations),
					vsc.DynamicWeightChangesReload, ownerDetails)
				addPoliciesCfgToLocations(routePoliciesCfg, cfg.Locations)
				addDosConfigToLocations(dosRouteCfg, cfg.Locations)
				addAddHeaderInheritToLocations(addHeaderInherit, cfg.Locations)

				maps = append(maps, cfg.Maps...)
				locations = append(locations, cfg.Locations...)
				if routeHasJWTConditions(r) {
					jwtRoutes, internalRedirectLocations = vsc.addJWTRoutingRoute(jwtRoutes, cfg, r.Path, vsr,
						routePoliciesCfg, policiesCfg, generateErrorPages(errorPages.index, errorPages.pages), dosRouteCfg, addHeaderInherit,
						internalRedirectLocations, locations, len(maps))
				} else {
					internalRedirectLocations = append(internalRedirectLocations, cfg.InternalRedirectLocation)
				}
				returnLocations = append(returnLocations, cfg.ReturnLocations...)
				splitClients = append(splitClients, cfg.SplitClients...)
				keyValZones = append(keyValZones, cfg.KeyValZones...)
				keyVals = append(keyVals, cfg.KeyVals...)
				twoWaySplitClients = append(twoWaySplitClients, cfg.TwoWaySplitClients...)
				matchesRoutes++
			} else if len(r.Splits) > 0 {
				cfg := generateDefaultSplitsConfig(rc, r, VariableNamer, len(splitClients), len(returnLocations), vsc.DynamicWeightChangesReload)
				addPoliciesCfgToLocations(routePoliciesCfg, cfg.Locations)
				addDosConfigToLocations(dosRouteCfg, cfg.Locations)
				addAddHeaderInheritToLocations(addHeaderInherit, cfg.Locations)

				splitClients = append(splitClients, cfg.SplitClients...)
				locations = append(locations, cfg.Locations...)
				internalRedirectLocations = append(internalRedirectLocations, cfg.InternalRedirectLocation)
				returnLocations = append(returnLocations, cfg.ReturnLocations...)
				keyValZones = append(keyValZones, cfg.KeyValZones...)
				keyVals = append(keyVals, cfg.KeyVals...)
				twoWaySplitClients = append(twoWaySplitClients, cfg.TwoWaySplitClients...)
				maps = append(maps, cfg.Maps...)
			} else {
				loc, returnLoc := generateLocation(rc, r.Path, r.Action, false, len(returnLocations))
				addPoliciesCfgToLocation(routePoliciesCfg, &loc)
				loc.Dos = dosRouteCfg
				loc.AddHeaderInherit = addHeaderInherit

				locations = append(locations, loc)
				if returnLoc != nil {
					returnLocations = append(returnLocations, *returnLoc)
				}
			}
		}
	}

	// R10: routing claims register after every policy, and render after every policy claim set.
	authJWTClaimSets = append(authJWTClaimSets,
		vsc.registerJWTRoutingClaims(jwtRoutes, jwtClaims, internalRedirectLocations, locations)...)
	stubRejectedJWTMaps(jwtRoutes, maps)

	// generate config for ACME challenge routes. No policies, error pages or snippets are applied,
	// so the ACME server can always reach the solver.
	// Challenge locations are exact-match (=) so that NGINX selects them before any regex route
	// location, which would otherwise capture the token request. They are generated after all VS
	// routes and VSR subroutes, so the paths collected here cover every route location: VS routes,
	// VSR subroutes and split/match internal-redirect locations. Fixed locations added outside the
	// route loops (for example OIDC) are out of scope.
	acmeChallengeActive := false
	renderedPaths := make(map[string]bool, len(locations)+len(internalRedirectLocations))
	for _, l := range locations {
		renderedPaths[l.Path] = true
	}
	for _, l := range internalRedirectLocations {
		renderedPaths[l.Path] = true
	}
	for _, cr := range vsEx.ChallengeRoutes {
		upstreamNamer := NewUpstreamNamerForVirtualServerRoute(vsEx.VirtualServer, cr)
		for _, r := range cr.Spec.Subroutes {
			plainPath := strings.TrimLeftFunc(strings.TrimPrefix(r.Path, "="), unicode.IsSpace)
			exactPath := "=" + plainPath
			// NGINX rejects two exact-match locations with the same URI, which would fail the
			// config test for every resource. Leave the user's location in place instead.
			if renderedPath := generatePath(exactPath); renderedPaths[renderedPath] {
				vsc.addWarningf(vsEx.VirtualServer, "ACME challenge path %s for %s/%s is already defined by a route; challenge location not generated",
					renderedPath, cr.Namespace, cr.Name)
				continue
			}

			rc := locationContext{
				upstreamNamer: upstreamNamer,
				crUpstreams:   crUpstreams,
				cfgParams:     vsc.cfgParams,
				errorPages:    errorPageDetails{owner: cr},
				originalPath:  plainPath,
				isVSR:         true,
				vsrName:       cr.Name,
				vsrNamespace:  cr.Namespace,
				warnings:      vsc.warnings,
			}
			loc, returnLoc := generateLocation(rc, exactPath, r.Action, false, len(returnLocations))
			renderedPaths[loc.Path] = true
			// Drop global ConfigMap location-snippets too: they could duplicate the auth-off directives
			// rendered for challenge locations and fail the NGINX config test.
			loc.Snippets = nil
			loc.ACMEChallenge = true
			acmeChallengeActive = true

			locations = append(locations, loc)
			if returnLoc != nil {
				returnLocations = append(returnLocations, *returnLoc)
			}
		}
	}

	vsc.resolveAuthResponseHeaders(vsEx, policiesCfg.ExternalAuth, policiesCfg.OIDC, locations, authLocationPolicies)

	for mapName, apiKeyClients := range policiesCfg.APIKey.ClientMap {
		maps = append(maps, *generateAPIKeyClientMap(mapName, apiKeyClients))
	}

	httpSnippets := generateSnippets(vsc.enableSnippets, vsEx.VirtualServer.Spec.HTTPSnippets, []string{})
	serverSnippets := generateSnippets(
		vsc.enableSnippets,
		vsEx.VirtualServer.Spec.ServerSnippets,
		vsc.cfgParams.ServerSnippets,
	)

	sort.Slice(upstreams, func(i, j int) bool {
		return upstreams[i].Name < upstreams[j].Name
	})

	// Generate keyval zones for OIDC Native session stores.
	dedupedOIDCProviders := removeDuplicateOIDCProviders(oidcProviders)
	for _, p := range dedupedOIDCProviders {
		if p.SessionStore != "" {
			timeout := p.SessionTimeout
			if p.Sync && timeout == "" {
				timeout = oidcNativeSessionSyncDefaultTimeout
			}
			keyValZones = append(keyValZones, version2.KeyValZone{
				Name:    p.SessionStore,
				Size:    oidcNativeSessionZoneSize,
				Sync:    p.Sync,
				Timeout: timeout,
			})
		}
	}
	addHSTSToLocationsWithAddHeaders(policiesCfg.HSTS, locations)

	if policiesCfg.OIDC != nil {
		policiesCfg.OIDC.AppProtectLoadModule = vsc.appProtectLoadModule
		policiesCfg.OIDC.ServerJWTAuth = policiesCfg.JWTAuth.Auth != nil
	}

	// auth_jwt_require cannot be turned off, so these locations reset the inherited one.
	jwtResetVariable := generateJWTAuthzNoneVariable(vsEx.VirtualServer.Namespace, vsEx.VirtualServer.Name)
	locationsReset := addJWTRequireReset(locations, policiesCfg.JWTAuth.Auth, jwtResetVariable)
	entriesReset := addJWTRequireResetToEntries(internalRedirectLocations, policiesCfg.JWTAuth.Auth, jwtResetVariable)
	if locationsReset || entriesReset {
		maps = append(maps, generateJWTAuthzNoneMap(jwtResetVariable))
	}

	vsCfg := version2.VirtualServerConfig{
		Upstreams:        upstreams,
		Maps:             removeDuplicateMaps(maps),
		StatusMatches:    statusMatches,
		LimitReqZones:    removeDuplicateLimitReqZones(limitReqZones),
		LimitConnZones:   removeDuplicateLimitConnZones(limitConnZones),
		AuthJWTClaimSets: removeDuplicateAuthJWTClaimSets(authJWTClaimSets),
		OIDCProviders:    dedupedOIDCProviders,
		CacheZones:       cacheZones,
		HTTPSnippets:     httpSnippets,
		Server: version2.Server{
			ServerName:                vsEx.VirtualServer.Spec.Host,
			Gunzip:                    vsEx.VirtualServer.Spec.Gunzip,
			HTTP2:                     http2,
			AddHeaderInherit:          vsEx.VirtualServer.Spec.AddHeaderInherit,
			StatusZone:                vsEx.VirtualServer.Spec.Host,
			HTTPPort:                  vsEx.HTTPPort,
			HTTPSPort:                 vsEx.HTTPSPort,
			HTTPIPv4:                  vsEx.HTTPIPv4,
			HTTPIPv6:                  vsEx.HTTPIPv6,
			HTTPSIPv4:                 vsEx.HTTPSIPv4,
			HTTPSIPv6:                 vsEx.HTTPSIPv6,
			CustomListeners:           useCustomListeners,
			ProxyProtocol:             vsc.cfgParams.ProxyProtocol,
			SSL:                       sslConfig,
			ServerTokens:              vsc.cfgParams.ServerTokens,
			SetRealIPFrom:             vsc.cfgParams.SetRealIPFrom,
			RealIPHeader:              vsc.cfgParams.RealIPHeader,
			RealIPRecursive:           vsc.cfgParams.RealIPRecursive,
			Snippets:                  serverSnippets,
			InternalRedirectLocations: internalRedirectLocations,
			Locations:                 locations,
			ReturnLocations:           returnLocations,
			HealthChecks:              healthChecks,
			TLSRedirect:               tlsRedirectConfig,
			ErrorPageLocations:        errorPageLocations,
			TLSPassthrough:            vsc.isTLSPassthrough,
			Allow:                     policiesCfg.Allow,
			Deny:                      policiesCfg.Deny,
			LimitReqOptions:           policiesCfg.RateLimit.Options,
			LimitReqs:                 policiesCfg.RateLimit.Reqs,
			LimitConnOptions:          policiesCfg.ConnectionLimit.Options,
			LimitConns:                policiesCfg.ConnectionLimit.Conns,
			JWTAuth:                   policiesCfg.JWTAuth.Auth,
			ExternalAuth:              policiesCfg.ExternalAuth,
			BasicAuth:                 policiesCfg.BasicAuth,
			JWTAuthList:               policiesCfg.JWTAuth.List,
			JWKSAuthEnabled:           policiesCfg.JWTAuth.JWKSEnabled,
			IngressMTLS:               policiesCfg.IngressMTLS,
			EgressMTLS:                policiesCfg.EgressMTLS,
			APIKey:                    policiesCfg.APIKey.Key,
			APIKeyEnabled:             policiesCfg.APIKey.Enabled,
			OIDC:                      policiesCfg.OIDC,
			OIDCProviderName:          getOIDCProviderName(policiesCfg),
			WAF:                       policiesCfg.WAF,
			Dos:                       dosCfg,
			Cache:                     policiesCfg.Cache,
			HSTS:                      policiesCfg.HSTS,
			PoliciesErrorReturn:       policiesCfg.ErrorReturn,
			VSNamespace:               vsEx.VirtualServer.Namespace,
			VSName:                    vsEx.VirtualServer.Name,
			DisableIPV6:               vsc.isIPV6Disabled,
			NGINXDebugLevel:           vsc.cfgParams.MainErrorLogLevel,
			ACMEChallengeActive:       acmeChallengeActive,
		},
		DynamicSSLReloadEnabled: vsc.DynamicSSLReloadEnabled,
		StaticSSLPath:           vsc.StaticSSLPath,
		KeyValZones:             keyValZones,
		KeyVals:                 keyVals,
		SplitClients:            splitClients,
		TwoWaySplitClients:      twoWaySplitClients,
		AppProtectLoadModule:    vsc.appProtectLoadModule,
		HTTP2:                   vsc.cfgParams.HTTP2,
	}

	return vsCfg, vsc.warnings
}

func (vsc *virtualServerConfigurator) generateExternalAuthLocation(policiesCfg policiesCfg, proxyURLUpstreamName string) version2.Location {
	var svcName string
	_, svcName = ParseServiceReference(policiesCfg.ExternalAuth.URI.Service, "")
	proxyPass := fmt.Sprintf("%s://%s%s", generateProxyPassProtocol(policiesCfg.ExternalAuth.SSLEnabled), proxyURLUpstreamName, policiesCfg.ExternalAuth.URI.Path)
	loc := version2.Location{
		Path:                    fmt.Sprintf("%q", policiesCfg.ExternalAuth.URI.InternalPath),
		Internal:                true,
		DisableWAF:              true,
		Snippets:                generateSnippets(true, policiesCfg.ExternalAuth.Snippets, nil),
		ProxyPass:               fmt.Sprintf("%q", proxyPass),
		ProxyPassRequestHeaders: true,
		ProxyPassRequestBody:    "off",
		ProxySetHeaders: []version2.Header{
			{Name: "Content-Length", Value: "0"},
			{Name: "Host", Value: "$host"},
			{Name: "X-Scheme", Value: "$scheme"},
			{Name: "X-Forwarded-Prefix", Value: ""},
			{Name: "X-Forwarded-URI", Value: "$request_uri"},
			{Name: "X-Forwarded-Method", Value: "$request_method"},
			{Name: "X-Original-URI", Value: "$request_uri"},
		},
		ProxyConnectTimeout:      generateTimeWithDefault(vsc.cfgParams.ProxyConnectTimeout, vsc.cfgParams.ProxyConnectTimeout),
		ProxyReadTimeout:         generateTimeWithDefault(vsc.cfgParams.ProxyReadTimeout, vsc.cfgParams.ProxyReadTimeout),
		ProxySendTimeout:         generateTimeWithDefault(vsc.cfgParams.ProxySendTimeout, vsc.cfgParams.ProxySendTimeout),
		ClientMaxBodySize:        "0",
		ProxyNextUpstream:        "error timeout",
		ProxyNextUpstreamTimeout: generateTimeWithDefault(vsc.cfgParams.ProxyNextUpstreamTimeout, "0s"),
		ServiceName:              svcName,
		IsVSR:                    false,
	}
	if policiesCfg.ExternalAuth.SSLVerify {
		loc.ProxySSLVerify = true
		loc.ProxySSLVerifyDepth = policiesCfg.ExternalAuth.SSLVerifyDepth
		loc.ProxySSLTrustedCertificate = policiesCfg.ExternalAuth.SSLTrustedCert
		loc.ProxySSLName = policiesCfg.ExternalAuth.SNIName
	}
	return loc
}

func (vsc *virtualServerConfigurator) getExAuthServicePort(cfg policiesCfg, vsEx *VirtualServerEx) uint16 {
	if len(cfg.ExternalAuth.ServicePorts) > 0 {
		port := cfg.ExternalAuth.ServicePorts[0]
		if port > 0 && port <= math.MaxUint16 {
			return uint16(port)
		}
	}

	var proxyPort uint16
	if cfg.ExternalAuth.URI.Port != "" {
		value, err := strconv.ParseUint(cfg.ExternalAuth.URI.Port, 10, 16)
		if err != nil {
			vsc.addWarningf(vsEx.VirtualServer, "Invalid port in ExternalAuth URI: %v. ExternalAuth location will be generated without a port. Error: %v", cfg.ExternalAuth.URI.Port, err)
		} else {
			proxyPort = uint16(value)
		}
	} else if cfg.ExternalAuth.SSLEnabled {
		proxyPort = 443
	} else {
		proxyPort = 80
	}
	return proxyPort
}

func (vsc *virtualServerConfigurator) generateExternalAuthOAuth2Location(policiesCfg policiesCfg, signinUpstreamName string) version2.Location {
	proxyPass := fmt.Sprintf("%s://%s", generateProxyPassProtocol(policiesCfg.ExternalAuth.SSLEnabled), signinUpstreamName)
	loc := version2.Location{
		Path:           fmt.Sprintf("%q", policiesCfg.ExternalAuth.SigninRedirectBasePath),
		AuthRequestOff: true,
		ProxyPass:      fmt.Sprintf("%q", proxyPass),
		ProxySetHeaders: []version2.Header{
			{Name: "X-Auth-Request-Redirect", Value: "$request_uri"},
			{Name: "Host", Value: "$host"},
			{Name: "X-Scheme", Value: "$scheme"},
		},
		ProxyConnectTimeout:      generateTimeWithDefault(vsc.cfgParams.ProxyConnectTimeout, vsc.cfgParams.ProxyConnectTimeout),
		ProxyReadTimeout:         generateTimeWithDefault(vsc.cfgParams.ProxyReadTimeout, vsc.cfgParams.ProxyReadTimeout),
		ProxySendTimeout:         generateTimeWithDefault(vsc.cfgParams.ProxySendTimeout, vsc.cfgParams.ProxySendTimeout),
		ClientMaxBodySize:        "0",
		ProxyNextUpstream:        "error timeout",
		ProxyNextUpstreamTimeout: generateTimeWithDefault(vsc.cfgParams.ProxyNextUpstreamTimeout, "0s"),
		ServiceName:              policiesCfg.ExternalAuth.URI.Upstream,
		IsVSR:                    false,
		ProxyPassRequestHeaders:  true,
	}
	if policiesCfg.ExternalAuth.SSLVerify {
		loc.ProxySSLVerify = true
		loc.ProxySSLVerifyDepth = policiesCfg.ExternalAuth.SSLVerifyDepth
		loc.ProxySSLTrustedCertificate = policiesCfg.ExternalAuth.SSLTrustedCert
		loc.ProxySSLName = policiesCfg.ExternalAuth.SNIName
	}
	return loc
}

func (vsc *virtualServerConfigurator) mergeWarnings(routeWarnings Warnings) {
	for obj, msgs := range routeWarnings {
		vsc.addWarnings(obj, msgs)
	}
}

func generateUpstreams(
	http2 bool,
	vsc *virtualServerConfigurator,
	u conf_v1.Upstream,
	owner runtime.Object,
	ownerNamespace string,
	upstreamNamer *upstreamNamer,
	vsEx *VirtualServerEx,
	upstreams []version2.Upstream,
	crUpstreams map[string]conf_v1.Upstream,
	healthChecks []version2.HealthCheck,
	statusMatches []version2.StatusMatch,
) ([]version2.Upstream, []version2.HealthCheck, []version2.StatusMatch) {
	if !http2 && isGRPC(u.Type) {
		vsc.addWarningf(owner, "gRPC cannot be configured for upstream %s. gRPC requires enabled HTTP/2", u.Name)
	}

	upstreamName := upstreamNamer.GetNameForUpstream(u.Name)
	endpoints := vsc.generateEndpointsForUpstream(owner, ownerNamespace, u, vsEx)
	backup := vsc.generateBackupEndpointsForUpstream(vsEx.VirtualServer, ownerNamespace, u, vsEx)

	// isExternalNameSvc is always false for OSS
	_, isExternalNameSvc := vsEx.ExternalNameSvcs[GenerateExternalNameSvcKey(ownerNamespace, u.Service)]
	ups := vsc.generateUpstream(owner, upstreamName, u, isExternalNameSvc, endpoints, backup)
	upstreams = append(upstreams, ups)
	u.TLS.Enable = isTLSEnabled(u)
	u.ProxyHTTPVersion = vsc.resolveUpstreamProxyHTTPVersion(owner, ownerNamespace, u, vsEx)
	crUpstreams[upstreamName] = u

	if hc := generateHealthCheck(u, upstreamName, vsc.cfgParams); hc != nil {
		healthChecks = append(healthChecks, *hc)
		if u.HealthCheck.StatusMatch != "" {
			statusMatches = append(
				statusMatches,
				generateUpstreamStatusMatch(upstreamName, u.HealthCheck.StatusMatch),
			)
		}
	}
	return upstreams, healthChecks, statusMatches
}

// resolveUpstreamProxyHTTPVersion determines the HTTP version used for connections to the
// servers of a single upstream. gRPC upstreams are left unset: they are proxied with grpc_pass,
// which always uses HTTP/2, and never render proxy_http_version.
func (vsc *virtualServerConfigurator) resolveUpstreamProxyHTTPVersion(
	owner runtime.Object,
	ownerNamespace string,
	upstream conf_v1.Upstream,
	vsEx *VirtualServerEx,
) string {
	if isGRPC(upstream.Type) {
		if upstream.ProxyHTTPVersion != "" {
			vsc.addWarningf(owner,
				"proxy-http-version is ignored for upstream %s because it has type grpc, which always uses HTTP/2",
				upstream.Name)
		}
		return ""
	}

	serviceNamespace, serviceName := ParseServiceReference(upstream.Service, ownerNamespace)
	endpointsKey := GenerateEndpointsKey(serviceNamespace, serviceName, upstream.Subselector, upstream.Port)

	return resolveProxyHTTPVersion(upstream.ProxyHTTPVersion, vsEx.ServiceAppProtocols[endpointsKey])
}

func generateAPIKeyClientMap(mapName string, apiKeyClients []apiKeyClient) *version2.Map {
	defaultParam := version2.Parameter{
		Value:  "default",
		Result: "\"\"",
	}

	params := []version2.Parameter{defaultParam}
	for _, client := range apiKeyClients {
		params = append(params, version2.Parameter{
			Value:  fmt.Sprintf("\"%s\"", client.HashedKey),
			Result: fmt.Sprintf("\"%s\"", client.ClientID),
		})
	}

	sourceName := "$apikey_auth_token"

	return &version2.Map{
		Source:     sourceName,
		Variable:   fmt.Sprintf("$%s", mapName),
		Parameters: params,
	}
}

func addCacheZone(cacheZones *[]version2.CacheZone, cache *version2.Cache) {
	if cache == nil {
		return
	}

	zoneSize := "10m" // default
	if cache.ZoneSize != "" {
		zoneSize = cache.ZoneSize
	}

	cacheZone := version2.CacheZone{
		Name:             cache.ZoneName,
		Size:             zoneSize,
		Path:             fmt.Sprintf("/var/cache/nginx/%s", cache.ZoneName),
		Levels:           cache.Levels, // Pass Levels from Cache to CacheZone
		Inactive:         cache.Inactive,
		UseTempPath:      cache.UseTempPath,
		MaxSize:          cache.MaxSize,
		MinFree:          cache.MinFree,
		ManagerFiles:     cache.ManagerFiles,
		ManagerSleep:     cache.ManagerSleep,
		ManagerThreshold: cache.ManagerThreshold,
	}

	// Check for duplicates
	for _, existing := range *cacheZones {
		if existing.Name == cacheZone.Name {
			return // Already exists, don't add duplicate
		}
	}

	*cacheZones = append(*cacheZones, cacheZone)
}

func removeDuplicateLimitReqZones(rlz []version2.LimitReqZone) []version2.LimitReqZone {
	encountered := make(map[string]bool)
	result := []version2.LimitReqZone{}

	for _, v := range rlz {
		if !encountered[v.ZoneName] {
			encountered[v.ZoneName] = true
			result = append(result, v)
		}
	}

	return result
}

func removeDuplicateLimitConnZones(zones []version2.LimitConnZone) []version2.LimitConnZone {
	encountered := make(map[string]bool)
	var result []version2.LimitConnZone

	for _, z := range zones {
		if !encountered[z.ZoneName] {
			encountered[z.ZoneName] = true
			result = append(result, z)
		}
	}

	return result
}

func removeDuplicateOIDCProviders(providers []version2.OIDCProvider) []version2.OIDCProvider {
	if len(providers) == 0 {
		return nil
	}
	encountered := make(map[string]bool)
	encounteredPostLogoutPath := make(map[string]bool)
	var result []version2.OIDCProvider

	for _, v := range providers {
		if encountered[v.Name] {
			continue
		}
		encountered[v.Name] = true

		// Post-logout locations carry no provider identity (a static "you
		// have been logged out" page), so multiple providers may share a
		// path. addOIDCNativeConfig() already drops PostLogoutLocation on
		// all but the first provider that claims a given path; this is a
		// defensive second pass so the template can never emit two
		// identical `location` blocks regardless of how providers reach
		// this aggregation point.
		if v.PostLogoutLocation != nil {
			if encounteredPostLogoutPath[v.PostLogoutLocation.Path] {
				v.PostLogoutLocation = nil
			} else {
				encounteredPostLogoutPath[v.PostLogoutLocation.Path] = true
			}
		}

		result = append(result, v)
	}

	return result
}

func removeDuplicateMaps(maps []version2.Map) []version2.Map {
	if len(maps) == 0 {
		return nil
	}

	encountered := make(map[string]struct{})
	result := make([]version2.Map, 0)

	for _, v := range maps {
		if _, ok := encountered[fmt.Sprintf("%v%v", v.Source, v.Variable)]; !ok {
			encountered[fmt.Sprintf("%v%v", v.Source, v.Variable)] = struct{}{}
			result = append(result, v)
		}
	}

	return result
}

func removeDuplicateAuthJWTClaimSets(ajcs []version2.AuthJWTClaimSet) []version2.AuthJWTClaimSet {
	encountered := make(map[string]bool)
	var result []version2.AuthJWTClaimSet

	for _, v := range ajcs {
		if !encountered[v.Variable] {
			encountered[v.Variable] = true
			result = append(result, v)
		}
	}

	return result
}

func hasDuplicateMapDefaults(m *version2.Map) bool {
	count := 0

	for _, p := range m.Parameters {
		if p.Value == "default" {
			count++
		}
	}

	return count > 1
}

func getOIDCProviderName(cfg policiesCfg) string {
	if cfg.OIDCProvider != nil {
		return cfg.OIDCProvider.Name
	}
	return ""
}

func addPoliciesCfgToLocation(cfg policiesCfg, location *version2.Location) {
	location.Allow = cfg.Allow
	location.Deny = cfg.Deny
	location.LimitReqOptions = cfg.RateLimit.Options
	location.LimitReqs = cfg.RateLimit.Reqs
	location.LimitConnOptions = cfg.ConnectionLimit.Options
	location.LimitConns = cfg.ConnectionLimit.Conns
	location.JWTAuth = cfg.JWTAuth.Auth
	location.ExternalAuth = cfg.ExternalAuth
	location.BasicAuth = cfg.BasicAuth
	location.EgressMTLS = cfg.EgressMTLS
	if cfg.OIDCProvider != nil {
		location.OIDCProviderName = cfg.OIDCProvider.Name
	} else if cfg.OIDC != nil {
		location.OIDC = true
	}
	location.WAF = cfg.WAF
	location.APIKey = cfg.APIKey.Key
	location.Cache = cfg.Cache
	location.PoliciesErrorReturn = cfg.ErrorReturn

	if cfg.ExternalAuth != nil && cfg.ExternalAuth.SigninURL != "" {
		location.ProxyInterceptErrors = true
	}

	// Add CORS headers if present
	if len(cfg.CORSHeaders) > 0 {
		location.AddHeaders = append(location.AddHeaders, cfg.CORSHeaders...)
		location.CORSEnabled = true
	}
}

// jwtRoutingRoute records a route that matches on JWT claims, for the passes that run after all routes:
// claim registration (R10) and the auth_jwt_require reset (S29).
type jwtRoutingRoute struct {
	path        string
	owner       runtime.Object
	claimSets   []version2.AuthJWTClaimSet
	mapStart    int
	mapEnd      int
	entryIndex  int
	targetIndex []int
	// failed is set when the route already fails closed (R3), so its claims are not registered.
	failed bool
}

// jwtRoutingFailure returns why a route with JWT conditions cannot validate the token before routing (R3),
// or "" if it can. Its effective JWT validation must be a JWTAuth policy: OIDC validates a different token.
//
// A route inherits spec-level legacy OIDC through route.OIDC. A spec-level native OIDC provider renders
// auth_oidc in the server block, which every location inherits unless it sets its own.
func jwtRoutingFailure(route, spec policiesCfg) string {
	if route.OIDC != nil || route.OIDCProvider != nil || spec.OIDCProvider != nil {
		return "uses OIDC"
	}
	if route.JWTAuth.Auth == nil && spec.JWTAuth.Auth == nil {
		return "has no JWT policy"
	}
	return ""
}

// effectiveJWTAuth returns the JWT policy that validates the token in a route's locations.
func effectiveJWTAuth(route, spec policiesCfg) *version2.JWTAuth {
	if route.JWTAuth.Auth != nil {
		return route.JWTAuth.Auth
	}
	return spec.JWTAuth.Auth
}

// generateJWTRoutingEntry turns the entry location of a route with JWT conditions into one that enforces the
// route's policies before routing (R1, R2). Policies that the route does not set are inherited from the
// server, as in the target locations. The action settings of the targets are not rendered here.
func generateJWTRoutingEntry(irl version2.InternalRedirectLocation, route, spec policiesCfg, targets []version2.Location,
	errorPages []version2.ErrorPage, dos *version2.Dos, addHeaderInherit string,
) version2.InternalRedirectLocation {
	irl.ValidateBeforeRouting = true
	irl.PoliciesErrorReturn = route.ErrorReturn
	irl.Allow = route.Allow
	irl.Deny = route.Deny
	irl.JWTAuth = route.JWTAuth.Auth
	irl.ExternalAuth = route.ExternalAuth
	irl.BasicAuth = route.BasicAuth
	irl.APIKey = route.APIKey.Key
	irl.WAF = route.WAF
	irl.Dos = dos
	irl.AddHeaderInherit = addHeaderInherit
	irl.ErrorPages = errorPages

	// R8: limit_req and limit_conn run once per request. A spec-level limit inherited by the entry would run
	// there and the target's route limit would be skipped, so the route's limits move to the entry only then.
	if len(route.RateLimit.Reqs) > 0 && len(spec.RateLimit.Reqs) > 0 {
		irl.LimitReqs = route.RateLimit.Reqs
		irl.LimitReqOptions = route.RateLimit.Options
	}
	if len(route.ConnectionLimit.Conns) > 0 && len(spec.ConnectionLimit.Conns) > 0 {
		irl.LimitConns = route.ConnectionLimit.Conns
		irl.LimitConnOptions = route.ConnectionLimit.Options
	}

	// CORS headers only: action response headers belong to the targets.
	if len(route.CORSHeaders) > 0 {
		irl.AddHeaders = append(irl.AddHeaders, route.CORSHeaders...)
		irl.CORSEnabled = true
	}
	if len(irl.AddHeaders) > 0 && spec.HSTS != nil &&
		addHeaderInherit != addHeaderInheritOn && addHeaderInherit != addHeaderInheritMerge {
		irl.HSTS = spec.HSTS
	}

	irl.GRPCErrorPages = len(targets) > 0
	for _, t := range targets {
		if t.GRPCPass == "" {
			irl.GRPCErrorPages = false
			break
		}
	}
	return irl
}

// failJWTRoutingRoute makes the entry and the targets of a JWT route return 500 (R3, R10).
func failJWTRoutingRoute(r *jwtRoutingRoute, internalRedirectLocations []version2.InternalRedirectLocation, locations []version2.Location) {
	r.failed = true
	errReturn := &version2.Return{Code: 500}
	internalRedirectLocations[r.entryIndex].PoliciesErrorReturn = errReturn
	for _, i := range r.targetIndex {
		locations[i].PoliciesErrorReturn = errReturn
	}
}

// addJWTRoutingRoute records a JWT route and appends its entry location, failing closed when the route cannot
// validate the token (R3). The route's target locations must already be appended to locations.
func (vsc *virtualServerConfigurator) addJWTRoutingRoute(
	routes []jwtRoutingRoute, cfg routingCfg, routePath string, owner runtime.Object,
	route, spec policiesCfg, errorPages []version2.ErrorPage, dos *version2.Dos, addHeaderInherit string,
	internalRedirectLocations []version2.InternalRedirectLocation, locations []version2.Location, mapEnd int,
) ([]jwtRoutingRoute, []version2.InternalRedirectLocation) {
	r := jwtRoutingRoute{
		path:       routePath,
		owner:      owner,
		claimSets:  cfg.AuthJWTClaimSets,
		mapStart:   mapEnd - len(cfg.Maps),
		mapEnd:     mapEnd,
		entryIndex: len(internalRedirectLocations),
	}
	for i := range cfg.Locations {
		r.targetIndex = append(r.targetIndex, len(locations)-len(cfg.Locations)+i)
	}

	internalRedirectLocations = append(internalRedirectLocations,
		generateJWTRoutingEntry(cfg.InternalRedirectLocation, route, spec, cfg.Locations, errorPages, dos, addHeaderInherit))

	if reason := jwtRoutingFailure(route, spec); reason != "" {
		vsc.addWarningf(owner, "Route %s matches on JWT claims or headers but %s; requests to it return 500", routePath, reason)
		failJWTRoutingRoute(&r, internalRedirectLocations, locations)
	} else if auth := effectiveJWTAuth(route, spec); auth.JwksURI.JwksHost != "" && auth.KeyCache == "" {
		// R5: the token is validated in the entry and again in the target; without a key cache, each fetches the JWKS.
		vsc.addWarningf(owner, "Route %s matches on JWT claims with a JWT policy that uses jwksURI without keyCache; set keyCache to avoid fetching the JWKS twice per request", routePath)
	}

	return append(routes, r), internalRedirectLocations
}

// registerJWTRoutingClaims registers the claims of JWT routes after every policy (R10), so a routing claim
// never rejects or replaces a policy's claim. A route whose claim collides fails closed. It returns the claim
// sets to render, which come after every policy claim set.
func (vsc *virtualServerConfigurator) registerJWTRoutingClaims(routes []jwtRoutingRoute, jwtClaims jwtClaimRegistry,
	internalRedirectLocations []version2.InternalRedirectLocation, locations []version2.Location,
) []version2.AuthJWTClaimSet {
	var claimSets []version2.AuthJWTClaimSet
	for i := range routes {
		r := &routes[i]
		if r.failed || len(r.claimSets) == 0 {
			continue
		}
		if conflict := jwtClaims.claimRouting(r.claimSets); conflict != "" {
			vsc.addWarningf(r.owner, "Route %s matches on a JWT claim that conflicts with another claim of this VirtualServer: %s; requests to it return 500", r.path, conflict)
			failJWTRoutingRoute(r, internalRedirectLocations, locations)
			continue
		}
		claimSets = append(claimSets, r.claimSets...)
	}
	return claimSets
}

// NGINX resolves map sources at config load, even when the entry always returns 500.
func stubRejectedJWTMaps(routes []jwtRoutingRoute, maps []version2.Map) {
	for _, r := range routes {
		if !r.failed {
			continue
		}
		for i := r.mapStart; i < r.mapEnd; i++ {
			if strings.HasPrefix(maps[i].Source, "$jwt_") {
				maps[i].Source = "$uri"
				maps[i].Parameters = []version2.Parameter{{Value: "default", Result: "0"}}
			}
		}
	}
}

func addPoliciesCfgToLocations(cfg policiesCfg, locations []version2.Location) {
	for i := range locations {
		addPoliciesCfgToLocation(cfg, &locations[i])
	}
}

func addDosConfigToLocations(dosCfg *version2.Dos, locations []version2.Location) {
	for i := range locations {
		locations[i].Dos = dosCfg
	}
}

func addAddHeaderInheritToLocations(addHeaderInherit string, locations []version2.Location) {
	for i := range locations {
		locations[i].AddHeaderInherit = addHeaderInherit
	}
}

func addHSTSToLocationsWithAddHeaders(hsts *version2.HSTS, locations []version2.Location) {
	if hsts == nil {
		return
	}
	for i := range locations {
		if len(locations[i].AddHeaders) > 0 &&
			locations[i].AddHeaderInherit != addHeaderInheritOn &&
			locations[i].AddHeaderInherit != addHeaderInheritMerge {
			locations[i].HSTS = hsts
		}
	}
}

func getUpstreamResourceLabels(owner runtime.Object) version2.UpstreamLabels {
	var resourceType, resourceName, resourceNamespace string

	switch owner := owner.(type) {
	case *conf_v1.VirtualServer:
		resourceType = "virtualserver"
		resourceName = owner.Name
		resourceNamespace = owner.Namespace
	case *conf_v1.VirtualServerRoute:
		resourceType = "virtualserverroute"
		resourceName = owner.Name
		resourceNamespace = owner.Namespace
	}

	return version2.UpstreamLabels{
		ResourceType:      resourceType,
		ResourceName:      resourceName,
		ResourceNamespace: resourceNamespace,
	}
}

func (vsc *virtualServerConfigurator) generateUpstream(
	owner runtime.Object,
	upstreamName string,
	upstream conf_v1.Upstream,
	isExternalNameSvc bool,
	endpoints []string,
	backupEndpoints []string,
) version2.Upstream {
	var upsServers []version2.UpstreamServer
	for _, e := range endpoints {
		s := version2.UpstreamServer{
			Address: e,
		}
		upsServers = append(upsServers, s)
	}
	sort.Slice(upsServers, func(i, j int) bool {
		return upsServers[i].Address < upsServers[j].Address
	})

	var upsBackupServers []version2.UpstreamServer
	for _, be := range backupEndpoints {
		s := version2.UpstreamServer{
			Address: be,
		}
		upsBackupServers = append(upsBackupServers, s)
	}
	sort.Slice(upsBackupServers, func(i, j int) bool {
		return upsBackupServers[i].Address < upsBackupServers[j].Address
	})

	lbMethod := generateLBMethod(upstream.LBMethod, vsc.cfgParams.LBMethod)

	upstreamLabels := getUpstreamResourceLabels(owner)
	upstreamLabels.Service = upstream.Service

	ups := version2.Upstream{
		Name:             upstreamName,
		UpstreamLabels:   upstreamLabels,
		Servers:          upsServers,
		Resolve:          isExternalNameSvc,
		LBMethod:         lbMethod,
		SessionCookie:    generateSessionCookie(upstream.SessionCookie),
		Keepalive:        generateIntFromPointer(upstream.Keepalive, vsc.cfgParams.Keepalive),
		MaxFails:         generateIntFromPointer(upstream.MaxFails, vsc.cfgParams.MaxFails),
		FailTimeout:      generateTimeWithDefault(upstream.FailTimeout, vsc.cfgParams.FailTimeout),
		MaxConns:         generateIntFromPointer(upstream.MaxConns, vsc.cfgParams.MaxConns),
		UpstreamZoneSize: vsc.cfgParams.UpstreamZoneSize,
		BackupServers:    upsBackupServers,
	}

	if vsc.isPlus {
		ups.SlowStart = vsc.generateSlowStartForPlus(owner, upstream, lbMethod)
		ups.Queue = generateQueueForPlus(upstream.Queue, "60s")
		ups.NTLM = upstream.NTLM
	}

	return ups
}

func (vsc *virtualServerConfigurator) generateSlowStartForPlus(
	owner runtime.Object,
	upstream conf_v1.Upstream,
	lbMethod string,
) string {
	if upstream.SlowStart == "" {
		return ""
	}

	_, isIncompatible := incompatibleLBMethodsForSlowStart[lbMethod]
	isHash := strings.HasPrefix(lbMethod, "hash")
	if isIncompatible || isHash {
		msgFmt := "Slow start will be disabled for upstream %v because lb method '%v' is incompatible with slow start"
		vsc.addWarningf(owner, msgFmt, upstream.Name, lbMethod)
		return ""
	}

	return generateTime(upstream.SlowStart)
}

func generateHealthCheck(
	upstream conf_v1.Upstream,
	upstreamName string,
	cfgParams *ConfigParams,
) *version2.HealthCheck {
	if upstream.HealthCheck == nil || !upstream.HealthCheck.Enable {
		return nil
	}

	hc := newHealthCheckWithDefaults(upstream, upstreamName, cfgParams)

	if upstream.HealthCheck.Path != "" {
		hc.URI = upstream.HealthCheck.Path
	}

	if upstream.HealthCheck.Interval != "" {
		hc.Interval = generateTime(upstream.HealthCheck.Interval)
	}

	if upstream.HealthCheck.Jitter != "" {
		hc.Jitter = generateTime(upstream.HealthCheck.Jitter)
	}

	if upstream.HealthCheck.KeepaliveTime != "" {
		hc.KeepaliveTime = generateTime(upstream.HealthCheck.KeepaliveTime)
	}

	if upstream.HealthCheck.Fails > 0 {
		hc.Fails = upstream.HealthCheck.Fails
	}

	if upstream.HealthCheck.Passes > 0 {
		hc.Passes = upstream.HealthCheck.Passes
	}

	if upstream.HealthCheck.ConnectTimeout != "" {
		hc.ProxyConnectTimeout = generateTime(upstream.HealthCheck.ConnectTimeout)
	}

	if upstream.HealthCheck.ReadTimeout != "" {
		hc.ProxyReadTimeout = generateTime(upstream.HealthCheck.ReadTimeout)
	}

	if upstream.HealthCheck.SendTimeout != "" {
		hc.ProxySendTimeout = generateTime(upstream.HealthCheck.SendTimeout)
	}

	for _, h := range upstream.HealthCheck.Headers {
		hc.Headers[h.Name] = h.Value
	}

	if upstream.HealthCheck.TLS != nil {
		hc.ProxyPass = fmt.Sprintf("%v://%v", generateProxyPassProtocol(upstream.HealthCheck.TLS.Enable), upstreamName)
	}

	if upstream.HealthCheck.StatusMatch != "" {
		hc.Match = generateStatusMatchName(upstreamName)
	}

	hc.Port = upstream.HealthCheck.Port

	hc.Mandatory = upstream.HealthCheck.Mandatory

	hc.Persistent = upstream.HealthCheck.Persistent

	hc.GRPCStatus = upstream.HealthCheck.GRPCStatus

	hc.GRPCService = upstream.HealthCheck.GRPCService

	return hc
}

func generateSessionCookie(sc *conf_v1.SessionCookie) *version2.SessionCookie {
	if sc == nil || !sc.Enable {
		return nil
	}

	return &version2.SessionCookie{
		Enable:   true,
		Name:     sc.Name,
		Path:     sc.Path,
		Expires:  sc.Expires,
		Domain:   sc.Domain,
		HTTPOnly: sc.HTTPOnly,
		Secure:   sc.Secure,
		SameSite: sc.SameSite,
	}
}

func generateStatusMatchName(upstreamName string) string {
	return fmt.Sprintf("%s_match", upstreamName)
}

func generateUpstreamStatusMatch(upstreamName string, status string) version2.StatusMatch {
	return version2.StatusMatch{
		Name: generateStatusMatchName(upstreamName),
		Code: status,
	}
}

// GenerateExternalNameSvcKey returns the key to identify an ExternalName service.
func GenerateExternalNameSvcKey(namespace string, service string) string {
	return fmt.Sprintf("%v/%v", namespace, service)
}

func generateLBMethod(method string, defaultMethod string) string {
	if method == "" {
		return defaultMethod
	} else if method == "round_robin" {
		return ""
	}
	return method
}

func generateIntFromPointer(n *int, defaultN int) int {
	if n == nil {
		return defaultN
	}
	return *n
}

func upstreamHasKeepalive(upstream conf_v1.Upstream, cfgParams *ConfigParams) bool {
	if upstream.Keepalive != nil {
		return *upstream.Keepalive != 0
	}
	return cfgParams.Keepalive != 0
}

func generateRewrites(path string, proxy *conf_v1.ActionProxy, internal bool, originalPath string, grpcEnabled bool) []string {
	if proxy == nil || proxy.RewritePath == "" {
		if grpcEnabled && internal {
			return []string{"^ $request_uri break"}
		}
		return nil
	}

	if originalPath != "" {
		path = originalPath
	}

	isRegex := false
	if strings.HasPrefix(path, "~") {
		isRegex = true
	}

	trimmedPath := strings.TrimPrefix(strings.TrimPrefix(path, "~"), "*")
	trimmedPath = strings.TrimSpace(trimmedPath)

	var rewrites []string

	if internal {
		// For internal locations only, recover the original request_uri without (!) the arguments.
		// This is necessary, because if we just use $request_uri (which includes the arguments),
		// the rewrite that follows will result in an URI with duplicated arguments:
		// for example, /test%3Fhello=world?hello=world instead of /test?hello=world
		rewrites = append(rewrites, "^ $request_uri_no_args")
	}

	if isRegex {
		rewrites = append(rewrites, fmt.Sprintf(`"^%v" "%v" break`, trimmedPath, proxy.RewritePath))
	} else if internal {
		rewrites = append(rewrites, fmt.Sprintf(`"^%v(.*)$" "%v$1" break`, trimmedPath, proxy.RewritePath))
	}

	return rewrites
}

func generateProxyPassRewrite(path string, proxy *conf_v1.ActionProxy, internal bool) string {
	if proxy == nil || internal {
		return ""
	}

	if strings.HasPrefix(path, "/") || strings.HasPrefix(path, "=") || strings.HasPrefix(path, "^~") {
		return proxy.RewritePath
	}

	return ""
}

func generateProxyPass(tlsEnabled bool, upstreamName string, internal bool, proxy *conf_v1.ActionProxy) string {
	proxyPass := fmt.Sprintf("%v://%v", generateProxyPassProtocol(tlsEnabled), upstreamName)

	if internal && (proxy == nil || proxy.RewritePath == "") {
		return fmt.Sprintf("%v$request_uri", proxyPass)
	}

	return proxyPass
}

func generateProxyPassProtocol(enableTLS bool) string {
	if enableTLS {
		return "https"
	}
	return "http"
}

func generateGRPCPass(grpcEnabled bool, tlsEnabled bool, upstreamName string) string {
	grpcPass := fmt.Sprintf("%v://%v", generateGRPCPassProtocol(tlsEnabled), upstreamName)

	if !grpcEnabled {
		return ""
	}

	return grpcPass
}

func generateGRPCPassProtocol(enableTLS bool) string {
	if enableTLS {
		return "grpcs"
	}
	return "grpc"
}

func generateString(s string, defaultS string) string {
	if s == "" {
		return defaultS
	}
	return s
}

func generateTime(value string) string {
	// it is expected that the value has been validated prior to call generateTime
	parsed, _ := ParseTime(value)
	return parsed
}

func generateTimeWithDefault(value string, defaultValue string) string {
	if value == "" {
		// we don't transform the default value yet
		// this is done for backward compatibility, as the time values in the ConfigMap are not validated yet
		return defaultValue
	}

	return generateTime(value)
}

func generateSnippets(enableSnippets bool, snippet string, defaultSnippets []string) []string {
	if !enableSnippets || snippet == "" {
		return defaultSnippets
	}
	return strings.Split(snippet, "\n")
}

func generateBuffers(s *conf_v1.UpstreamBuffers, defaultS string) string {
	if s == nil {
		return defaultS
	}
	return fmt.Sprintf("%v %v", s.Number, s.Size)
}

func generateBool(s *bool, defaultS bool) bool {
	if s != nil {
		return *s
	}
	return defaultS
}

func generatePath(path string) string {
	// Format the longest prefix match with a space between the modifier and the path
	if strings.HasPrefix(path, "^~") {
		return fmt.Sprintf(`^~ %v`, strings.TrimLeftFunc(strings.TrimPrefix(path, "^~"), unicode.IsSpace))
	}
	// Wrap the regular expression (if present) inside double quotes (") to avoid NGINX parsing errors
	if strings.HasPrefix(path, "~*") {
		return fmt.Sprintf(`~* "%v"`, strings.TrimLeftFunc(strings.TrimPrefix(path, "~*"), unicode.IsSpace))
	}
	if strings.HasPrefix(path, "~") {
		return fmt.Sprintf(`~ "%v"`, strings.TrimLeftFunc(strings.TrimPrefix(path, "~"), unicode.IsSpace))
	}
	// Format the exact match with a space between the modifier and the path
	if strings.HasPrefix(path, "=") {
		return fmt.Sprintf(`= %v`, strings.TrimLeftFunc(strings.TrimPrefix(path, "="), unicode.IsSpace))
	}

	return path
}

func generateReturnBlock(text string, code int, defaultCode int) *version2.Return {
	returnBlock := &version2.Return{
		Code: defaultCode,
		Text: text,
	}

	if code != 0 {
		returnBlock.Code = code
	}

	return returnBlock
}

type errorPageDetails struct {
	pages []conf_v1.ErrorPage
	index int
	owner runtime.Object
}

// locationContext holds the inputs shared by every location generated for one route or subroute:
// the route location itself and its split and match locations.
type locationContext struct {
	upstreamNamer  *upstreamNamer
	crUpstreams    map[string]conf_v1.Upstream
	cfgParams      *ConfigParams
	errorPages     errorPageDetails
	originalPath   string
	locSnippets    string
	enableSnippets bool
	isVSR          bool
	vsrName        string
	vsrNamespace   string
	warnings       Warnings
	policyHeaders  []version2.Header
}

func generateLocation(rc locationContext, path string, action *conf_v1.Action, internal bool, retLocIndex int,
) (version2.Location, *version2.ReturnLocation) {
	locationSnippets := generateSnippets(rc.enableSnippets, rc.locSnippets, rc.cfgParams.LocationSnippets)

	if action.Redirect != nil {
		return generateLocationForRedirect(path, locationSnippets, action.Redirect), nil
	}

	if action.Return != nil {
		return generateLocationForReturn(path, rc.cfgParams.LocationSnippets, action.Return, retLocIndex)
	}

	upstreamName := rc.upstreamNamer.GetNameForUpstreamFromAction(action)
	upstream := rc.crUpstreams[upstreamName]

	checkGrpcErrorPageCodes(rc.errorPages, isGRPC(upstream.Type), upstream.Name, rc.warnings)

	serviceNamespace, serviceName := ParseServiceReference(upstream.Service, rc.upstreamNamer.namespace)
	proxySSLName := generateProxySSLName(serviceName, serviceNamespace)

	return generateLocationForProxying(path, upstreamName, upstream, rc.cfgParams, rc.errorPages.pages, internal,
		rc.errorPages.index, proxySSLName, action.Proxy, rc.originalPath, locationSnippets, rc.isVSR, rc.vsrName, rc.vsrNamespace, serviceName, rc.policyHeaders), nil
}

// generateProxySetHeaders merges here, not in the template, because the template's default-header
// checks only see this list. Precedence, case-insensitive: route requestHeaders, policy headers, NIC
// defaults. The fallback Host is added only if neither the route nor a policy sets one.
func generateProxySetHeaders(proxy *conf_v1.ActionProxy, useForwardedHeaders bool, policyHeaders []version2.Header) []version2.Header {
	var headers []version2.Header

	seen := make(map[string]struct{})

	if proxy != nil && proxy.RequestHeaders != nil {
		for _, h := range proxy.RequestHeaders.Set {
			headers = append(headers, version2.Header{
				Name:  h.Name,
				Value: h.Value,
			})
			seen[strings.ToLower(h.Name)] = struct{}{}
		}
	}

	for _, h := range policyHeaders {
		lower := strings.ToLower(h.Name)
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		headers = append(headers, h)
	}

	_, hasHostHeader := seen["host"]
	if !hasHostHeader {
		hostVal := "$host"
		if useForwardedHeaders {
			hostVal = "$forwarded_host"
		}
		headers = append(headers, version2.Header{Name: "Host", Value: hostVal})
	}

	return headers
}

func generateProxyPassRequestHeaders(proxy *conf_v1.ActionProxy) bool {
	if proxy == nil || proxy.RequestHeaders == nil {
		return true
	}

	if proxy.RequestHeaders.Pass != nil {
		return *proxy.RequestHeaders.Pass
	}

	return true
}

func generateProxyHideHeaders(proxy *conf_v1.ActionProxy) []string {
	if proxy == nil || proxy.ResponseHeaders == nil {
		return nil
	}

	return proxy.ResponseHeaders.Hide
}

func generateProxyPassHeaders(proxy *conf_v1.ActionProxy) []string {
	if proxy == nil || proxy.ResponseHeaders == nil {
		return nil
	}

	return proxy.ResponseHeaders.Pass
}

func generateProxyIgnoreHeaders(proxy *conf_v1.ActionProxy) string {
	if proxy == nil || proxy.ResponseHeaders == nil {
		return ""
	}

	return strings.Join(proxy.ResponseHeaders.Ignore, " ")
}

func generateProxyAddHeaders(proxy *conf_v1.ActionProxy) []version2.AddHeader {
	if proxy == nil || proxy.ResponseHeaders == nil {
		return nil
	}

	var addHeaders []version2.AddHeader
	for _, h := range proxy.ResponseHeaders.Add {
		addHeaders = append(addHeaders, version2.AddHeader{
			Header: version2.Header{
				Name:  h.Name,
				Value: h.Value,
			},
			Always: h.Always,
		})
	}

	return addHeaders
}

func generateLocationForProxying(path string, upstreamName string, upstream conf_v1.Upstream,
	cfgParams *ConfigParams, errorPages []conf_v1.ErrorPage, internal bool, errPageIndex int,
	proxySSLName string, proxy *conf_v1.ActionProxy, originalPath string, locationSnippets []string, isVSR bool, vsrName string, vsrNamespace string, serviceName string, policyHeaders []version2.Header,
) version2.Location {
	return version2.Location{
		Path:                     generatePath(path),
		Internal:                 internal,
		Snippets:                 locationSnippets,
		ProxyConnectTimeout:      generateTimeWithDefault(upstream.ProxyConnectTimeout, cfgParams.ProxyConnectTimeout),
		ProxyReadTimeout:         generateTimeWithDefault(upstream.ProxyReadTimeout, cfgParams.ProxyReadTimeout),
		ProxySendTimeout:         generateTimeWithDefault(upstream.ProxySendTimeout, cfgParams.ProxySendTimeout),
		ClientMaxBodySize:        generateString(upstream.ClientMaxBodySize, cfgParams.ClientMaxBodySize),
		ClientBodyBufferSize:     generateString(upstream.ClientBodyBufferSize, cfgParams.ClientBodyBufferSize),
		ProxyMaxTempFileSize:     cfgParams.ProxyMaxTempFileSize,
		ProxyBuffering:           generateBool(upstream.ProxyBuffering, cfgParams.ProxyBuffering),
		ProxyBuffers:             generateBuffers(upstream.ProxyBuffers, cfgParams.ProxyBuffers),
		ProxyBufferSize:          generateString(upstream.ProxyBufferSize, cfgParams.ProxyBufferSize),
		ProxyBusyBuffersSize:     generateString(upstream.ProxyBusyBuffersSize, cfgParams.ProxyBusyBuffersSize),
		ProxyPass:                generateProxyPass(upstream.TLS.Enable, upstreamName, internal, proxy),
		ProxyNextUpstream:        generateString(upstream.ProxyNextUpstream, "error timeout"),
		ProxyNextUpstreamTimeout: generateTimeWithDefault(upstream.ProxyNextUpstreamTimeout, "0s"),
		ProxyNextUpstreamTries:   upstream.ProxyNextUpstreamTries,
		ProxyInterceptErrors:     generateProxyInterceptErrors(errorPages),
		ProxyPassRequestHeaders:  generateProxyPassRequestHeaders(proxy),
		ProxySetHeaders:          generateProxySetHeaders(proxy, cfgParams.UseForwardedHeaders, policyHeaders),
		ProxyHideHeaders:         generateProxyHideHeaders(proxy),
		ProxyPassHeaders:         generateProxyPassHeaders(proxy),
		ProxyIgnoreHeaders:       generateProxyIgnoreHeaders(proxy),
		ProxyHTTPVersion:         upstream.ProxyHTTPVersion,
		AddHeaders:               generateProxyAddHeaders(proxy),
		ProxyPassRewrite:         generateProxyPassRewrite(path, proxy, internal),
		Rewrites:                 generateRewrites(path, proxy, internal, originalPath, isGRPC(upstream.Type)),
		HasKeepalive:             upstreamHasKeepalive(upstream, cfgParams),
		ErrorPages:               generateErrorPages(errPageIndex, errorPages),
		ProxySSLName:             proxySSLName,
		ServiceName:              serviceName,
		IsVSR:                    isVSR,
		VSRName:                  vsrName,
		DisableForwardedHeaders:  cfgParams.DisableForwardedHeaders,
		UseForwardedHeaders:      cfgParams.UseForwardedHeaders,
		VSRNamespace:             vsrNamespace,
		GRPCPass:                 generateGRPCPass(isGRPC(upstream.Type), upstream.TLS.Enable, upstreamName),
	}
}

func generateProxyInterceptErrors(errorPages []conf_v1.ErrorPage) bool {
	return len(errorPages) > 0
}

func generateLocationForRedirect(
	path string,
	locationSnippets []string,
	redirect *conf_v1.ActionRedirect,
) version2.Location {
	code := redirect.Code
	if code == 0 {
		code = 301
	}

	return version2.Location{
		Path:                 generatePath(path),
		Snippets:             locationSnippets,
		ProxyInterceptErrors: true,
		InternalProxyPass:    fmt.Sprintf("http://%s", nginx418Server),
		ErrorPages: []version2.ErrorPage{
			{
				Name:         redirect.URL,
				Codes:        "418",
				ResponseCode: code,
			},
		},
	}
}

func generateLocationForReturn(path string, locationSnippets []string, actionReturn *conf_v1.ActionReturn,
	retLocIndex int,
) (version2.Location, *version2.ReturnLocation) {
	defaultType := actionReturn.Type
	if defaultType == "" {
		defaultType = "text/plain"
	}
	code := actionReturn.Code
	if code == 0 {
		code = 200
	}

	var headers []version2.Header

	for _, h := range actionReturn.Headers {
		headers = append(headers, version2.Header{
			Name:  h.Name,
			Value: h.Value,
		})
	}

	retLocName := fmt.Sprintf("@return_%d", retLocIndex)

	return version2.Location{
			Path:                 generatePath(path),
			Snippets:             locationSnippets,
			ProxyInterceptErrors: true,
			InternalProxyPass:    fmt.Sprintf("http://%s", nginx418Server),
			ErrorPages: []version2.ErrorPage{
				{
					Name:         retLocName,
					Codes:        "418",
					ResponseCode: code,
				},
			},
		},
		&version2.ReturnLocation{
			Name:        retLocName,
			DefaultType: defaultType,
			Return: version2.Return{
				Text: actionReturn.Body,
			},
			Headers: headers,
		}
}

type routingCfg struct {
	Maps                     []version2.Map
	SplitClients             []version2.SplitClient
	Locations                []version2.Location
	InternalRedirectLocation version2.InternalRedirectLocation
	ReturnLocations          []version2.ReturnLocation
	KeyValZones              []version2.KeyValZone
	KeyVals                  []version2.KeyVal
	TwoWaySplitClients       []version2.TwoWaySplitClients
	// AuthJWTClaimSets are the claim variables of jwtClaim conditions. They are registered and rendered
	// after every policy, see jwtRoutingRoute.
	AuthJWTClaimSets []version2.AuthJWTClaimSet
}

func generateSplits(
	rc locationContext,
	splits []conf_v1.Split,
	VariableNamer *VariableNamer,
	scIndex int,
	retLocIndex int,
	WeightChangesDynamicReload bool,
) ([]version2.SplitClient, []version2.Location, []version2.ReturnLocation, []version2.Map, []version2.KeyValZone, []version2.KeyVal, []version2.TwoWaySplitClients) {
	var distributions []version2.Distribution
	var splitClients []version2.SplitClient
	var maps []version2.Map
	var keyValZones []version2.KeyValZone
	var keyVals []version2.KeyVal
	var twoWaySplitClients []version2.TwoWaySplitClients

	for i, s := range splits {
		if s.Weight == 0 {
			continue
		}
		d := version2.Distribution{
			Weight: fmt.Sprintf("%d%%", s.Weight),
			Value:  fmt.Sprintf("/%vsplits_%d_split_%d", internalLocationPrefix, scIndex, i),
		}
		distributions = append(distributions, d)
	}

	if WeightChangesDynamicReload && len(splits) == 2 {
		scs, weightMap := generateSplitsForWeightChangesDynamicReload(splits, scIndex, VariableNamer)
		kvZoneName := VariableNamer.GetNameOfKeyvalZoneForSplitClientIndex(scIndex)
		kvz := version2.KeyValZone{
			Name:  kvZoneName,
			Size:  splitClientsKeyValZoneSize,
			State: fmt.Sprintf("%s/%s.json", keyvalZoneBasePath, kvZoneName),
		}
		kv := version2.KeyVal{
			Key:      VariableNamer.GetNameOfKeyvalKeyForSplitClientIndex(scIndex),
			Variable: VariableNamer.GetNameOfKeyvalForSplitClientIndex(scIndex),
			ZoneName: kvZoneName,
		}
		scWithWeights := version2.TwoWaySplitClients{
			Key:               VariableNamer.GetNameOfKeyvalKeyForSplitClientIndex(scIndex),
			Variable:          VariableNamer.GetNameOfKeyvalForSplitClientIndex(scIndex),
			ZoneName:          kvZoneName,
			Weights:           []int{splits[0].Weight, splits[1].Weight},
			SplitClientsIndex: scIndex,
		}
		splitClients = append(splitClients, scs...)
		maps = append(maps, weightMap)
		keyValZones = append(keyValZones, kvz)
		keyVals = append(keyVals, kv)
		twoWaySplitClients = append(twoWaySplitClients, scWithWeights)
	} else {
		splitClient := version2.SplitClient{
			Source:        "$request_id",
			Variable:      VariableNamer.GetNameForSplitClientVariable(scIndex),
			Distributions: distributions,
		}
		splitClients = append(splitClients, splitClient)
	}

	var locations []version2.Location
	var returnLocations []version2.ReturnLocation

	for i, s := range splits {
		path := fmt.Sprintf("/%vsplits_%d_split_%d", internalLocationPrefix, scIndex, i)
		newRetLocIndex := retLocIndex + len(returnLocations)
		loc, returnLoc := generateLocation(rc, path, s.Action, true, newRetLocIndex)
		locations = append(locations, loc)
		if returnLoc != nil {
			returnLocations = append(returnLocations, *returnLoc)
		}
	}

	return splitClients, locations, returnLocations, maps, keyValZones, keyVals, twoWaySplitClients
}

func generateDefaultSplitsConfig(
	rc locationContext,
	route conf_v1.Route,
	VariableNamer *VariableNamer,
	scIndex int,
	retLocIndex int,
	weightChangesDynamicReload bool,
) routingCfg {
	scs, locs, returnLocs, maps, keyValZones, keyVals, twoWaySplitClients := generateSplits(rc, route.Splits, VariableNamer, scIndex, retLocIndex, weightChangesDynamicReload)

	var irl version2.InternalRedirectLocation
	if weightChangesDynamicReload && len(route.Splits) == 2 {
		irl = version2.InternalRedirectLocation{
			Path:        generatePath(route.Path),
			Destination: VariableNamer.GetNameOfMapForSplitClientIndex(scIndex),
		}
	} else {
		irl = version2.InternalRedirectLocation{
			Path:        generatePath(route.Path),
			Destination: VariableNamer.GetNameForSplitClientVariable(scIndex),
		}
	}

	return routingCfg{
		SplitClients:             scs,
		Locations:                locs,
		InternalRedirectLocation: irl,
		ReturnLocations:          returnLocs,
		Maps:                     maps,
		KeyValZones:              keyValZones,
		KeyVals:                  keyVals,
		TwoWaySplitClients:       twoWaySplitClients,
	}
}

func generateSplitsForWeightChangesDynamicReload(splits []conf_v1.Split, scIndex int, VariableNamer *VariableNamer) ([]version2.SplitClient, version2.Map) {
	var splitClients []version2.SplitClient
	var mapParameters []version2.Parameter
	// One split_clients block per whole-percent weight pair, 0/100 through
	// 100/0, so 101 blocks — the ground truth for
	// splitClientAmountWhenWeightChangesDynamicReload; see the comment there.
	for i := 0; i <= 100; i++ {
		j := 100 - i
		var split version2.SplitClient
		var distributions []version2.Distribution
		if i > 0 {
			distribution := version2.Distribution{
				Weight: fmt.Sprintf("%d%%", i),
				Value:  fmt.Sprintf("/%vsplits_%d_split_%d", internalLocationPrefix, scIndex, 0),
			}
			distributions = append(distributions, distribution)

		}
		if j > 0 {
			distribution := version2.Distribution{
				Weight: fmt.Sprintf("%d%%", j),
				Value:  fmt.Sprintf("/%vsplits_%d_split_%d", internalLocationPrefix, scIndex, 1),
			}
			distributions = append(distributions, distribution)
		}
		split = version2.SplitClient{
			Source:        "$request_id",
			Variable:      VariableNamer.GetNameOfSplitClientsForWeights(scIndex, i, j),
			Distributions: distributions,
		}
		splitClients = append(splitClients, split)
		mapParameters = append(mapParameters, version2.Parameter{
			Value:  VariableNamer.GetNameOfKeyOfMapForWeights(scIndex, i, j),
			Result: VariableNamer.GetNameOfSplitClientsForWeights(scIndex, i, j),
		})

	}

	var mapDefault version2.Parameter
	var result string
	if splits[0].Weight < splits[1].Weight {
		result = VariableNamer.GetNameOfSplitClientsForWeights(scIndex, 0, 100)
	} else {
		result = VariableNamer.GetNameOfSplitClientsForWeights(scIndex, 100, 0)
	}
	mapDefault = version2.Parameter{Value: "default", Result: result}

	mapParameters = append(mapParameters, mapDefault)

	weightsToSplits := version2.Map{
		Source:     VariableNamer.GetNameOfKeyvalForSplitClientIndex(scIndex),
		Variable:   VariableNamer.GetNameOfMapForSplitClientIndex(scIndex),
		Parameters: mapParameters,
	}

	return splitClients, weightsToSplits
}

//nolint:gocyclo // complexity is pre-existing; only the signature changed
func generateMatchesConfig(rc locationContext, route conf_v1.Route, VariableNamer *VariableNamer, index int, scIndex int,
	retLocIndex int, weightChangesDynamicReload bool, owner policyOwnerDetails,
) routingCfg {
	rc.originalPath = route.Path

	// Generate maps
	var maps []version2.Map
	var twoWaySplitClients []version2.TwoWaySplitClients
	var authJWTClaimSets []version2.AuthJWTClaimSet

	for i, m := range route.Matches {
		for j, c := range m.Conditions {
			source := getNameForSourceForMatchesRouteMapFromCondition(c)
			if c.JWTClaimPath != "" {
				claimSet := version2.AuthJWTClaimSet{
					Variable: generateAuthJwtClaimSetVariable(c.JWTClaimPath, owner),
					Claim:    generateAuthJwtClaimSetClaim(c.JWTClaimPath),
				}
				authJWTClaimSets = append(authJWTClaimSets, claimSet)
				source = claimSet.Variable
			}
			variable := VariableNamer.GetNameForVariableForMatchesRouteMap(index, i, j)
			successfulResult := "1"
			if j < len(m.Conditions)-1 {
				successfulResult = VariableNamer.GetNameForVariableForMatchesRouteMap(index, i, j+1)
			}

			params := generateParametersForMatchesRouteMap(c.Value, successfulResult)
			if isJWTCondition(c) {
				params = generateParametersForJWTMatchesRouteMap(c.Value, successfulResult)
			}

			matchMap := version2.Map{
				Source:     source,
				Variable:   variable,
				Parameters: params,
			}
			maps = append(maps, matchMap)
		}
	}

	scLocalIndex := 0

	// Generate the main map
	source := ""
	var params []version2.Parameter
	for i, m := range route.Matches {
		source += VariableNamer.GetNameForVariableForMatchesRouteMap(index, i, 0)

		v := fmt.Sprintf("~^%s1", strings.Repeat("0", i))
		r := fmt.Sprintf("/%vmatches_%d_match_%d", internalLocationPrefix, index, i)
		if len(m.Splits) > 0 {
			if weightChangesDynamicReload && len(m.Splits) == 2 {
				r = VariableNamer.GetNameOfMapForSplitClientIndex(scIndex + scLocalIndex)
				scLocalIndex += splitClientAmountWhenWeightChangesDynamicReload
			} else {
				r = VariableNamer.GetNameForSplitClientVariable(scIndex + scLocalIndex)
				scLocalIndex++
			}
		}

		p := version2.Parameter{
			Value:  v,
			Result: r,
		}
		params = append(params, p)
	}

	defaultResult := fmt.Sprintf("/%vmatches_%d_default", internalLocationPrefix, index)
	if len(route.Splits) > 0 {
		if weightChangesDynamicReload && len(route.Splits) == 2 {
			defaultResult = VariableNamer.GetNameOfMapForSplitClientIndex(scIndex + scLocalIndex)
		} else {
			defaultResult = VariableNamer.GetNameForSplitClientVariable(scIndex + scLocalIndex)
		}
	}

	defaultParam := version2.Parameter{
		Value:  "default",
		Result: defaultResult,
	}
	params = append(params, defaultParam)

	variable := VariableNamer.GetNameForVariableForMatchesRouteMainMap(index)

	mainMap := version2.Map{
		Source:     source,
		Variable:   variable,
		Parameters: params,
	}
	maps = append(maps, mainMap)

	// Generate locations for each match and split client
	var locations []version2.Location
	var returnLocations []version2.ReturnLocation
	var splitClients []version2.SplitClient
	var keyValZones []version2.KeyValZone
	var keyVals []version2.KeyVal
	scLocalIndex = 0

	for i, m := range route.Matches {
		if len(m.Splits) > 0 {
			newRetLocIndex := retLocIndex + len(returnLocations)
			scs, locs, returnLocs, mps, kvzs, kvs, twscs := generateSplits(rc, m.Splits, VariableNamer, scIndex+scLocalIndex,
				newRetLocIndex, weightChangesDynamicReload)
			scLocalIndex += len(scs)
			splitClients = append(splitClients, scs...)
			locations = append(locations, locs...)
			returnLocations = append(returnLocations, returnLocs...)
			maps = append(maps, mps...)
			keyValZones = append(keyValZones, kvzs...)
			keyVals = append(keyVals, kvs...)
			twoWaySplitClients = append(twoWaySplitClients, twscs...)
		} else {
			path := fmt.Sprintf("/%vmatches_%d_match_%d", internalLocationPrefix, index, i)
			newRetLocIndex := retLocIndex + len(returnLocations)
			loc, returnLoc := generateLocation(rc, path, m.Action, true, newRetLocIndex)
			locations = append(locations, loc)
			if returnLoc != nil {
				returnLocations = append(returnLocations, *returnLoc)
			}
		}
	}

	// Generate default splits or default action
	if len(route.Splits) > 0 {
		newRetLocIndex := retLocIndex + len(returnLocations)
		scs, locs, returnLocs, mps, kvzs, kvs, twscs := generateSplits(rc, route.Splits, VariableNamer, scIndex+scLocalIndex,
			newRetLocIndex, weightChangesDynamicReload)
		splitClients = append(splitClients, scs...)
		locations = append(locations, locs...)
		returnLocations = append(returnLocations, returnLocs...)
		maps = append(maps, mps...)
		keyValZones = append(keyValZones, kvzs...)
		keyVals = append(keyVals, kvs...)
		twoWaySplitClients = append(twoWaySplitClients, twscs...)
	} else {
		path := fmt.Sprintf("/%vmatches_%d_default", internalLocationPrefix, index)
		newRetLocIndex := retLocIndex + len(returnLocations)
		loc, returnLoc := generateLocation(rc, path, route.Action, true, newRetLocIndex)
		locations = append(locations, loc)
		if returnLoc != nil {
			returnLocations = append(returnLocations, *returnLoc)
		}
	}

	// Generate an InternalRedirectLocation to the location defined by the main map variable
	irl := version2.InternalRedirectLocation{
		Path:        generatePath(route.Path),
		Destination: variable,
	}

	return routingCfg{
		Maps:                     maps,
		Locations:                locations,
		InternalRedirectLocation: irl,
		SplitClients:             splitClients,
		ReturnLocations:          returnLocations,
		KeyValZones:              keyValZones,
		KeyVals:                  keyVals,
		TwoWaySplitClients:       twoWaySplitClients,
		AuthJWTClaimSets:         authJWTClaimSets,
	}
}

// isJWTCondition reports whether a match condition reads a JWT claim or JOSE header. Routes with such
// conditions validate the token before routing.
func isJWTCondition(c conf_v1.Condition) bool {
	return c.JWTClaimPath != "" || c.JWTHeader != "" || strings.HasPrefix(c.Variable, "$jwt_")
}

func routeHasJWTConditions(route conf_v1.Route) bool {
	for _, m := range route.Matches {
		for _, c := range m.Conditions {
			if isJWTCondition(c) {
				return true
			}
		}
	}
	return false
}

// generateParametersForJWTMatchesRouteMap adds an exact "" key before the value key, because map checks
// exact keys before regular expressions: a missing claim then never matches a value, a negated value or a
// regular expression. Only the value "" matches a missing claim, and it already is that key.
func generateParametersForJWTMatchesRouteMap(matchedValue string, successfulResult string) []version2.Parameter {
	params := generateParametersForMatchesRouteMap(matchedValue, successfulResult)
	if value, _ := generateValueForMatchesRouteMap(matchedValue); value == `""` {
		// "" and "!": the value key already is the empty key, and a duplicate key fails the reload.
		return params
	}
	return append([]version2.Parameter{{Value: `""`, Result: "0"}}, params...)
}

var specialMapParameters = map[string]bool{
	"default":   true,
	"hostnames": true,
	"include":   true,
	"volatile":  true,
}

func generateValueForMatchesRouteMap(matchedValue string) (value string, isNegative bool) {
	if len(matchedValue) == 0 {
		return `""`, false
	}

	if matchedValue[0] == '!' {
		isNegative = true
		matchedValue = matchedValue[1:]
	}

	if _, exists := specialMapParameters[matchedValue]; exists {
		return `\` + matchedValue, isNegative
	}

	return fmt.Sprintf(`"%s"`, matchedValue), isNegative
}

func generateParametersForMatchesRouteMap(matchedValue string, successfulResult string) []version2.Parameter {
	value, isNegative := generateValueForMatchesRouteMap(matchedValue)

	valueResult := successfulResult
	defaultResult := "0"
	if isNegative {
		valueResult = "0"
		defaultResult = successfulResult
	}

	params := []version2.Parameter{
		{
			Value:  value,
			Result: valueResult,
		},
		{
			Value:  "default",
			Result: defaultResult,
		},
	}

	return params
}

func getNameForSourceForMatchesRouteMapFromCondition(condition conf_v1.Condition) string {
	if condition.Header != "" {
		return fmt.Sprintf("$http_%s", strings.ReplaceAll(condition.Header, "-", "_"))
	}

	if condition.Cookie != "" {
		return fmt.Sprintf("$cookie_%s", condition.Cookie)
	}

	if condition.Argument != "" {
		return fmt.Sprintf("$arg_%s", condition.Argument)
	}

	if condition.JWTHeader != "" {
		return fmt.Sprintf("$jwt_header_%s", condition.JWTHeader)
	}

	// jwtClaim sources are claim set variables, which need the owner; generateMatchesConfig sets them.
	return condition.Variable
}

func (vsc *virtualServerConfigurator) generateSSLConfig(owner runtime.Object, tls *conf_v1.TLS, namespace string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
) *version2.SSL {
	if tls == nil {
		return nil
	}

	if tls.Secret == "" {
		if vsc.isWildcardEnabled {
			ssl := version2.SSL{
				Certificate:     pemFileNameForWildcardTLSSecret,
				CertificateKey:  pemFileNameForWildcardTLSSecret,
				RejectHandshake: false,
			}
			return &ssl
		}
		return nil
	}

	secretRef := secretRefs[secrets.RefKey(fmt.Sprintf("%s/%s", namespace, tls.Secret), secrets.RoleTLS)]
	var name string
	var rejectHandshake bool
	if secretRef != nil && secretRef.Error != nil {
		rejectHandshake = true
		vsc.addWarningf(owner, "TLS secret %s is invalid: %v", tls.Secret, secretRef.Error)
	} else if secretRef != nil {
		name = secretRef.Path
	} else {
		rejectHandshake = true
		vsc.addWarningf(owner, "TLS secret %s is missing from secret references", tls.Secret)
	}

	ssl := version2.SSL{
		Certificate:     name,
		CertificateKey:  name,
		RejectHandshake: rejectHandshake,
	}

	return &ssl
}

func generateTLSRedirectConfig(tls *conf_v1.TLS) *version2.TLSRedirect {
	if tls == nil || tls.Redirect == nil || !tls.Redirect.Enable {
		return nil
	}

	redirect := &version2.TLSRedirect{
		Code:    generateIntFromPointer(tls.Redirect.Code, 301),
		BasedOn: generateTLSRedirectBasedOn(tls.Redirect.BasedOn),
	}

	return redirect
}

func generateTLSRedirectBasedOn(basedOn string) string {
	if basedOn == "x-forwarded-proto" {
		return "$http_x_forwarded_proto"
	}
	return "$scheme"
}

func createEndpointsFromUpstream(upstream version2.Upstream) []string {
	var endpoints []string

	for _, server := range upstream.Servers {
		endpoints = append(endpoints, server.Address)
	}

	return endpoints
}

func createUpstreamsForPlus(
	virtualServerEx *VirtualServerEx,
	baseCfgParams *ConfigParams,
	staticParams *StaticConfigParams,
) []version2.Upstream {
	l := nl.LoggerFromContext(baseCfgParams.Context)
	var upstreams []version2.Upstream

	isPlus := true
	upstreamNamer := NewUpstreamNamerForVirtualServer(virtualServerEx.VirtualServer)
	vsc := newVirtualServerConfigurator(baseCfgParams, isPlus, false, staticParams, false, nil)

	for _, u := range virtualServerEx.VirtualServer.Spec.Upstreams {
		isExternalNameSvc := virtualServerEx.ExternalNameSvcs[GenerateExternalNameSvcKey(virtualServerEx.VirtualServer.Namespace, u.Service)]
		if isExternalNameSvc {
			nl.Debugf(l, "Service %s is Type ExternalName, skipping NGINX Plus endpoints update via API", u.Service)
			continue
		}

		upstreamName := upstreamNamer.GetNameForUpstream(u.Name)
		upstreamNamespace, upstreamServiceName := ParseServiceReference(u.Service, virtualServerEx.VirtualServer.Namespace)

		endpointsKey := GenerateEndpointsKey(upstreamNamespace, upstreamServiceName, u.Subselector, u.Port)
		endpoints := virtualServerEx.Endpoints[endpointsKey]

		backupEndpoints := []string{}
		if u.Backup != "" {
			backupEndpointsKey := GenerateEndpointsKey(upstreamNamespace, u.Backup, u.Subselector, *u.BackupPort)
			backupEndpoints = virtualServerEx.Endpoints[backupEndpointsKey]
		}
		ups := vsc.generateUpstream(virtualServerEx.VirtualServer, upstreamName, u, isExternalNameSvc, endpoints, backupEndpoints)
		upstreams = append(upstreams, ups)
	}

	for _, vsr := range virtualServerEx.VirtualServerRoutes {
		upstreamNamer = NewUpstreamNamerForVirtualServerRoute(virtualServerEx.VirtualServer, vsr)
		for _, u := range vsr.Spec.Upstreams {
			isExternalNameSvc := virtualServerEx.ExternalNameSvcs[GenerateExternalNameSvcKey(vsr.Namespace, u.Service)]
			if isExternalNameSvc {
				nl.Debugf(l, "Service %s is Type ExternalName, skipping NGINX Plus endpoints update via API", u.Service)
				continue
			}

			upstreamName := upstreamNamer.GetNameForUpstream(u.Name)
			serviceNamespace, serviceName := ParseServiceReference(u.Service, vsr.Namespace)

			endpointsKey := GenerateEndpointsKey(serviceNamespace, serviceName, u.Subselector, u.Port)
			endpoints := virtualServerEx.Endpoints[endpointsKey]

			// BackupService
			backupEndpoints := []string{}
			if u.Backup != "" {
				backupEndpointsKey := GenerateEndpointsKey(vsr.Namespace, u.Backup, u.Subselector, *u.BackupPort)
				backupEndpoints = virtualServerEx.Endpoints[backupEndpointsKey]
			}
			ups := vsc.generateUpstream(vsr, upstreamName, u, isExternalNameSvc, endpoints, backupEndpoints)
			upstreams = append(upstreams, ups)
		}
	}

	for _, cr := range virtualServerEx.ChallengeRoutes {
		upstreamNamer = NewUpstreamNamerForVirtualServerRoute(virtualServerEx.VirtualServer, cr)
		for _, u := range cr.Spec.Upstreams {
			isExternalNameSvc := virtualServerEx.ExternalNameSvcs[GenerateExternalNameSvcKey(cr.Namespace, u.Service)]
			if isExternalNameSvc {
				nl.Debugf(l, "Service %s is Type ExternalName, skipping NGINX Plus endpoints update via API", u.Service)
				continue
			}

			upstreamName := upstreamNamer.GetNameForUpstream(u.Name)
			serviceNamespace, serviceName := ParseServiceReference(u.Service, cr.Namespace)
			endpoints := virtualServerEx.Endpoints[GenerateEndpointsKey(serviceNamespace, serviceName, u.Subselector, u.Port)]

			ups := vsc.generateUpstream(cr, upstreamName, u, isExternalNameSvc, endpoints, []string{})
			upstreams = append(upstreams, ups)
		}
	}

	return upstreams
}

func createUpstreamServersConfigForPlus(upstream version2.Upstream) nginx.ServerConfig {
	if len(upstream.Servers) == 0 {
		return nginx.ServerConfig{}
	}
	return nginx.ServerConfig{
		MaxFails:    upstream.MaxFails,
		FailTimeout: upstream.FailTimeout,
		MaxConns:    upstream.MaxConns,
		SlowStart:   upstream.SlowStart,
	}
}

func generateQueueForPlus(upstreamQueue *conf_v1.UpstreamQueue, defaultTimeout string) *version2.Queue {
	if upstreamQueue == nil {
		return nil
	}

	return &version2.Queue{
		Size:    upstreamQueue.Size,
		Timeout: generateTimeWithDefault(upstreamQueue.Timeout, defaultTimeout),
	}
}

func generateErrorPageName(errPageIndex int, index int) string {
	return fmt.Sprintf("@error_page_%v_%v", errPageIndex, index)
}

func checkGrpcErrorPageCodes(errorPages errorPageDetails, isGRPC bool, uName string, vscWarnings Warnings) {
	if errorPages.pages == nil || !isGRPC {
		return
	}

	var c []int
	for _, e := range errorPages.pages {
		for _, code := range e.Codes {
			if grpcConflictingErrors[code] {
				c = append(c, code)
			}
		}
	}
	if len(c) > 0 {
		vscWarnings.AddWarningf(errorPages.owner, "The error page configuration for the upstream %s is ignored for status code(s) %v, which cannot be used for GRPC upstreams.", uName, c)
	}
}

func generateErrorPageCodes(codes []int) string {
	var c []string
	for _, code := range codes {
		c = append(c, strconv.Itoa(code))
	}
	return strings.Join(c, " ")
}

func generateErrorPages(errPageIndex int, errorPages []conf_v1.ErrorPage) []version2.ErrorPage {
	var ePages []version2.ErrorPage

	for i, e := range errorPages {
		var code int
		var name string

		if e.Redirect != nil {
			code = 301
			if e.Redirect.Code != 0 {
				code = e.Redirect.Code
			}
			name = e.Redirect.URL
		} else {
			code = e.Return.Code
			name = generateErrorPageName(errPageIndex, i)
		}

		ep := version2.ErrorPage{
			Name:         name,
			Codes:        generateErrorPageCodes(e.Codes),
			ResponseCode: code,
		}

		ePages = append(ePages, ep)
	}

	return ePages
}

func generateErrorPageDetails(errorPages []conf_v1.ErrorPage, errorPageLocations []version2.ErrorPageLocation, owner runtime.Object) errorPageDetails {
	return errorPageDetails{
		pages: errorPages,
		index: len(errorPageLocations),
		owner: owner,
	}
}

func generateErrorPageLocations(errPageIndex int, errorPages []conf_v1.ErrorPage) []version2.ErrorPageLocation {
	var errorPageLocations []version2.ErrorPageLocation
	for i, e := range errorPages {
		if e.Redirect != nil {
			// Redirects are handled in the error_page of the location directly, no need for a named location.
			continue
		}

		var headers []version2.Header

		for _, h := range e.Return.Headers {
			headers = append(headers, version2.Header{
				Name:  h.Name,
				Value: h.Value,
			})
		}

		defaultType := "text/html"
		if e.Return.Type != "" {
			defaultType = e.Return.Type
		}

		epl := version2.ErrorPageLocation{
			Name:        generateErrorPageName(errPageIndex, i),
			DefaultType: defaultType,
			Return:      generateReturnBlock(e.Return.Body, 0, 0),
			Headers:     headers,
		}

		errorPageLocations = append(errorPageLocations, epl)
	}

	return errorPageLocations
}

func generateProxySSLName(svcName, ns string) string {
	return fmt.Sprintf("%s.%s.svc", svcName, ns)
}

// isTLSEnabled checks whether TLS is enabled for the given upstream.
func isTLSEnabled(upstream conf_v1.Upstream) bool {
	// TLS is enabled if explicitly configured for the upstream.
	return upstream.TLS.Enable
}

func isGRPC(protocolType string) bool {
	return protocolType == "grpc"
}

func generateDosCfg(dosResource *appProtectDosResource) *version2.Dos {
	if dosResource == nil {
		return nil
	}
	dos := &version2.Dos{}
	dos.Enable = dosResource.AppProtectDosEnable
	dos.Name = dosResource.AppProtectDosName
	dos.AllowListPath = dosResource.AppProtectDosAllowListPath
	dos.ApDosMonitorURI = dosResource.AppProtectDosMonitorURI
	dos.ApDosMonitorProtocol = dosResource.AppProtectDosMonitorProtocol
	dos.ApDosMonitorTimeout = dosResource.AppProtectDosMonitorTimeout
	dos.ApDosAccessLogDest = dosResource.AppProtectDosAccessLogDst
	dos.ApDosPolicy = dosResource.AppProtectDosPolicyFile
	dos.ApDosSecurityLogEnable = dosResource.AppProtectDosLogEnable
	dos.ApDosLogConf = dosResource.AppProtectDosLogConfFile
	return dos
}
