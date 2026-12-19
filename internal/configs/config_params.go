package configs

import (
	"context"

	"github.com/nginx/kubernetes-ingress/internal/configs/version1"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/nginx"
)

// ConfigParams holds NGINX configuration parameters that affect the main NGINX config
// as well as configs for Ingress resources.
type ConfigParams struct {
	AddHeaderInherit                       string
	AppRoot                                string
	Context                                context.Context
	ClientMaxBodySize                      string
	ClientBodyBufferSize                   string
	DefaultServerAccessLogOff              bool
	DefaultServerReturn                    string
	FailTimeout                            string
	HealthCheckEnabled                     bool
	HealthCheckMandatory                   bool
	HealthCheckMandatoryQueue              int64
	HSTS                                   bool
	HSTSBehindProxy                        bool
	HSTSIncludeSubdomains                  bool
	HSTSMaxAge                             int64
	HTTP2                                  bool
	Keepalive                              int
	LBMethod                               string
	LocationSnippets                       []string
	MainAccessLog                          string
	MainAddHeaders                         []version2.AddHeader
	DisableForwardedHeaders                bool
	UseForwardedHeaders                    bool
	MainErrorLogLevel                      string
	MainHTTPSnippets                       []string
	MainKeepaliveRequests                  int64
	MainKeepaliveTimeout                   string
	MainLogFormat                          []string
	MainLogFormatEscaping                  string
	MainMainSnippets                       []string
	MainOtelLoadModule                     bool
	MainOtelTraceInHTTP                    bool
	MainOtelExporterEndpoint               string
	MainOtelExporterHeaderName             string
	MainOtelExporterHeaderValue            string
	MainOtelServiceName                    string
	MainOtelTraceContext                   string
	MainServerNamesHashBucketSize          string
	MainServerNamesHashMaxSize             string
	MainStreamLogFormat                    []string
	MainStreamLogFormatEscaping            string
	MainStreamSnippets                     []string
	MainMapHashBucketSize                  string
	MainMapHashMaxSize                     string
	MainWorkerConnections                  string
	MainWorkerCPUAffinity                  string
	MainWorkerProcesses                    string
	MainWorkerRlimitNofile                 string
	MainWorkerShutdownTimeout              string
	MainClientBodyBufferSize               string
	MaxConns                               int
	MaxFails                               int
	AppProtectEnable                       string
	AppProtectPolicy                       string
	AppProtectLogConf                      string
	AppProtectLogEnable                    string
	MainAppProtectFailureModeAction        string
	MainAppProtectCompressedRequestsAction string
	MainAppProtectCookieSeed               string
	MainAppProtectCPUThresholds            string
	MainAppProtectPhysicalMemoryThresholds string
	MainAppProtectReconnectPeriod          string
	AppProtectDosResource                  string
	MainAppProtectDosLogFormat             []string
	MainAppProtectDosLogFormatEscaping     string
	MainAppProtectDosArbFqdn               string
	OIDC                                   OIDC
	ProxyBuffering                         bool
	ProxyBuffers                           string
	ProxyBufferSize                        string
	ProxyBusyBuffersSize                   string
	ProxyConnectTimeout                    string
	AddHeaders                             []version2.AddHeader
	ProxyHideHeaders                       []string
	ProxyMaxTempFileSize                   string
	ProxyPassHeaders                       []string
	ProxySetHeaders                        []version2.Header
	ProxyProtocol                          bool
	ProxyReadTimeout                       string
	ProxySendTimeout                       string
	ProxyNextUpstream                      string
	ProxyNextUpstreamTimeout               string
	ProxyNextUpstreamTries                 *uint64
	ProxyRedirectFrom                      string
	ProxyRedirectTo                        string
	ProxyHTTPVersion                       string
	CustomHTTPErrors                       []int
	RedirectToHTTPS                        bool
	HTTPRedirectCode                       int
	ResolverAddresses                      []string
	ResolverIPV6                           bool
	ResolverTimeout                        string
	ResolverValid                          string
	ServerSnippets                         []string
	ServerTokens                           string
	ServerSSLCiphers                       string
	ServerSSLPreferServerCiphers           bool
	SlowStart                              string
	SSLRedirect                            bool
	UpstreamZoneSize                       string
	UseClusterIP                           bool
	VariablesHashBucketSize                uint64
	VariablesHashMaxSize                   uint64
	ZoneSync                               ZoneSync

	RealIPHeader    string
	RealIPRecursive bool
	SetRealIPFrom   []string

	MainServerSSLCiphers             string
	MainServerSSLConfCommands        []version1.SSLConfCommand
	MainServerSSLDHParam             string
	MainServerSSLDHParamFileContent  *string
	MainServerSSLECDHCurve           string
	MainServerSSLPreferServerCiphers bool
	MainServerSSLProtocols           string
	MainProxySSLConfCommands         []version1.SSLConfCommand

	IngressTemplate         *string
	VirtualServerTemplate   *string
	MainTemplate            *string
	TransportServerTemplate *string

	JWTKey      string
	JWTLoginURL string
	JWTRealm    string
	JWTToken    string

	BasicAuthSecret string
	BasicAuthRealm  string

	Ports    []int
	SSLPorts []int

	LimitReqRate       string
	LimitReqKey        string
	LimitReqZoneSize   string
	LimitReqDelay      int
	LimitReqNoDelay    bool
	LimitReqBurst      int
	LimitReqDryRun     bool
	LimitReqLogLevel   string
	LimitReqRejectCode int
	LimitReqScale      bool
}

// StaticConfigParams holds immutable NGINX configuration parameters that affect the main NGINX config.
type StaticConfigParams struct {
	DisableIPV6                    bool
	DefaultHTTPListenerPort        int
	DefaultHTTPSListenerPort       int
	HealthStatus                   bool
	HealthStatusURI                string
	NginxStatus                    bool
	NginxStatusAllowCIDRs          []string
	NginxStatusPort                int
	StubStatusOverUnixSocketForOSS bool
	TLSPassthrough                 bool
	TLSPassthroughPort             int
	TLSPassthroughHashedSockets    bool
	EnableSnippets                 bool
	MainAppProtectLoadModule       bool
	MainAppProtectV5LoadModule     bool
	MainAppProtectDosLoadModule    bool
	MainAppProtectV5EnforcerAddr   string
	EnableLatencyMetrics           bool
	EnableOIDC                     bool
	SSLRejectHandshake             bool
	EnableCertManager              bool
	DynamicSSLReload               bool
	StaticSSLPath                  string
	DynamicWeightChangesReload     bool
	IsDirectiveAutoadjustEnabled   bool
	NginxVersion                   nginx.Version
	AppProtectBundlePath           string
	DefaultCABundle                string
	// PLMEnabled reports whether WAF bundles are sourced from the F5 WAF Policy
	// Controller. When true, apPolicy/apLogConf references resolve to PLM bundles
	// instead of in-pod compiled App Protect resources.
	PLMEnabled bool
}

// GlobalConfigParams holds global configuration parameters. For now, it only holds listeners.
// GlobalConfigParams should replace ConfigParams in the future.
type GlobalConfigParams struct {
	Listeners map[string]Listener
}

// Listener represents a listener that can be used in a TransportServer resource.
type Listener struct {
	Port     int
	Protocol string
}

// ZoneSync holds zone sync values for state sharing.
type ZoneSync struct {
	Enable            bool
	Port              int
	Domain            string
	ResolverAddresses []string
	ResolverValid     string
	ResolverIPV6      *bool
}

// OIDC holds OIDC configuration parameters.
type OIDC struct {
	PKCETimeout  string
	PKCEZoneSize string

	IDTokenTimeout  string
	IDTokenZoneSize string

	AccessTimeout  string
	AccessZoneSize string

	RefreshTimeout  string
	RefreshZoneSize string

	SIDSTimeout  string
	SIDSZoneSize string
}

// MGMTSecrets holds mgmt block secret names
type MGMTSecrets struct {
	License     string
	ClientAuth  string
	TrustedCert string
	TrustedCRL  string
}

// MGMTConfigParams holds mgmt block parameters.
type MGMTConfigParams struct {
	Context              context.Context
	SSLVerify            *bool
	ResolverAddresses    []string
	ResolverIPV6         *bool
	ResolverValid        string
	EnforceInitialReport *bool
	Endpoint             string
	Interval             string
	Secrets              MGMTSecrets
	ProxyHost            string
	ProxyUser            string
	ProxyPass            string
}

// NewDefaultConfigParams creates a ConfigParams with default values.
func NewDefaultConfigParams(ctx context.Context, isPlus bool) *ConfigParams {
	upstreamZoneSize := "256k"
	if isPlus {
		upstreamZoneSize = "512k"
	}

	return &ConfigParams{
		Context:                       ctx,
		DefaultServerReturn:           "404",
		ServerTokens:                  "on",
		ProxyConnectTimeout:           "60s",
		ProxyReadTimeout:              "60s",
		ProxySendTimeout:              "60s",
		ClientMaxBodySize:             "1m",
		SSLRedirect:                   true,
		HTTPRedirectCode:              301,
		MainAccessLog:                 "/dev/stdout main",
		MainServerNamesHashBucketSize: "256",
		MainServerNamesHashMaxSize:    "1024",
		MainMapHashBucketSize:         "256",
		MainMapHashMaxSize:            "2048",
		ProxyBuffering:                true,
		MainWorkerProcesses:           "auto",
		MainWorkerConnections:         "1024",
		HSTSMaxAge:                    2592000,
		Ports:                         []int{80},
		SSLPorts:                      []int{443},
		MaxFails:                      1,
		MaxConns:                      0,
		UpstreamZoneSize:              upstreamZoneSize,
		FailTimeout:                   "10s",
		LBMethod:                      "random two least_conn",
		MainErrorLogLevel:             "notice",
		ResolverIPV6:                  true,
		MainKeepaliveTimeout:          "75s",
		MainKeepaliveRequests:         1000,
		VariablesHashBucketSize:       256,
		VariablesHashMaxSize:          1024,
		DisableForwardedHeaders:       false,
		UseForwardedHeaders:           false,
		LimitReqKey:                   "${binary_remote_addr}",
		LimitReqZoneSize:              "10m",
		LimitReqLogLevel:              "error",
		LimitReqRejectCode:            429,
		OIDC: OIDC{
			PKCETimeout:     "90s",
			PKCEZoneSize:    "128K",
			IDTokenTimeout:  "1h",
			IDTokenZoneSize: "1M",
			AccessTimeout:   "1h",
			AccessZoneSize:  "1M",
			RefreshTimeout:  "8h",
			RefreshZoneSize: "1M",
			SIDSTimeout:     "8h",
			SIDSZoneSize:    "1M",
		},
	}
}

// NewDefaultMGMTConfigParams creates a ConfigParams with mgmt values.
func NewDefaultMGMTConfigParams(ctx context.Context) *MGMTConfigParams {
	return &MGMTConfigParams{
		Context:              ctx,
		SSLVerify:            nil,
		EnforceInitialReport: nil,
		Secrets:              MGMTSecrets{},
	}
}
