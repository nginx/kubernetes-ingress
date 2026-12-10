package configs

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	api_v1 "k8s.io/api/core/v1"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestUpstreamNamerForTransportServer(t *testing.T) {
	t.Parallel()
	transportServer := conf_v1.TransportServer{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:      "tcp-app",
			Namespace: "default",
		},
	}
	upstreamNamer := newUpstreamNamerForTransportServer(&transportServer)
	upstream := "test"

	expected := "ts_default_tcp-app_test"

	result := upstreamNamer.GetNameForUpstream(upstream)
	if result != expected {
		t.Errorf("GetNameForUpstream() returned %s but expected %v", result, expected)
	}
}

func TestTransportServerExString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input    *TransportServerEx
		expected string
	}{
		{
			input: &TransportServerEx{
				TransportServer: &conf_v1.TransportServer{
					ObjectMeta: meta_v1.ObjectMeta{
						Name:      "test-server",
						Namespace: "default",
					},
				},
			},
			expected: "default/test-server",
		},
		{
			input:    &TransportServerEx{},
			expected: "TransportServerEx has no TransportServer",
		},
		{
			input:    nil,
			expected: "<nil>",
		},
	}

	for _, test := range tests {
		result := test.input.String()
		if result != test.expected {
			t.Errorf("TransportServerEx.String() returned %v but expected %v", result, test.expected)
		}
	}
}

func TestGenerateTransportServerConfigForTCPSnippets(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:    "tcp-app",
						Service: "tcp-app-svc",
						Port:    5001,
					},
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
				ServerSnippets: "deny  192.168.1.1;\nallow 192.168.1.0/24;",
				StreamSnippets: "limit_conn_zone $binary_remote_addr zone=addr:10m;",
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     listenerPort,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "60s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			DisableIPV6:              false,
			ServerSnippets:           []string{"deny  192.168.1.1;", "allow 192.168.1.0/24;"},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{"limit_conn_zone $binary_remote_addr zone=addr:10m;"},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForIPV6Disabled(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:    "tcp-app",
						Service: "tcp-app-svc",
						Port:    5001,
					},
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: true,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     listenerPort,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "60s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			DisableIPV6:              true,
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfigForIPV6Disabled() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForTCP(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    3,
						FailTimeout: "40s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForTCPMaxConnections(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						MaxConns:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:        "10.0.0.20:5001",
						MaxFails:       3,
						FailTimeout:    "40s",
						MaxConnections: 3,
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			DisableIPV6:              false,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForTLSPassthrough(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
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
						Name:    "tcp-app",
						Service: "tcp-app-svc",
						Port:    5001,
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout:      "30s",
					NextUpstream:        false,
					NextUpstreamTries:   0,
					NextUpstreamTimeout: "",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			TLSPassthrough:           true,
			UnixSocket:               "unix:/var/lib/nginx/passthrough-default_tcp-server.sock",
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "example.com",
			ServerName:               "",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTimeout: "0s",
			ProxyNextUpstreamTries:   0,
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		DisableIPV6:    false,
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func tsEx() TransportServerEx {
	return TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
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
						Name:    "tcp-app",
						Service: "tcp-app-svc",
						Port:    5001,
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout:      "30s",
					NextUpstream:        false,
					NextUpstreamTries:   0,
					NextUpstreamTimeout: "",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints:   map[string][]string{},
		DisableIPV6: false,
	}
}

func TestGenerateTransportServerConfigForBackupServiceNGINXPlus(t *testing.T) {
	t.Parallel()

	transportServerEx := tsEx()
	transportServerEx.TransportServer.Spec.Upstreams[0].LoadBalancingMethod = "least_conn"
	transportServerEx.TransportServer.Spec.Upstreams[0].Backup = "backup-svc"
	transportServerEx.TransportServer.Spec.Upstreams[0].BackupPort = new(uint16(5090))
	transportServerEx.Endpoints = map[string][]string{
		"default/tcp-app-svc:5001": {
			"10.0.0.20:5001",
		},
		"default/backup-svc:5090": {
			"clustertwo.corp.local:5090",
		},
	}

	listenerPort := 2020

	want := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				BackupServers: []version2.StreamUpstreamBackupServer{
					{
						Address: "clustertwo.corp.local:5090",
					},
				},
				LoadBalancingMethod: "least_conn",
			},
		},
		Server: version2.StreamServer{
			TLSPassthrough:           true,
			UnixSocket:               "unix:/var/lib/nginx/passthrough-default_tcp-server.sock",
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "example.com",
			ServerName:               "",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTimeout: "0s",
			ProxyNextUpstreamTries:   0,
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		DisableIPV6:    false,
		StreamSnippets: []string{},
	}

	p := transportServerConfigParams{
		transportServerEx:    &transportServerEx,
		listenerPort:         listenerPort,
		isPlus:               true,
		isResolverConfigured: false,
	}

	got, warnings := generateTransportServerConfig(p)
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestGenerateTransportServerConfig_DoesNotGenerateBackupOnMissingBackupName(t *testing.T) {
	t.Parallel()

	transportServerEx := tsEx()
	transportServerEx.TransportServer.Spec.Upstreams[0].LoadBalancingMethod = "least_conn"
	transportServerEx.TransportServer.Spec.Upstreams[0].BackupPort = new(uint16(5090))
	transportServerEx.Endpoints = map[string][]string{
		"default/tcp-app-svc:5001": {
			"10.0.0.20:5001",
		},
	}

	listenerPort := 2020

	want := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				BackupServers:       nil,
				LoadBalancingMethod: "least_conn",
			},
		},
		Server: version2.StreamServer{
			TLSPassthrough:           true,
			UnixSocket:               "unix:/var/lib/nginx/passthrough-default_tcp-server.sock",
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "example.com",
			ServerName:               "",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTimeout: "0s",
			ProxyNextUpstreamTries:   0,
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		DisableIPV6:    false,
		StreamSnippets: []string{},
	}

	p := transportServerConfigParams{
		transportServerEx:    &transportServerEx,
		listenerPort:         listenerPort,
		isPlus:               true,
		isResolverConfigured: false,
	}

	got, warnings := generateTransportServerConfig(p)
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestGenerateTransportServerConfig_DoesNotGenerateBackupOnMissingBackupPort(t *testing.T) {
	t.Parallel()

	transportServerEx := tsEx()
	transportServerEx.TransportServer.Spec.Upstreams[0].LoadBalancingMethod = "least_conn"
	transportServerEx.TransportServer.Spec.Upstreams[0].Backup = "clustertwo.corp.local"
	transportServerEx.TransportServer.Spec.Upstreams[0].BackupPort = nil
	transportServerEx.Endpoints = map[string][]string{
		"default/tcp-app-svc:5001": {
			"10.0.0.20:5001",
		},
	}

	listenerPort := 2020

	want := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				BackupServers:       nil,
				LoadBalancingMethod: "least_conn",
			},
		},
		Server: version2.StreamServer{
			TLSPassthrough:           true,
			UnixSocket:               "unix:/var/lib/nginx/passthrough-default_tcp-server.sock",
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "example.com",
			ServerName:               "",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTimeout: "0s",
			ProxyNextUpstreamTries:   0,
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		DisableIPV6:    false,
		StreamSnippets: []string{},
	}

	p := transportServerConfigParams{
		transportServerEx:    &transportServerEx,
		listenerPort:         listenerPort,
		isPlus:               true,
		isResolverConfigured: false,
	}

	got, warnings := generateTransportServerConfig(p)
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestGenerateTransportServerConfig_DoesNotGenerateBackupOnMissingBackupPortAndName(t *testing.T) {
	t.Parallel()

	transportServerEx := tsEx()
	transportServerEx.TransportServer.Spec.Upstreams[0].LoadBalancingMethod = "least_conn"
	transportServerEx.TransportServer.Spec.Upstreams[0].Backup = ""
	transportServerEx.TransportServer.Spec.Upstreams[0].BackupPort = nil
	transportServerEx.Endpoints = map[string][]string{
		"default/tcp-app-svc:5001": {
			"10.0.0.20:5001",
		},
	}

	listenerPort := 2020

	want := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				BackupServers:       nil,
				LoadBalancingMethod: "least_conn",
			},
		},
		Server: version2.StreamServer{
			TLSPassthrough:           true,
			UnixSocket:               "unix:/var/lib/nginx/passthrough-default_tcp-server.sock",
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "example.com",
			ServerName:               "",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTimeout: "0s",
			ProxyNextUpstreamTries:   0,
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		DisableIPV6:    false,
		StreamSnippets: []string{},
	}

	p := transportServerConfigParams{
		transportServerEx:    &transportServerEx,
		listenerPort:         listenerPort,
		isPlus:               true,
		isResolverConfigured: false,
	}

	got, warnings := generateTransportServerConfig(p)
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(want, got) {
		t.Error(cmp.Diff(want, got))
	}
}

func TestGenerateTransportServerConfigForUDP(t *testing.T) {
	t.Parallel()
	udpRequests := 1
	udpResponses := 5

	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "udp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "udp-listener",
					Protocol: "UDP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "udp-app",
						Service:     "udp-app-svc",
						Port:        5001,
						HealthCheck: &conf_v1.TransportServerHealthCheck{},
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					UDPRequests:         &udpRequests,
					UDPResponses:        &udpResponses,
					ConnectTimeout:      "30s",
					NextUpstream:        true,
					NextUpstreamTimeout: "",
					NextUpstreamTries:   0,
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "udp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/udp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_udp-server_udp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "udp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "udp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      true,
			StatusZone:               "udp-listener",
			ProxyRequests:            &udpRequests,
			ProxyResponses:           &udpResponses,
			ProxyPass:                "ts_default_udp-server_udp-app",
			Name:                     "udp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        true,
			ProxyNextUpstreamTimeout: "0s",
			ProxyNextUpstreamTries:   0,
			ProxyTimeout:             "10m",
			HealthCheck:              nil,
			DisableIPV6:              false,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfig_ProducesValidConfigOnValidInputForExternalNameServiceAndConfiguredResolver(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		ExternalNameSvcs: map[string]bool{"default/tcp-app-svc": true},
	}
	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    3,
						FailTimeout: "40s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
				Resolve:             true,
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           2020,
		isPlus:                 true,
		isResolverConfigured:   true,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Error(cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfig_GeneratesWarningOnNotConfiguredResolver(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		ExternalNameSvcs: map[string]bool{"default/tcp-app-svc": true},
	}
	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name:    "ts_default_tcp-server_tcp-app",
				Servers: nil,
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
				Resolve:             true,
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           2020,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) == 0 {
		t.Errorf("want warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Error(cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfig_UsesNotExistignSocketOnNotPlusAndNoEndpoints(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints:        map[string][]string{},
		ExternalNameSvcs: map[string]bool{"default/tcp-app-svc": true},
	}
	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     nginxNonExistingUnixSocket,
						MaxFails:    3,
						FailTimeout: "40s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
				Resolve:             true,
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           2020,
		isPlus:                 false,
		isResolverConfigured:   true,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Error(cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForTCPWithTLSWithHost(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Host: "cafe.example.com",
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				TLS: &conf_v1.TransportServerTLS{
					Secret: "my-secret",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
		SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/my-secret", secrets.RoleTLS): {
				Secret: &api_v1.Secret{},
				Path:   "/etc/nginx/secrets/default-my-secret",
			},
		},
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    3,
						FailTimeout: "40s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ServerName:               "cafe.example.com",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL: &version2.StreamSSL{
				Enabled:        true,
				Certificate:    "/etc/nginx/secrets/default-my-secret",
				CertificateKey: "/etc/nginx/secrets/default-my-secret",
			},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForTCPWithTLS(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "tcp-listener",
					Protocol: "TCP",
				},
				TLS: &conf_v1.TransportServerTLS{
					Secret: "my-secret",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:        "tcp-app",
						Service:     "tcp-app-svc",
						Port:        5001,
						MaxFails:    new(3),
						FailTimeout: "40s",
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ConnectTimeout: "30s",
					NextUpstream:   false,
				},
				SessionParameters: &conf_v1.SessionParameters{
					Timeout: "50s",
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "tcp-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/tcp-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
		SecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
			secrets.RefKey("default/my-secret", secrets.RoleTLS): {
				Secret: &api_v1.Secret{},
				Path:   "/etc/nginx/secrets/default-my-secret",
			},
		},
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_tcp-server_tcp-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    3,
						FailTimeout: "40s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "tcp-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "tcp-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "tcp-listener",
			ProxyPass:                "ts_default_tcp-server_tcp-app",
			Name:                     "tcp-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "30s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "50s",
			HealthCheck:              nil,
			ServerSnippets:           []string{},
			SSL: &version2.StreamSSL{
				Enabled:        true,
				Certificate:    "/etc/nginx/secrets/default-my-secret",
				CertificateKey: "/etc/nginx/secrets/default-my-secret",
			},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateTransportServerConfigForPROXY(t *testing.T) {
	t.Parallel()
	transportServerEx := TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "proxy-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name:     "proxy-listener",
					Protocol: "PROXY",
				},
				Upstreams: []conf_v1.TransportServerUpstream{
					{
						Name:    "proxy-app",
						Service: "proxy-app-svc",
						Port:    5001,
					},
				},
				UpstreamParameters: &conf_v1.UpstreamParameters{
					ProxyProtocol: true,
				},
				Action: &conf_v1.TransportServerAction{
					Pass: "proxy-app",
				},
			},
		},
		Endpoints: map[string][]string{
			"default/proxy-app-svc:5001": {
				"10.0.0.20:5001",
			},
		},
		DisableIPV6: false,
	}

	listenerPort := 2020

	expected := &version2.TransportServerConfig{
		Upstreams: []version2.StreamUpstream{
			{
				Name: "ts_default_proxy-server_proxy-app",
				Servers: []version2.StreamUpstreamServer{
					{
						Address:     "10.0.0.20:5001",
						MaxFails:    1,
						FailTimeout: "10s",
					},
				},
				UpstreamLabels: version2.UpstreamLabels{
					ResourceName:      "proxy-server",
					ResourceType:      "transportserver",
					ResourceNamespace: "default",
					Service:           "proxy-app-svc",
				},
				LoadBalancingMethod: "random two least_conn",
			},
		},
		Server: version2.StreamServer{
			Port:                     2020,
			UDP:                      false,
			StatusZone:               "proxy-listener",
			ProxyProtocolListener:    true,
			ProxyPass:                "ts_default_proxy-server_proxy-app",
			Name:                     "proxy-server",
			Namespace:                "default",
			ProxyConnectTimeout:      "60s",
			ProxyNextUpstream:        false,
			ProxyNextUpstreamTries:   0,
			ProxyNextUpstreamTimeout: "0s",
			ProxyTimeout:             "10m",
			ProxyProtocolUpstream:    true,
			ServerSnippets:           []string{},
			SSL:                      &version2.StreamSSL{},
		},
		StreamSnippets: []string{},
		StaticSSLPath:  "/etc/nginx/secret",
	}

	result, warnings := generateTransportServerConfig(transportServerConfigParams{
		transportServerEx:      &transportServerEx,
		listenerPort:           listenerPort,
		isPlus:                 true,
		isResolverConfigured:   false,
		isDynamicReloadEnabled: false,
		staticSSLPath:          "/etc/nginx/secret",
	})
	if len(warnings) != 0 {
		t.Errorf("want no warnings, got %v", warnings)
	}
	if !cmp.Equal(expected, result) {
		t.Errorf("generateTransportServerConfig() mismatch (-want +got):\n%s", cmp.Diff(expected, result))
	}
}

func TestGenerateUnixSocket(t *testing.T) {
	t.Parallel()
	transportServerEx := &TransportServerEx{
		TransportServer: &conf_v1.TransportServer{
			ObjectMeta: meta_v1.ObjectMeta{
				Name:      "tcp-server",
				Namespace: "default",
			},
			Spec: conf_v1.TransportServerSpec{
				Listener: conf_v1.TransportServerListener{
					Name: "tls-passthrough",
				},
			},
		},
	}

	tests := []struct {
		listener string
		hashed   bool
		expected string
	}{
		{"tls-passthrough", false, "unix:/var/lib/nginx/passthrough-default_tcp-server.sock"},
		// sha256("default/tcp-server")
		{"tls-passthrough", true, "unix:/var/lib/nginx/passthrough-eed3d64396d366cadb7357a724877ae2986b006fab80fbd0fd4267459e0f93e0.sock"},
		{"some-listener", false, ""},
		{"some-listener", true, ""},
	}

	for _, tc := range tests {
		transportServerEx.TransportServer.Spec.Listener.Name = tc.listener
		result := generateUnixSocket(transportServerEx, tc.hashed)
		if result != tc.expected {
			t.Errorf("generateUnixSocket(listener=%q, hashed=%v) returned %q but expected %q", tc.listener, tc.hashed, result, tc.expected)
		}
	}
}

func TestGenerateTransportServerConfigUnixSocket(t *testing.T) {
	t.Parallel()

	// Legacy socket is "/var/lib/nginx/passthrough-" + ns + "_" + name + ".sock" (33 fixed characters),
	// so namespace + name may be at most 74 characters to fit the 107 character limit.
	maxNamespace := "ns-" + strings.Repeat("a", 60) // 63, the Kubernetes namespace maximum
	maxName := strings.Repeat("b", 253)             // 253, the Kubernetes DNS subdomain name maximum

	tests := []struct {
		name       string
		namespace  string
		tsName     string
		hashed     bool
		wantSocket string
	}{
		{
			name:       "legacy: short namespace and name fit",
			namespace:  "default",
			tsName:     "tcp-server",
			wantSocket: "unix:/var/lib/nginx/passthrough-default_tcp-server.sock",
		},
		{
			name:       "legacy: namespace and name of 74 characters fit exactly",
			namespace:  maxNamespace,
			tsName:     strings.Repeat("b", 11),
			wantSocket: "unix:/var/lib/nginx/passthrough-" + maxNamespace + "_" + strings.Repeat("b", 11) + ".sock",
		},
		{
			// Too long: rejected by TransportServerValidator before config generation.
			name:       "legacy: namespace and name of 75 characters exceed the limit",
			namespace:  maxNamespace,
			tsName:     strings.Repeat("b", 12),
			wantSocket: "unix:/var/lib/nginx/passthrough-" + maxNamespace + "_" + strings.Repeat("b", 12) + ".sock",
		},
		{
			name:       "hashed: short namespace and name are hashed",
			namespace:  "default",
			tsName:     "tcp-server",
			hashed:     true,
			wantSocket: "unix:/var/lib/nginx/passthrough-eed3d64396d366cadb7357a724877ae2986b006fab80fbd0fd4267459e0f93e0.sock", // sha256("default/tcp-server")
		},
		{
			name:       "hashed: maximum length namespace and name are hashed and fit",
			namespace:  maxNamespace,
			tsName:     maxName,
			hashed:     true,
			wantSocket: "unix:/var/lib/nginx/passthrough-1dfd17f854b0e10b3bfca65a3edf4fc4e0101907e8e5f8b8ed8a4fd30b416259.sock", // sha256(maxNamespace + "/" + maxName)
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts := &conf_v1.TransportServer{
				ObjectMeta: meta_v1.ObjectMeta{Name: tc.tsName, Namespace: tc.namespace},
				Spec: conf_v1.TransportServerSpec{
					Listener:  conf_v1.TransportServerListener{Name: conf_v1.TLSPassthroughListenerName, Protocol: conf_v1.TLSPassthroughListenerProtocol},
					Host:      "example.com",
					Upstreams: []conf_v1.TransportServerUpstream{{Name: "app", Service: "app-svc", Port: 443}},
					Action:    &conf_v1.TransportServerAction{Pass: "app"},
				},
			}
			cfg, _ := generateTransportServerConfig(transportServerConfigParams{
				transportServerEx: &TransportServerEx{TransportServer: ts},
				hashedUnixSocket:  tc.hashed,
			})
			if cfg.Server.UnixSocket != tc.wantSocket {
				t.Errorf("UnixSocket = %q, want %q", cfg.Server.UnixSocket, tc.wantSocket)
			}
		})
	}
}

func TestGenerateTransportServerHealthChecks(t *testing.T) {
	t.Parallel()
	upstreamName := "dns-tcp"
	generatedUpsteamName := "ts_namespace_name_dns-tcp"

	tests := []struct {
		upstreams     []conf_v1.TransportServerUpstream
		expectedHC    *version2.StreamHealthCheck
		expectedMatch *version2.Match
		msg           string
	}{
		{
			upstreams: []conf_v1.TransportServerUpstream{
				{
					Name: "dns-tcp",
					HealthCheck: &conf_v1.TransportServerHealthCheck{
						Enabled:  false,
						Timeout:  "30s",
						Jitter:   "30s",
						Port:     80,
						Interval: "20s",
						Passes:   4,
						Fails:    5,
					},
				},
			},
			expectedHC:    nil,
			expectedMatch: nil,
			msg:           "health checks disabled",
		},
		{
			upstreams: []conf_v1.TransportServerUpstream{
				{
					Name:        "dns-tcp",
					HealthCheck: &conf_v1.TransportServerHealthCheck{},
				},
			},
			expectedHC:    nil,
			expectedMatch: nil,
			msg:           "empty health check",
		},
		{
			upstreams: []conf_v1.TransportServerUpstream{
				{
					Name: "dns-tcp",
					HealthCheck: &conf_v1.TransportServerHealthCheck{
						Enabled:  true,
						Timeout:  "40s",
						Jitter:   "30s",
						Port:     88,
						Interval: "20s",
						Passes:   4,
						Fails:    5,
					},
				},
			},
			expectedHC: &version2.StreamHealthCheck{
				Enabled:  true,
				Timeout:  "40s",
				Jitter:   "30s",
				Port:     88,
				Interval: "20s",
				Passes:   4,
				Fails:    5,
			},
			expectedMatch: nil,
			msg:           "valid health checks",
		},
		{
			upstreams: []conf_v1.TransportServerUpstream{
				{
					Name: "dns-tcp",
					HealthCheck: &conf_v1.TransportServerHealthCheck{
						Enabled:  true,
						Timeout:  "40s",
						Jitter:   "30s",
						Port:     88,
						Interval: "20s",
						Passes:   4,
						Fails:    5,
					},
				},
				{
					Name: "dns-tcp-2",
					HealthCheck: &conf_v1.TransportServerHealthCheck{
						Enabled:  false,
						Timeout:  "50s",
						Jitter:   "60s",
						Port:     89,
						Interval: "10s",
						Passes:   9,
						Fails:    7,
					},
				},
			},
			expectedHC: &version2.StreamHealthCheck{
				Enabled:  true,
				Timeout:  "40s",
				Jitter:   "30s",
				Port:     88,
				Interval: "20s",
				Passes:   4,
				Fails:    5,
			},
			expectedMatch: nil,
			msg:           "valid 2 health checks",
		},
		{
			upstreams: []conf_v1.TransportServerUpstream{
				{
					Name: "dns-tcp",
					Port: 90,
					HealthCheck: &conf_v1.TransportServerHealthCheck{
						Enabled: true,
					},
				},
			},
			expectedHC: &version2.StreamHealthCheck{
				Enabled:  true,
				Timeout:  "5s",
				Jitter:   "0s",
				Interval: "5s",
				Passes:   1,
				Fails:    1,
			},
			expectedMatch: nil,
			msg:           "return default values for health check",
		},
		{
			upstreams: []conf_v1.TransportServerUpstream{
				{
					Name: "dns-tcp",
					Port: 90,
					HealthCheck: &conf_v1.TransportServerHealthCheck{
						Enabled: true,
						Match: &conf_v1.TransportServerMatch{
							Send:   `GET / HTTP/1.0\r\nHost: localhost\r\n\r\n`,
							Expect: "~*200 OK",
						},
					},
				},
			},
			expectedHC: &version2.StreamHealthCheck{
				Enabled:  true,
				Timeout:  "5s",
				Jitter:   "0s",
				Interval: "5s",
				Passes:   1,
				Fails:    1,
				Match:    "match_ts_namespace_name_dns-tcp",
			},
			expectedMatch: &version2.Match{
				Name:                "match_ts_namespace_name_dns-tcp",
				Send:                `GET / HTTP/1.0\r\nHost: localhost\r\n\r\n`,
				ExpectRegexModifier: "~*",
				Expect:              "200 OK",
			},
			msg: "health check with match",
		},
	}

	for _, test := range tests {
		hc, match := generateTransportServerHealthCheck(upstreamName, generatedUpsteamName, test.upstreams)
		if diff := cmp.Diff(test.expectedHC, hc); diff != "" {
			t.Errorf("generateTransportServerHealthCheck() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
		if diff := cmp.Diff(test.expectedMatch, match); diff != "" {
			t.Errorf("generateTransportServerHealthCheck() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestGenerateHealthCheckMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		match    *conf_v1.TransportServerMatch
		expected *version2.Match
		msg      string
	}{
		{
			match: &conf_v1.TransportServerMatch{
				Send:   "",
				Expect: "",
			},
			expected: &version2.Match{
				Name:                "match",
				Send:                "",
				ExpectRegexModifier: "",
				Expect:              "",
			},
			msg: "match with empty fields",
		},
		{
			match: &conf_v1.TransportServerMatch{
				Send:   "xxx",
				Expect: "yyy",
			},
			expected: &version2.Match{
				Name:                "match",
				Send:                "xxx",
				ExpectRegexModifier: "",
				Expect:              "yyy",
			},
			msg: "match with all fields and no regexp",
		},
		{
			match: &conf_v1.TransportServerMatch{
				Send:   "xxx",
				Expect: "~yyy",
			},
			expected: &version2.Match{
				Name:                "match",
				Send:                "xxx",
				ExpectRegexModifier: "~",
				Expect:              "yyy",
			},
			msg: "match with all fields and case sensitive regexp",
		},
		{
			match: &conf_v1.TransportServerMatch{
				Send:   "xxx",
				Expect: "~*yyy",
			},
			expected: &version2.Match{
				Name:                "match",
				Send:                "xxx",
				ExpectRegexModifier: "~*",
				Expect:              "yyy",
			},
			msg: "match with all fields and case insensitive regexp",
		},
	}
	name := "match"

	for _, test := range tests {
		result := generateHealthCheckMatch(test.match, name)
		if diff := cmp.Diff(test.expected, result); diff != "" {
			t.Errorf("generateHealthCheckMatch() '%v' mismatch (-want +got):\n%s", test.msg, diff)
		}
	}
}

func TestGenerateTsSSLConfig(t *testing.T) {
	t.Parallel()
	validTests := []struct {
		inputTLS        *conf_v1.TransportServerTLS
		inputSecretRefs map[secrets.SecretRefKey]*secrets.SecretReference
		expectedSSL     *version2.StreamSSL
		msg             string
	}{
		{
			inputTLS:        nil,
			inputSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			expectedSSL:     &version2.StreamSSL{Enabled: false},
			msg:             "no TLS field",
		},
		{
			inputTLS: &conf_v1.TransportServerTLS{
				Secret: "secret",
			},
			inputSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/secret", secrets.RoleTLS): {
					Secret: &api_v1.Secret{},
					Path:   "secret.pem",
				},
			},
			expectedSSL: &version2.StreamSSL{
				Enabled:        true,
				Certificate:    "secret.pem",
				CertificateKey: "secret.pem",
			},
			msg: "normal case with HTTPS",
		},
		{
			inputTLS: &conf_v1.TransportServerTLS{
				Secret: "mistyped",
			},
			inputSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/mistyped", secrets.RoleTLS): {
					Secret: &api_v1.Secret{},
					Path:   "mistyped.pem",
				},
			},
			expectedSSL: &version2.StreamSSL{
				Enabled:        true,
				Certificate:    "mistyped.pem",
				CertificateKey: "mistyped.pem",
			},
			msg: "secret with an unrecognized type is accepted",
		},
	}

	invalidTests := []struct {
		inputTLS         *conf_v1.TransportServerTLS
		inputSecretRefs  map[secrets.SecretRefKey]*secrets.SecretReference
		expectedSSL      *version2.StreamSSL
		expectedWarnings Warnings
		msg              string
	}{
		{
			inputTLS: &conf_v1.TransportServerTLS{
				Secret: "missing",
			},
			inputSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{
				secrets.RefKey("default/missing", secrets.RoleTLS): {
					Error: errors.New("missing doesn't exist"),
				},
			},
			expectedSSL: &version2.StreamSSL{
				Enabled:        false,
				Certificate:    "",
				CertificateKey: "",
			},
			msg: "missing doesn't exist in the cluster with HTTPS",
		},
		{
			inputTLS: &conf_v1.TransportServerTLS{
				Secret: "",
			},
			inputSecretRefs: map[secrets.SecretRefKey]*secrets.SecretReference{},
			expectedSSL:     &version2.StreamSSL{Enabled: false},
			msg:             "secret is empty",
		},
	}

	namespace := "default"

	for _, test := range validTests {
		// it is ok to use nil as the owner
		result, warnings := generateSSLConfig(nil, test.inputTLS, namespace, test.inputSecretRefs)
		if !reflect.DeepEqual(result, test.expectedSSL) {
			t.Errorf("generateSSLConfig() returned %v but expected %v for the case of %s", result, test.expectedSSL, test.msg)
		}
		if len(warnings) != 0 {
			t.Errorf("want no warnings, got %v", warnings)
		}
	}
	for _, test := range invalidTests {
		// it is ok to use nil as the owner
		result, warnings := generateSSLConfig(nil, test.inputTLS, namespace, test.inputSecretRefs)
		if !reflect.DeepEqual(result, test.expectedSSL) {
			t.Errorf("generateSSLConfig() returned %v but expected %v for the case of %s", result, test.expectedSSL, test.msg)
		}
		if len(warnings) == 0 {
			t.Errorf("want warnings, got %v", warnings)
		}
	}
}
