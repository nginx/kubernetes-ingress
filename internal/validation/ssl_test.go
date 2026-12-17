package validation

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// SSLCiphersRegex must accept real OpenSSL cipher lists and directives, and
// reject strings that match the allowed character class but carry no cipher
// token, such as separator- or operator-only input. Those render to an invalid
// ssl_ciphers value even though they contain no NGINX directive delimiter.
func TestSSLCiphersRegex(t *testing.T) {
	t.Parallel()

	accepted := []string{
		"HIGH:!aNULL:!MD5",
		"ECDHE-RSA-AES128-GCM-SHA256",
		"HIGH:!aNULL:!MD5:@SECLEVEL=2",
		"DEFAULT",
		"ALL:!EXPORT",
		"AES128-SHA AES256-SHA",
	}
	for _, value := range accepted {
		if !SSLCiphersRegex.MatchString(value) {
			t.Errorf("SSLCiphersRegex rejected %q, want accepted", value)
		}
	}

	rejected := []string{
		"",
		"   ",
		"!",
		":::",
		"@+.,= -",
		"value;inject",
	}
	for _, value := range rejected {
		if SSLCiphersRegex.MatchString(value) {
			t.Errorf("SSLCiphersRegex accepted %q, want rejected", value)
		}
	}
}

func TestValidateSSLECDHCurve(t *testing.T) {
	t.Parallel()

	accepted := []string{
		"auto",
		// ML-KEM PQC & hybrid
		"MLKEM512",
		"MLKEM768",
		"MLKEM1024",
		"X25519MLKEM768",
		"SecP256r1MLKEM768",
		"SecP384r1MLKEM1024",
		// Classical ECDHE (X25519 and X448 need the '?' prefix, see below)
		"P-256",
		"prime256v1",
		"secp256r1",
		"P-384",
		"secp384r1",
		"P-521",
		"secp521r1",
		// FFDHE
		"ffdhe2048",
		"ffdhe3072",
		"ffdhe4096",
		"ffdhe6144",
		"ffdhe8192",
		// Tiered OpenSSL 3.5 syntax with prefixes
		"X25519MLKEM768:?X25519:P-256",
		"*SecP256r1MLKEM768:?X25519MLKEM768/P-256:P-384",
		"?*X25519:*?P-256",
		"?*X25519:*?X448:*P-256:*P-384",
		"?*X25519:?*X448/*P-256:*P-384/P-521",
		"?MLKEM1024",
		// '?'-prefixed X25519 and X448 next to a group that FIPS images support,
		// including tuples that FIPS images leave empty by skipping them
		"?X25519:P-256",
		"*?X448:P-384",
		"?X25519/P-256",
		"P-384/?X25519:?X448",
		"X25519MLKEM768/?X25519:?X448/P-384",
		// P-224 next to a group that TLS 1.3 defines
		"P-224:P-256",
		"?X25519:secp224r1:P-384",
		"secp224r1/ffdhe2048",
	}
	for _, value := range accepted {
		if err := ValidateSSLECDHCurve(value); err != nil {
			t.Errorf("ValidateSSLECDHCurve(%q) = %v, want nil", value, err)
		}
	}

	rejected := []string{
		"",
		" ",
		" MLKEM1024",
		"MLKEM1024 ",
		"MLKEM1024\n",
		"MLKEM1024\r",
		"MLKEM1024\u00a0",
		"MLKEM1024\u0085",
		// Wrong case (strict case-sensitivity)
		"AUTO",
		"Auto",
		"mlkem1024",
		"x25519",
		"p-256",
		"secp256r1mlkem768",
		// Unknown / excluded groups
		"NotAGroup",
		"X25519MLKEM768:NotAGroup",
		"brainpoolP256r1",
		"MLKEM2048",
		// Malformed separators & auto combined with groups
		"auto:MLKEM1024",
		"MLKEM1024:auto",
		"auto/P-256",
		":MLKEM1024",
		"MLKEM1024:",
		"MLKEM1024::P-256",
		"/MLKEM1024",
		"MLKEM1024/",
		"MLKEM1024//P-256",
		"MLKEM1024/:P-256",
		"MLKEM1024:/P-256",
		// Invalid prefixes
		"?",
		"*",
		"?*",
		"??X25519:P-256",
		"**P-256",
		"?*?X25519:P-256",
		"*?*P-256",
		"-P-256",
		// More than 4 '*' key shares
		"?*X25519:?*X448:*P-256:*P-384:*P-521",
		"?*X25519:?*X448/*P-256:*P-384/*P-521",
		"?*X25519:?*X448:*P-256:*P-384/?*P-521",
		// X25519 or X448 without the '?' prefix, which FIPS images fail to load
		"X25519",
		"X448",
		"*X25519",
		"X25519MLKEM768:X25519:P-256",
		"P-256/X448",
		// Only X25519 and X448, which FIPS images skip, so every handshake fails
		"?X25519",
		"?X448",
		"?X25519:?X448",
		"?*X25519/?*X448",
		// Only P-224, which TLS 1.3 does not define, so every handshake fails
		"P-224",
		"secp224r1",
		"P-224:secp224r1",
		"?X25519:P-224",
		"?*X448/secp224r1",
		// NGINX injection / delimiter payloads
		"MLKEM1024; return 500;",
		"MLKEM1024{ }",
		`MLKEM1024"`,
		`MLKEM1024\`,
		"MLKEM1024 #comment",
		"MLKEM1024\nserver_tokens off;",
		"MLKEM1024`id`",
		"$ssl_curve",
	}
	for _, value := range rejected {
		if err := ValidateSSLECDHCurve(value); err == nil {
			t.Errorf("ValidateSSLECDHCurve(%q) = nil, want error", value)
		}
	}
}

func TestParseSSLConfCommands(t *testing.T) {
	t.Parallel()

	t.Run("valid commands", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			raw  string
			want []SSLConfCommand
		}{
			{
				name: "single ciphersuites command",
				raw:  "Ciphersuites TLS_AES_256_GCM_SHA384",
				want: []SSLConfCommand{
					{Name: "Ciphersuites", Value: "TLS_AES_256_GCM_SHA384"},
				},
			},
			{
				name: "all TLS 1.3 ciphersuites",
				raw:  "Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256",
				want: []SSLConfCommand{
					{Name: "Ciphersuites", Value: "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256"},
				},
			},
			{
				name: "multiline YAML block scalar with blank lines, tabs, and repeated commands",
				raw: "\n" +
					"  Ciphersuites\tTLS_AES_256_GCM_SHA384  \n" +
					"\n" +
					"SignatureAlgorithms ECDSA+SHA384:RSA-PSS+SHA256\n" +
					"ClientSignatureAlgorithms ecdsa_secp384r1_sha384\n" +
					"Ciphersuites TLS_AES_128_GCM_SHA256\n" +
					"   \t  \n",
				want: []SSLConfCommand{
					{Name: "Ciphersuites", Value: "TLS_AES_256_GCM_SHA384"},
					{Name: "SignatureAlgorithms", Value: "ECDSA+SHA384:RSA-PSS+SHA256"},
					{Name: "ClientSignatureAlgorithms", Value: "ecdsa_secp384r1_sha384"},
					{Name: "Ciphersuites", Value: "TLS_AES_128_GCM_SHA256"},
				},
			},
			{
				name: "all signature algorithms in SignatureAlgorithms and ClientSignatureAlgorithms",
				raw: "SignatureAlgorithms ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512\n" +
					"ClientSignatureAlgorithms ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512\n",
				want: []SSLConfCommand{
					{Name: "SignatureAlgorithms", Value: "ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512"},
					{Name: "ClientSignatureAlgorithms", Value: "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512"},
				},
			},
			{
				name: "ChaCha20, CCM_8 and RSA PKCS#1 next to values that work on every image",
				raw: "Ciphersuites TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256\n" +
					"Ciphersuites TLS_AES_128_CCM_8_SHA256:TLS_AES_256_GCM_SHA384\n" +
					"SignatureAlgorithms RSA+SHA256:RSA-PSS+SHA256\n" +
					"ClientSignatureAlgorithms rsa_pkcs1_sha384:ecdsa_secp384r1_sha384\n",
				want: []SSLConfCommand{
					{Name: "Ciphersuites", Value: "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"},
					{Name: "Ciphersuites", Value: "TLS_AES_128_CCM_8_SHA256:TLS_AES_256_GCM_SHA384"},
					{Name: "SignatureAlgorithms", Value: "RSA+SHA256:RSA-PSS+SHA256"},
					{Name: "ClientSignatureAlgorithms", Value: "rsa_pkcs1_sha384:ecdsa_secp384r1_sha384"},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got, err := ParseSSLConfCommands(tc.raw)
				if err != nil {
					t.Fatalf("ParseSSLConfCommands() error = %v, want nil", err)
				}
				if diff := cmp.Diff(tc.want, got); diff != "" {
					t.Errorf("ParseSSLConfCommands() mismatch (-want +got):\n%s", diff)
				}
			})
		}
	})

	t.Run("invalid commands rejected all-or-nothing", func(t *testing.T) {
		t.Parallel()

		rejected := []struct {
			name string
			raw  string
		}{
			{name: "empty", raw: ""},
			{name: "spaces only", raw: "   \t  \n  "},
			{name: "carriage return", raw: "Ciphersuites TLS_AES_256_GCM_SHA384\r\n"},
			{name: "non-ASCII space U+00A0", raw: "Ciphersuites\u00a0TLS_AES_256_GCM_SHA384"},
			{name: "non-ASCII blank line U+00A0", raw: "Ciphersuites TLS_AES_256_GCM_SHA384\n\u00a0\n"},
			{name: "non-ASCII NEL U+0085", raw: "Ciphersuites\u0085TLS_AES_256_GCM_SHA384"},
			{name: "missing value", raw: "Ciphersuites"},
			{name: "extra token / space in value", raw: "Ciphersuites TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256"},
			// Commands disallowed in ssl-conf-command (proxy-ssl-conf-command only)
			{name: "Groups disallowed in ssl-conf-command", raw: "Groups MLKEM1024"},
			{name: "Curves disallowed in ssl-conf-command", raw: "Curves P-384"},
			// Protocol limits that would override ssl_protocols
			{name: "MinProtocol disallowed in ssl-conf-command", raw: "MinProtocol TLSv1.3"},
			{name: "MaxProtocol disallowed in ssl-conf-command", raw: "MaxProtocol TLSv1.3"},
			// Unknown & disallowed commands
			{name: "typo Ciphersuite", raw: "Ciphersuite TLS_AES_256_GCM_SHA384"},
			{name: "file command Certificate", raw: "Certificate /etc/passwd"},
			{name: "file command PrivateKey", raw: "PrivateKey /etc/nginx/key.pem"},
			{name: "file command ChainCAFile", raw: "ChainCAFile /etc/ssl/ca.pem"},
			{name: "file command VerifyCAFile", raw: "VerifyCAFile /etc/ssl/ca.pem"},
			{name: "file command RequestCAFile", raw: "RequestCAFile /etc/ssl/ca.pem"},
			{name: "file command ClientCAFile", raw: "ClientCAFile /etc/ssl/ca.pem"},
			{name: "file command DHParameters", raw: "DHParameters /etc/ssl/dh.pem"},
			{name: "disallowed CipherString", raw: "CipherString HIGH:!aNULL"},
			{name: "disallowed Options", raw: "Options PrioritizeChaCha"},
			{name: "disallowed Protocol", raw: "Protocol -ALL,TLSv1.3"},
			// Strict case-sensitivity
			{name: "wrong case command name", raw: "ciphersuites TLS_AES_256_GCM_SHA384"},
			{name: "wrong case ciphersuite", raw: "Ciphersuites tls_aes_256_gcm_sha384"},
			{name: "mixed case digest in SignatureAlgorithms", raw: "SignatureAlgorithms ECDSA+Sha256"},
			{name: "lowercase digest in SignatureAlgorithms", raw: "SignatureAlgorithms ECDSA+sha256"},
			{name: "mixed case digest in ClientSignatureAlgorithms", raw: "ClientSignatureAlgorithms ECDSA+Sha256"},
			// Bad values
			{name: "bad ciphersuite typo", raw: "Ciphersuites TLS_AES_256_GCM_SHA256"},
			{name: "leading colon ciphersuites", raw: "Ciphersuites :TLS_AES_256_GCM_SHA384"},
			{name: "trailing colon ciphersuites", raw: "Ciphersuites TLS_AES_256_GCM_SHA384:"},
			{name: "empty colon segment ciphersuites", raw: "Ciphersuites TLS_AES_256_GCM_SHA384::TLS_AES_128_GCM_SHA256"},
			{name: "excluded non-FIPS signature algorithm", raw: "SignatureAlgorithms ed25519"},
			{name: "empty colon segment sigalgs", raw: "SignatureAlgorithms ECDSA+SHA256::RSA+SHA256"},
			// Values that leave no ciphersuite or signature algorithm on some images
			{name: "only ChaCha20, which FIPS images lack", raw: "Ciphersuites TLS_CHACHA20_POLY1305_SHA256"},
			{name: "only CCM_8, which OpenSSL disables by default", raw: "Ciphersuites TLS_AES_128_CCM_8_SHA256"},
			{name: "only ChaCha20 and CCM_8", raw: "Ciphersuites TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_8_SHA256"},
			{name: "only RSA PKCS#1 in SignatureAlgorithms", raw: "SignatureAlgorithms RSA+SHA256"},
			{name: "only RSA PKCS#1 names in SignatureAlgorithms", raw: "SignatureAlgorithms rsa_pkcs1_sha256:RSA+SHA512"},
			{name: "only RSA PKCS#1 in ClientSignatureAlgorithms", raw: "ClientSignatureAlgorithms rsa_pkcs1_sha512"},
			// All-or-nothing: valid first line, invalid second line
			{name: "all-or-nothing second line invalid", raw: "Ciphersuites TLS_AES_256_GCM_SHA384\nSignatureAlgorithms ECDSA+Sha256"},
			// Injection payloads
			{name: "semicolon injection", raw: "Ciphersuites TLS_AES_256_GCM_SHA384; return 500;"},
			{name: "brace injection", raw: "Ciphersuites TLS_AES_256_GCM_SHA384{}"},
			{name: "quote injection", raw: `Ciphersuites "TLS_AES_256_GCM_SHA384"`},
			{name: "backslash injection", raw: `Ciphersuites TLS_AES_256_GCM_SHA384\`},
			{name: "comment injection", raw: "Ciphersuites TLS_AES_256_GCM_SHA384 #comment"},
		}

		for _, tc := range rejected {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got, err := ParseSSLConfCommands(tc.raw)
				if err == nil {
					t.Errorf("ParseSSLConfCommands(%q) = %+v, nil; want error", tc.raw, got)
				}
				if got != nil {
					t.Errorf("ParseSSLConfCommands(%q) returned non-nil slice %+v on error", tc.raw, got)
				}
			})
		}
	})
}

func TestParseProxySSLConfCommands(t *testing.T) {
	t.Parallel()

	raw := "\n" +
		"  Groups\t*SecP256r1MLKEM768:?X25519MLKEM768/P-256  \n" +
		"Curves P-384:P-521\n" +
		"Groups X25519MLKEM768:?X25519:P-256\n" +
		"Ciphersuites TLS_AES_256_GCM_SHA384\n" +
		"SignatureAlgorithms ECDSA+SHA384\n"
	want := []SSLConfCommand{
		{Name: "Groups", Value: "*SecP256r1MLKEM768:?X25519MLKEM768/P-256"},
		{Name: "Curves", Value: "P-384:P-521"},
		{Name: "Groups", Value: "X25519MLKEM768:?X25519:P-256"},
		{Name: "Ciphersuites", Value: "TLS_AES_256_GCM_SHA384"},
		{Name: "SignatureAlgorithms", Value: "ECDSA+SHA384"},
	}

	got, err := ParseProxySSLConfCommands(raw)
	if err != nil {
		t.Fatalf("ParseProxySSLConfCommands() error = %v, want nil", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseProxySSLConfCommands() mismatch (-want +got):\n%s", diff)
	}

	rejected := []struct {
		name string
		raw  string
	}{
		{name: "ClientSignatureAlgorithms server-only", raw: "ClientSignatureAlgorithms ECDSA+SHA256"},
		{name: "all-or-nothing with ClientSignatureAlgorithms", raw: "Groups MLKEM1024\nClientSignatureAlgorithms ECDSA+SHA256"},
		{name: "Groups auto disallowed", raw: "Groups auto"},
		{name: "Curves auto disallowed", raw: "Curves auto"},
		{name: "Groups 5 key shares", raw: "Groups ?*X25519:?*X448:*P-256:*P-384:*P-521"},
		{name: "Groups X25519 without '?' prefix", raw: "Groups X25519MLKEM768:X25519"},
		{name: "Curves only X25519 and X448", raw: "Curves ?X25519:?X448"},
		{name: "Groups only P-224", raw: "Groups P-224"},
		{name: "Ciphersuites only ChaCha20", raw: "Ciphersuites TLS_CHACHA20_POLY1305_SHA256"},
		{name: "SignatureAlgorithms only RSA PKCS#1", raw: "SignatureAlgorithms rsa_pkcs1_sha256"},
		{name: "wrong case group", raw: "Groups mlkem1024"},
		{name: "MinProtocol overrides EgressMTLS protocols", raw: "MinProtocol TLSv1.3"},
		{name: "MaxProtocol overrides EgressMTLS protocols", raw: "MaxProtocol TLSv1.2"},
		{name: "mixed case SignatureAlgorithms digest", raw: "SignatureAlgorithms ECDSA+Sha256"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if cmds, err := ParseProxySSLConfCommands(tc.raw); err == nil || cmds != nil {
				t.Errorf("ParseProxySSLConfCommands(%q) = %+v, %v; want nil, error", tc.raw, cmds, err)
			}
		})
	}
}
