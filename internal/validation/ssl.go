package validation

import (
	"fmt"
	"regexp"
	"strings"
)

// SSLCiphersRegex validates OpenSSL cipher-list syntax while excluding NGINX directive delimiters.
// OpenSSL accepts colon, comma, or space separators, IANA names with underscores,
// and directives such as @SECLEVEL=2. At least one alphanumeric character is
// required, so a string made only of separators or operators (for example "   "
// or "!") is rejected: it carries no cipher token and produces an invalid
// ssl_ciphers value.
var SSLCiphersRegex = regexp.MustCompile(`^[A-Za-z0-9_:!@+.,= -]*[A-Za-z0-9][A-Za-z0-9_:!@+.,= -]*$`)

// maxTLSKeyShares is OpenSSL 3.5's list-wide maximum number of '*'-prefixed
// key-share groups accepted by SSL_CTX_set1_curves_list(3) (ssl/t1_lib.c).
const maxTLSKeyShares = 4

// SSLConfCommand is a validated OpenSSL SSL_CONF_cmd name/value pair rendered
// into an ssl_conf_command or proxy_ssl_conf_command directive.
type SSLConfCommand struct {
	Name  string
	Value string
}

// Allowlists below are sourced from OpenSSL 3.5 (ssl/ssl_conf.c, ssl/t1_lib.c,
// SSL_CONF_cmd(3), SSL_CTX_set1_curves(3), SSL_CTX_set1_sigalgs(3)) and
// verified with nginx -t across NIC's OpenSSL 3.5 base OS images.
var (
	validTLSGroups = map[string]struct{}{
		// ML-KEM PQC & hybrid
		"MLKEM512":           {},
		"MLKEM768":           {},
		"MLKEM1024":          {},
		"X25519MLKEM768":     {},
		"SecP256r1MLKEM768":  {},
		"SecP384r1MLKEM1024": {},
		// Classical ECDHE
		"X25519":     {},
		"X448":       {},
		"P-256":      {},
		"prime256v1": {},
		"secp256r1":  {},
		"P-384":      {},
		"secp384r1":  {},
		"P-521":      {},
		"secp521r1":  {},
		"P-224":      {},
		"secp224r1":  {},
		// FFDHE
		"ffdhe2048": {},
		"ffdhe3072": {},
		"ffdhe4096": {},
		"ffdhe6144": {},
		"ffdhe8192": {},
	}

	validTLS13Ciphersuites = map[string]struct{}{
		"TLS_AES_256_GCM_SHA384":       {},
		"TLS_AES_128_GCM_SHA256":       {},
		"TLS_CHACHA20_POLY1305_SHA256": {},
		"TLS_AES_128_CCM_SHA256":       {},
		"TLS_AES_128_CCM_8_SHA256":     {},
	}

	validOpenSSLProtocols = map[string]struct{}{
		"None":    {},
		"TLSv1":   {},
		"TLSv1.1": {},
		"TLSv1.2": {},
		"TLSv1.3": {},
	}

	validSignatureAlgorithms = map[string]struct{}{
		"ECDSA+SHA256":           {},
		"ECDSA+SHA384":           {},
		"ECDSA+SHA512":           {},
		"RSA-PSS+SHA256":         {},
		"RSA-PSS+SHA384":         {},
		"RSA-PSS+SHA512":         {},
		"RSA+SHA256":             {},
		"RSA+SHA384":             {},
		"RSA+SHA512":             {},
		"ecdsa_secp256r1_sha256": {},
		"ecdsa_secp384r1_sha384": {},
		"ecdsa_secp521r1_sha512": {},
		"rsa_pss_rsae_sha256":    {},
		"rsa_pss_rsae_sha384":    {},
		"rsa_pss_rsae_sha512":    {},
		"rsa_pss_pss_sha256":     {},
		"rsa_pss_pss_sha384":     {},
		"rsa_pss_pss_sha512":     {},
		"rsa_pkcs1_sha256":       {},
		"rsa_pkcs1_sha384":       {},
		"rsa_pkcs1_sha512":       {},
	}
)

// ValidateSSLECDHCurve validates a value for NGINX's ssl_ecdh_curve directive:
// either standalone "auto" or an OpenSSL 3.5 TLS group list (case-sensitive).
func ValidateSSLECDHCurve(value string) error {
	if value == "" {
		return fmt.Errorf("must not be empty")
	}
	if value == "auto" {
		return nil
	}
	return validateTLSGroupList(value)
}

// validateTLSGroupList validates an OpenSSL 3.5 SSL_CTX_set1_curves_list(3)
// group specification: '/'-separated preference tuples of ':'-separated group
// entries, each with optional '?' and '*' prefixes (at most one of each per
// entry, at most four '*'-prefixed entries in the entire list).
func validateTLSGroupList(value string) error {
	if value == "" {
		return fmt.Errorf("must not be empty")
	}

	keyShares := 0
	for _, tuple := range strings.Split(value, "/") {
		if tuple == "" {
			return fmt.Errorf("empty group tuple in %q", value)
		}
		for _, entry := range strings.Split(tuple, ":") {
			if entry == "" {
				return fmt.Errorf("empty group entry in %q", value)
			}

			hasOptional := false
			hasKeyShare := false
			group := entry
			for len(group) > 0 {
				switch group[0] {
				case '?':
					if hasOptional {
						return fmt.Errorf("duplicate '?' prefix in TLS group %q", entry)
					}
					hasOptional = true
					group = group[1:]
				case '*':
					if hasKeyShare {
						return fmt.Errorf("duplicate '*' prefix in TLS group %q", entry)
					}
					hasKeyShare = true
					keyShares++
					if keyShares > maxTLSKeyShares {
						return fmt.Errorf("at most %d '*'-prefixed TLS key shares are allowed", maxTLSKeyShares)
					}
					group = group[1:]
				default:
					goto checkGroup
				}
			}
		checkGroup:
			if _, ok := validTLSGroups[group]; !ok {
				return fmt.Errorf("unsupported TLS group %q", entry)
			}
		}
	}

	return nil
}

// ParseSSLConfCommands parses and validates newline-separated OpenSSL
// SSL_CONF_cmd entries for the ssl-conf-command ConfigMap key (all-or-nothing).
func ParseSSLConfCommands(raw string) ([]SSLConfCommand, error) {
	return parseSSLConfCommands(raw, false)
}

// ParseProxySSLConfCommands parses and validates newline-separated OpenSSL
// SSL_CONF_cmd entries for the proxy-ssl-conf-command ConfigMap key
// (all-or-nothing; disallows server-only commands such as ClientSignatureAlgorithms).
func ParseProxySSLConfCommands(raw string) ([]SSLConfCommand, error) {
	return parseSSLConfCommands(raw, true)
}

func parseSSLConfCommands(raw string, isProxy bool) ([]SSLConfCommand, error) {
	if strings.ContainsRune(raw, '\r') {
		return nil, fmt.Errorf("must not contain carriage returns")
	}

	var cmds []SSLConfCommand
	for idx, rawLine := range strings.Split(raw, "\n") {
		line := trimASCIISpace(rawLine)
		if line == "" {
			continue
		}

		fields := splitASCIISpace(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: must be '<name> <value>' with no whitespace in value", idx+1)
		}

		name, val := fields[0], fields[1]
		if err := validateSSLConfCommand(name, val, isProxy); err != nil {
			return nil, fmt.Errorf("line %d: %w", idx+1, err)
		}
		cmds = append(cmds, SSLConfCommand{Name: name, Value: val})
	}

	if len(cmds) == 0 {
		return nil, fmt.Errorf("must contain at least one OpenSSL command")
	}

	return cmds, nil
}

// validateSSLConfCommand validates a single case-sensitive OpenSSL 3.5
// SSL_CONF_cmd (ssl/ssl_conf.c) name/value pair against the allowed v1 subset.
func validateSSLConfCommand(name, value string, isProxy bool) error {
	switch name {
	case "Ciphersuites":
		return validateColonAllowlist(value, validTLS13Ciphersuites, "TLS 1.3 ciphersuite")
	case "Groups", "Curves":
		if !isProxy {
			return fmt.Errorf("command %q is not supported for ssl-conf-command", name)
		}
		return validateTLSGroupList(value)
	case "MinProtocol", "MaxProtocol":
		if !isProxy {
			return fmt.Errorf("command %q is not supported for ssl-conf-command", name)
		}
		if _, ok := validOpenSSLProtocols[value]; !ok {
			return fmt.Errorf("unsupported %s value %q", name, value)
		}
		return nil
	case "SignatureAlgorithms":
		return validateColonAllowlist(value, validSignatureAlgorithms, "signature algorithm")
	case "ClientSignatureAlgorithms":
		if isProxy {
			return fmt.Errorf("command %q is not supported for proxy-ssl-conf-command", name)
		}
		return validateColonAllowlist(value, validSignatureAlgorithms, "signature algorithm")
	default:
		return fmt.Errorf("unsupported SSL_CONF_cmd %q", name)
	}
}

func validateColonAllowlist(value string, allowlist map[string]struct{}, kind string) error {
	if value == "" {
		return fmt.Errorf("must not be empty")
	}
	for _, token := range strings.Split(value, ":") {
		if token == "" {
			return fmt.Errorf("empty %s entry in %q", kind, value)
		}
		if _, ok := allowlist[token]; !ok {
			return fmt.Errorf("unsupported %s %q", kind, token)
		}
	}
	return nil
}

// trimASCIISpace trims only ASCII spaces and horizontal tabs. Non-ASCII spaces
// such as U+00A0 are deliberately not trimmed so they fail allowlist validation.
func trimASCIISpace(s string) string {
	return strings.Trim(s, " \t")
}

// splitASCIISpace splits s on runs of ASCII spaces and horizontal tabs.
func splitASCIISpace(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t'
	})
}
