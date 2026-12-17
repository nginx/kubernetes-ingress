package validation

import (
	"errors"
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

	// fipsUnsupportedTLSGroups are allowed groups that the OpenSSL 3.5.9 FIPS
	// provider in the NIC FIPS images does not support. On those images NGINX
	// fails to load a group list that names one of them without the '?' prefix.
	fipsUnsupportedTLSGroups = map[string]struct{}{
		"X25519": {},
		"X448":   {},
	}

	// tls12OnlyTLSGroups are allowed groups that TLS 1.3 does not define
	// (RFC 8446, section 4.2.7). NIC enables TLS 1.3 by default, so with only
	// these groups every TLS 1.3 client fails and HTTPS upstreams return 502.
	tls12OnlyTLSGroups = map[string]struct{}{
		"P-224":     {},
		"secp224r1": {},
	}

	validTLS13Ciphersuites = map[string]struct{}{
		"TLS_AES_256_GCM_SHA384":       {},
		"TLS_AES_128_GCM_SHA256":       {},
		"TLS_CHACHA20_POLY1305_SHA256": {},
		"TLS_AES_128_CCM_SHA256":       {},
		"TLS_AES_128_CCM_8_SHA256":     {},
	}

	// limitedTLS13Ciphersuites are allowed suites that do not work on every NIC
	// image: the FIPS provider has no ChaCha20-Poly1305, and OpenSSL disables
	// CCM_8 at its default security level.
	limitedTLS13Ciphersuites = map[string]struct{}{
		"TLS_CHACHA20_POLY1305_SHA256": {},
		"TLS_AES_128_CCM_8_SHA256":     {},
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

	// pkcs1SignatureAlgorithms are the allowed RSA PKCS#1 v1.5 algorithms. TLS 1.3
	// does not allow them in handshake signatures (RFC 8446, section 4.2.3).
	pkcs1SignatureAlgorithms = map[string]struct{}{
		"RSA+SHA256":       {},
		"RSA+SHA384":       {},
		"RSA+SHA512":       {},
		"rsa_pkcs1_sha256": {},
		"rsa_pkcs1_sha384": {},
		"rsa_pkcs1_sha512": {},
	}

	errLimitedCiphersuites = errors.New("must include a TLS 1.3 ciphersuite other than TLS_CHACHA20_POLY1305_SHA256 " +
		"and TLS_AES_128_CCM_8_SHA256: FIPS images do not support ChaCha20-Poly1305, and OpenSSL disables CCM_8 by default")
	errPKCS1SignatureAlgorithms = errors.New("must include an ECDSA or RSA-PSS signature algorithm " +
		"because TLS 1.3 handshakes cannot use RSA PKCS#1 (RSA+SHA* and rsa_pkcs1_*)")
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
//
// So that one value works on every NIC image, X25519 and X448 need the '?'
// prefix, which makes OpenSSL skip a group that no loaded provider supports,
// and the list must name a group that every image can use in TLS 1.3. On the
// FIPS images NGINX fails to load the list without the prefix. Without such a
// group the list loads, but on the FIPS images every handshake fails when only
// X25519 and X448 are left, and on every image TLS 1.3 clients and HTTPS
// upstreams fail when only P-224 is left.
func validateTLSGroupList(value string) error {
	if value == "" {
		return fmt.Errorf("must not be empty")
	}

	keyShares := 0
	hasTLS13Group := false
	for _, tuple := range strings.Split(value, "/") {
		if tuple == "" {
			return fmt.Errorf("empty group tuple in %q", value)
		}
		for _, entry := range strings.Split(tuple, ":") {
			if entry == "" {
				return fmt.Errorf("empty group entry in %q", value)
			}
			group, keyShare, err := validateTLSGroupEntry(entry)
			if err != nil {
				return err
			}
			if keyShare {
				keyShares++
			}
			if isTLS13GroupOnEveryImage(group) {
				hasTLS13Group = true
			}
		}
	}

	if keyShares > maxTLSKeyShares {
		return fmt.Errorf("at most %d '*'-prefixed TLS key shares are allowed", maxTLSKeyShares)
	}
	if !hasTLS13Group {
		return fmt.Errorf("must include a TLS group other than X25519, X448, P-224 and secp224r1: " +
			"FIPS images do not support X25519 or X448, and TLS 1.3 does not define P-224")
	}
	return nil
}

// isTLS13GroupOnEveryImage reports whether every NIC image can use group in TLS 1.3.
func isTLS13GroupOnEveryImage(group string) bool {
	_, fipsUnsupported := fipsUnsupportedTLSGroups[group]
	_, tls12Only := tls12OnlyTLSGroups[group]
	return !fipsUnsupported && !tls12Only
}

// validateTLSGroupEntry validates one group list entry and returns the group
// name without its prefixes and whether the entry has the '*' prefix.
func validateTLSGroupEntry(entry string) (string, bool, error) {
	group := strings.TrimLeft(entry, "?*")
	prefixes := entry[:len(entry)-len(group)]
	if strings.Count(prefixes, "?") > 1 || strings.Count(prefixes, "*") > 1 {
		return "", false, fmt.Errorf("duplicate '?' or '*' prefix in TLS group %q", entry)
	}
	if _, ok := validTLSGroups[group]; !ok {
		return "", false, fmt.Errorf("unsupported TLS group %q", entry)
	}
	if _, ok := fipsUnsupportedTLSGroups[group]; ok && !strings.Contains(prefixes, "?") {
		return "", false, fmt.Errorf("TLS group %q needs the '?' prefix (?%s) because FIPS images do not support it", entry, entry)
	}
	return group, strings.Contains(prefixes, "*"), nil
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
// MinProtocol and MaxProtocol are not in the subset: NGINX applies
// (proxy_)ssl_conf_command after (proxy_)ssl_protocols, so they would override
// the ssl-protocols key and the protocols of EgressMTLS policies.
func validateSSLConfCommand(name, value string, isProxy bool) error {
	switch name {
	case "Ciphersuites":
		return validateColonAllowlist(value, validTLS13Ciphersuites, limitedTLS13Ciphersuites, "TLS 1.3 ciphersuite", errLimitedCiphersuites)
	case "Groups", "Curves":
		if !isProxy {
			return fmt.Errorf("command %q is not supported for ssl-conf-command", name)
		}
		return validateTLSGroupList(value)
	case "SignatureAlgorithms":
		return validateColonAllowlist(value, validSignatureAlgorithms, pkcs1SignatureAlgorithms, "signature algorithm", errPKCS1SignatureAlgorithms)
	case "ClientSignatureAlgorithms":
		if isProxy {
			return fmt.Errorf("command %q is not supported for proxy-ssl-conf-command", name)
		}
		return validateColonAllowlist(value, validSignatureAlgorithms, pkcs1SignatureAlgorithms, "signature algorithm", errPKCS1SignatureAlgorithms)
	default:
		return fmt.Errorf("unsupported SSL_CONF_cmd %q", name)
	}
}

// validateColonAllowlist checks every colon-separated token against allowlist
// and returns errLimited unless one token is outside limited, so that the list
// works on every NIC image.
func validateColonAllowlist(value string, allowlist, limited map[string]struct{}, kind string, errLimited error) error {
	if value == "" {
		return fmt.Errorf("must not be empty")
	}
	hasUnlimited := false
	for _, token := range strings.Split(value, ":") {
		if token == "" {
			return fmt.Errorf("empty %s entry in %q", kind, value)
		}
		if _, ok := allowlist[token]; !ok {
			return fmt.Errorf("unsupported %s %q", kind, token)
		}
		if _, ok := limited[token]; !ok {
			hasUnlimited = true
		}
	}
	if !hasUnlimited {
		return errLimited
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
