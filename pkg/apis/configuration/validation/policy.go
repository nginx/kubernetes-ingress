package validation

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	validation2 "github.com/nginx/kubernetes-ingress/internal/validation"
	v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// PolicyValidationConfig holds configuration flags needed for policy validation.
type PolicyValidationConfig struct {
	IsPlus           bool
	EnableOIDC       bool
	EnableAppProtect bool
	EnableSnippets   bool
	// PageSize is the memory page size in bytes. Zero means os.Getpagesize().
	PageSize int
}

// ValidatePolicy validates a Policy.
func ValidatePolicy(policy *v1.Policy, cfg PolicyValidationConfig) error {
	allErrs := validatePolicySpec(&policy.Spec, field.NewPath("spec"), cfg)
	return allErrs.ToAggregate()
}

// policyFieldValidator describes how to validate a single policy field.
type policyFieldValidator struct {
	// name is the JSON field name used in field paths and error messages.
	name string
	// isSet reports whether the policy field is present in the spec.
	isSet func(*v1.PolicySpec) bool
	// validate runs field-specific validation and returns any errors.
	validate func(*v1.PolicySpec, *field.Path, PolicyValidationConfig) field.ErrorList
	// gateCheck optionally enforces feature-gate prerequisites (e.g. Plus-only).
	// It returns errors and a bool indicating whether validation should stop early.
	gateCheck func(*field.Path, PolicyValidationConfig) (errs field.ErrorList, earlyReturn bool)
}

// policyFields returns the ordered list of policy field validators.
// Each entry maps a PolicySpec field to its validation logic and any
// feature-gate prerequisites. The order matches the original validation
// sequence for consistency.
func policyFields() []policyFieldValidator {
	return []policyFieldValidator{
		{
			name:  "accessControl",
			isSet: func(s *v1.PolicySpec) bool { return s.AccessControl != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateAccessControl(s.AccessControl, p.Child("accessControl"))
			},
		},
		{
			name:  "rateLimit",
			isSet: func(s *v1.PolicySpec) bool { return s.RateLimit != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, cfg PolicyValidationConfig) field.ErrorList {
				return validateRateLimit(s.RateLimit, p.Child("rateLimit"), cfg.IsPlus)
			},
		},
		{
			name:  "connectionLimit",
			isSet: func(s *v1.PolicySpec) bool { return s.ConnectionLimit != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, cfg PolicyValidationConfig) field.ErrorList {
				return validateConnectionLimit(s.ConnectionLimit, p.Child("connectionLimit"), cfg.PageSize)
			},
		},
		{
			name:  "jwt",
			isSet: func(s *v1.PolicySpec) bool { return s.JWTAuth != nil },
			gateCheck: func(p *field.Path, cfg PolicyValidationConfig) (field.ErrorList, bool) {
				if !cfg.IsPlus {
					return field.ErrorList{field.Forbidden(p.Child("jwt"), "jwt secrets are only supported in NGINX Plus")}, true
				}
				return nil, false
			},
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateJWT(s.JWTAuth, p.Child("jwt"))
			},
		},
		{
			name:  "basicAuth",
			isSet: func(s *v1.PolicySpec) bool { return s.BasicAuth != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateBasic(s.BasicAuth, p.Child("basicAuth"))
			},
		},
		{
			name:  "ingressMTLS",
			isSet: func(s *v1.PolicySpec) bool { return s.IngressMTLS != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateIngressMTLS(s.IngressMTLS, p.Child("ingressMTLS"))
			},
		},
		{
			name:  "egressMTLS",
			isSet: func(s *v1.PolicySpec) bool { return s.EgressMTLS != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateEgressMTLS(s.EgressMTLS, p.Child("egressMTLS"))
			},
		},
		{
			name:  "externalAuth",
			isSet: func(s *v1.PolicySpec) bool { return s.ExternalAuth != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, cfg PolicyValidationConfig) field.ErrorList {
				return validateExternalAuth(s.ExternalAuth, p.Child("externalAuth"), cfg.EnableSnippets)
			},
		},
		{
			name:  "oidc",
			isSet: func(s *v1.PolicySpec) bool { return s.OIDC != nil },
			gateCheck: func(p *field.Path, cfg PolicyValidationConfig) (field.ErrorList, bool) {
				var errs field.ErrorList
				if !cfg.EnableOIDC {
					errs = append(errs, field.Forbidden(p.Child("oidc"),
						"OIDC must be enabled via cli argument -enable-oidc to use OIDC policy"))
				}
				if !cfg.IsPlus {
					errs = append(errs, field.Forbidden(p.Child("oidc"), "OIDC is only supported in NGINX Plus"))
					return errs, true
				}
				return errs, false
			},
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateOIDC(s.OIDC, p.Child("oidc"))
			},
		},
		{
			name:  "oidcNative",
			isSet: func(s *v1.PolicySpec) bool { return s.OIDCNative != nil },
			gateCheck: func(p *field.Path, cfg PolicyValidationConfig) (field.ErrorList, bool) {
				var errs field.ErrorList
				if !cfg.EnableOIDC {
					errs = append(errs, field.Forbidden(p.Child("oidcNative"),
						"OIDC must be enabled via cli argument -enable-oidc to use OIDCNative policy"))
				}
				if !cfg.IsPlus {
					errs = append(errs, field.Forbidden(p.Child("oidcNative"), "OIDCNative is only supported in NGINX Plus"))
					return errs, true
				}
				return errs, false
			},
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateOIDCNative(s.OIDCNative, p.Child("oidcNative"))
			},
		},
		{
			name:  "apiKey",
			isSet: func(s *v1.PolicySpec) bool { return s.APIKey != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateAPIKey(s.APIKey, p.Child("apiKey"))
			},
		},
		{
			name:  "waf",
			isSet: func(s *v1.PolicySpec) bool { return s.WAF != nil },
			gateCheck: func(p *field.Path, cfg PolicyValidationConfig) (field.ErrorList, bool) {
				var errs field.ErrorList
				if !cfg.IsPlus {
					errs = append(errs, field.Forbidden(p.Child("waf"), "WAF is only supported in NGINX Plus"))
				}
				if !cfg.EnableAppProtect {
					errs = append(errs, field.Forbidden(p.Child("waf"),
						"App Protect must be enabled via cli argument -enable-app-protect to use WAF policy"))
				}
				return errs, false
			},
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateWAF(s.WAF, p.Child("waf"))
			},
		},
		{
			name:  "cache",
			isSet: func(s *v1.PolicySpec) bool { return s.Cache != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, cfg PolicyValidationConfig) field.ErrorList {
				return validateCache(s.Cache, p.Child("cache"), cfg.IsPlus)
			},
		},
		{
			name:  "cors",
			isSet: func(s *v1.PolicySpec) bool { return s.CORS != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateCORS(s.CORS, p.Child("cors"))
			},
		},
		{
			name:  "hsts",
			isSet: func(s *v1.PolicySpec) bool { return s.HSTS != nil },
			validate: func(s *v1.PolicySpec, p *field.Path, _ PolicyValidationConfig) field.ErrorList {
				return validateHSTS(s.HSTS, p.Child("hsts"))
			},
		},
	}
}

func validatePolicySpec(spec *v1.PolicySpec, fieldPath *field.Path, cfg PolicyValidationConfig) field.ErrorList {
	var allErrs field.ErrorList
	fieldCount := 0

	for _, pf := range policyFields() {
		if !pf.isSet(spec) {
			continue
		}

		// Check feature-gate prerequisites before running validation.
		if pf.gateCheck != nil {
			gateErrs, earlyReturn := pf.gateCheck(fieldPath, cfg)
			allErrs = append(allErrs, gateErrs...)
			if earlyReturn {
				return allErrs
			}
		}

		allErrs = append(allErrs, pf.validate(spec, fieldPath, cfg)...)
		fieldCount++
	}

	if fieldCount != 1 {
		msg := "must specify exactly one of: `accessControl`, `rateLimit`, `connectionLimit`, `ingressMTLS`, `egressMTLS`, `basicAuth`, `apiKey`, `cache`, `cors`, `externalAuth`, `hsts`"
		if cfg.IsPlus {
			msg = fmt.Sprint(msg, ", `jwt`, `oidc`, `oidcNative`, `waf`")
		}
		allErrs = append(allErrs, field.Invalid(fieldPath, "", msg))
	}

	return allErrs
}

func validateAccessControl(accessControl *v1.AccessControl, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	fieldCount := 0

	if accessControl.Allow != nil {
		for i, ipOrCIDR := range accessControl.Allow {
			allErrs = append(allErrs, validateIPorCIDR(ipOrCIDR, fieldPath.Child("allow").Index(i))...)
		}
		fieldCount++
	}

	if accessControl.Deny != nil {
		for i, ipOrCIDR := range accessControl.Deny {
			allErrs = append(allErrs, validateIPorCIDR(ipOrCIDR, fieldPath.Child("deny").Index(i))...)
		}
		fieldCount++
	}

	if fieldCount != 1 {
		allErrs = append(allErrs, field.Invalid(fieldPath, "", "must specify exactly one of: `allow` or `deny`"))
	}

	return allErrs
}

func validateRateLimit(rateLimit *v1.RateLimit, fieldPath *field.Path, isPlus bool) field.ErrorList {
	allErrs := validateRateLimitZoneSize(rateLimit.ZoneSize, fieldPath.Child("zoneSize"))
	allErrs = append(allErrs, validateRate(rateLimit.Rate, fieldPath.Child("rate"))...)
	allErrs = append(allErrs, validateRateLimitKey(rateLimit.Key, fieldPath.Child("key"), isPlus)...)

	if rateLimit.Delay != nil {
		allErrs = append(allErrs, validatePositiveInt(*rateLimit.Delay, fieldPath.Child("delay"))...)
	}

	if rateLimit.Burst != nil {
		allErrs = append(allErrs, validatePositiveInt(*rateLimit.Burst, fieldPath.Child("burst"))...)
	}

	if rateLimit.LogLevel != "" {
		allErrs = append(allErrs, validateRateLimitLogLevel(rateLimit.LogLevel, fieldPath.Child("logLevel"))...)
	}

	if rateLimit.RejectCode != nil {
		if *rateLimit.RejectCode < 400 || *rateLimit.RejectCode > 599 {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("rejectCode"), rateLimit.RejectCode,
				"must be within the range [400-599]"))
		}
	}

	if rateLimit.Condition != nil {
		conditionPath := fieldPath.Child("condition")
		if rateLimit.Condition.JWT == nil && rateLimit.Condition.Variables == nil {
			allErrs = append(allErrs, field.Required(conditionPath, "must specify either jwt or variable conditions"))
		}

		if rateLimit.Condition.JWT != nil && rateLimit.Condition.Variables != nil {
			allErrs = append(allErrs, field.Required(conditionPath, "only one condition, jwt or variables is allowed"))
		}

		if rateLimit.Condition.JWT != nil {
			allErrs = append(allErrs, validateRateLimitJWTCondition(rateLimit.Condition.JWT, conditionPath.Child("jwt"))...)
			if !isPlus {
				allErrs = append(allErrs, field.Forbidden(conditionPath.Child("jwt"), "is only supported in NGINX Plus"))
			}
		}

		if rateLimit.Condition.Variables != nil {
			if len(*rateLimit.Condition.Variables) == 0 {
				allErrs = append(allErrs, field.Required(conditionPath.Child("variables"), "must contain a variable condition"))
			}
			for i := range *rateLimit.Condition.Variables {
				allErrs = append(allErrs, validateRateLimitVariableCondition(&(*rateLimit.Condition.Variables)[i], conditionPath.Child("variables").Index(i), isPlus)...)
			}
		}
	}

	return allErrs
}

func validateRateLimitJWTCondition(condition *v1.JWTCondition, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	claimPath := fieldPath.Child("claim")
	if condition.Claim == "" {
		allErrs = append(allErrs, field.Required(claimPath, ""))
	} else {
		for _, segment := range strings.Split(condition.Claim, ".") {
			if err := validation2.ValidateDirectiveToken(segment); err != nil || strings.Contains(segment, "$") {
				allErrs = append(allErrs, field.Invalid(claimPath, condition.Claim, "must contain literal claim-name tokens separated by dots"))
				break
			}
		}
	}

	matchPath := fieldPath.Child("match")
	if condition.Match == "" {
		allErrs = append(allErrs, field.Required(matchPath, ""))
	} else if err := validation2.ValidateDirectiveToken(condition.Match); err != nil || strings.Contains(condition.Match, "$") {
		allErrs = append(allErrs, field.Invalid(matchPath, condition.Match, "must be a literal NGINX token"))
	}

	return allErrs
}

func validateRateLimitVariableCondition(condition *v1.VariableCondition, fieldPath *field.Path, isPlus bool) field.ErrorList {
	allErrs := field.ErrorList{}
	namePath := fieldPath.Child("name")
	if err := validation2.ValidateDirectiveToken(condition.Name); err != nil || !strings.HasPrefix(condition.Name, "$") {
		allErrs = append(allErrs, field.Invalid(namePath, condition.Name, "must be a single NGINX variable"))
	} else {
		name := strings.TrimPrefix(condition.Name, "$")
		isSpecial := false
		for _, prefix := range rateLimitKeySpecialVariables {
			if strings.HasPrefix(name, prefix) {
				isSpecial = true
				break
			}
		}
		if isSpecial {
			allErrs = append(allErrs, validateSpecialVariable(name, namePath, isPlus)...)
		} else {
			allErrs = append(allErrs, validateVariable(name, rateLimitKeyVariables, namePath)...)
		}
	}

	matchPath := fieldPath.Child("match")
	if condition.Match == "" {
		allErrs = append(allErrs, field.Required(matchPath, ""))
	} else if err := ValidateEscapedString(condition.Match); err != nil {
		allErrs = append(allErrs, field.Invalid(matchPath, condition.Match, err.Error()))
	} else if strings.ContainsAny(condition.Match, "\r\n") {
		allErrs = append(allErrs, field.Invalid(matchPath, condition.Match, "must not contain line breaks"))
	}

	return allErrs
}

// validateJWT validates JWT Policy according the rules specified in documentation
// for using [jwt] local k8s secrets and using [jwks] from remote location.
//
// [jwt]: https://docs.nginx.com/nginx-ingress-controller/configuration/policy-resource/#jwt-using-local-kubernetes-secret
// [jwks]: https://docs.nginx.com/nginx-ingress-controller/configuration/policy-resource/#jwt-using-jwks-from-remote-location
func validateJWT(jwt *v1.JWTAuth, fieldPath *field.Path) field.ErrorList {
	allErrs := validateJWTAuthentication(jwt, fieldPath)
	if jwt.Authorization != nil {
		allErrs = append(allErrs, validateJWTAuthorization(jwt.Authorization, fieldPath.Child("authorization"))...)
	}
	return allErrs
}

// validateJWTAuthentication validates the fields that configure how a JWT is authenticated.
func validateJWTAuthentication(jwt *v1.JWTAuth, fieldPath *field.Path) field.ErrorList {
	// Realm is always required.
	if jwt.Realm == "" {
		return field.ErrorList{field.Required(fieldPath.Child("realm"), "realm field must be present")}
	}
	allErrs := validateRealm(jwt.Realm, fieldPath.Child("realm"))

	// Use either JWT Secret or JWKS URI, they are mutually exclusive.
	if jwt.Secret == "" && jwt.JwksURI == "" {
		return append(allErrs, field.Required(fieldPath.Child("secret"), "either Secret or JwksURI must be present"))
	}
	if jwt.Secret != "" && jwt.JwksURI != "" {
		return append(allErrs, field.Forbidden(fieldPath.Child("secret"), "only either of Secret or JwksURI can be used"))
	}

	if jwt.Leeway != "" {
		allErrs = append(allErrs, validateJWTLeeway(jwt.Leeway, fieldPath.Child("leeway"))...)
	}

	if jwt.Secret != "" {
		return append(allErrs, validateJWTLocalSecret(jwt, fieldPath)...)
	}
	return append(allErrs, validateJWTRemoteJWKS(jwt, fieldPath)...)
}

const (
	jwtLeewayMaxLength = 32
	// NGINX parses auth_jwt_leeway in milliseconds mode (ngx_parse_time with is_sec=0),
	// which accepts w, d, h, m, s, ms and rejects y (years) and M (months).
	jwtLeewayFmt = `^(\d{1,9}w)?(\d{1,9}d)?(\d{1,9}h)?(\d{1,9}m)?(\d{1,9}s?)?(\d{1,9}ms)?$`
)

var jwtLeewayRegexp = regexp.MustCompile(jwtLeewayFmt)

func validateJWTLeeway(leeway string, fieldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList
	if len(leeway) > jwtLeewayMaxLength {
		allErrs = append(allErrs, field.Invalid(fieldPath, leeway, fmt.Sprintf("must be at most %d characters", jwtLeewayMaxLength)))
	}
	if ContainsWhitespaceOrQuotes(leeway) {
		allErrs = append(allErrs, field.Invalid(fieldPath, leeway, "must not include whitespace, quotes, or dangerous characters"))
	}
	if !jwtLeewayRegexp.MatchString(leeway) {
		allErrs = append(allErrs, field.Invalid(fieldPath, leeway, "must be a valid NGINX milliseconds-mode time duration (supported units: w, d, h, m, s, ms)"))
	}
	return allErrs
}

// validateJWTLocalSecret validates the fields of a JWT policy that verifies tokens with a local Kubernetes secret.
func validateJWTLocalSecret(jwt *v1.JWTAuth, fieldPath *field.Path) field.ErrorList {
	allErrs := validateSecretName(jwt.Secret, fieldPath.Child("secret"))
	// jwt.Token is not required field. Verify it when provided.
	if jwt.Token != "" {
		allErrs = append(allErrs, validateJWTToken(jwt.Token, fieldPath.Child("token"))...)
	}

	// keyCache must not be present when using Secret
	if jwt.KeyCache != "" {
		allErrs = append(allErrs, field.Forbidden(fieldPath.Child("keyCache"), "key cache must not be used when using Secret"))
	}

	if jwt.RefreshOnMiss {
		allErrs = append(allErrs, field.Forbidden(fieldPath.Child("refreshOnMiss"), "refreshOnMiss must not be used when using Secret"))
	}

	// If JwksURI is not set, then none of the SNI fields should be set.
	if jwt.SNIEnabled {
		return append(allErrs, field.Forbidden(fieldPath.Child("sniEnabled"), "sniEnabled can only be set when JwksURI is set"))
	}

	if jwt.SNIName != "" {
		return append(allErrs, field.Forbidden(fieldPath.Child("sniName"), "sniName can only be set when JwksURI is set"))
	}

	return allErrs
}

// validateJWTRemoteJWKS validates the fields of a JWT policy that fetches keys from a remote JWKS URI.
func validateJWTRemoteJWKS(jwt *v1.JWTAuth, fieldPath *field.Path) field.ErrorList {
	allErrs := validateJWKsURI(jwt.JwksURI, fieldPath.Child("jwksURI"))
	keyCacheErrs := validateTime(jwt.KeyCache, fieldPath.Child("keyCache"))
	allErrs = append(allErrs, keyCacheErrs...)
	// jwt.Token is not required field. Verify it if it's provided.
	if jwt.Token != "" {
		allErrs = append(allErrs, validateJWTToken(jwt.Token, fieldPath.Child("token"))...)
	}
	// keyCache must be present when using JWKS
	if jwt.KeyCache == "" {
		allErrs = append(allErrs, field.Required(fieldPath.Child("keyCache"), "key cache must be set, example value: 1h"))
	}
	if jwt.RefreshOnMiss && (jwt.KeyCache == "" || (len(keyCacheErrs) == 0 && isZeroTime(jwt.KeyCache))) {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("refreshOnMiss"), jwt.RefreshOnMiss, "refreshOnMiss requires a non-zero keyCache"))
	}

	allErrs = append(allErrs, validateJWTSNI(jwt, fieldPath)...)

	if jwt.TrustedCertSecret != "" {
		allErrs = append(allErrs, validateSecretName(jwt.TrustedCertSecret, fieldPath.Child("trustedCertSecret"))...)
		// If trustedCertSecret is set but sslVerify is false, warn user
		if !jwt.SSLVerify {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("sslVerify"), jwt.SSLVerify, "sslVerify should be enabled when trustedCertSecret is specified"))
		}
	}
	return allErrs
}

// validateJWTSNI validates the SNI fields of a JWT policy that uses a remote JWKS URI.
func validateJWTSNI(jwt *v1.JWTAuth, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	// if SNI server name is provided, but SNI is not enabled, return an error
	if jwt.SNIName != "" && !jwt.SNIEnabled {
		allErrs = append(allErrs, field.Forbidden(fieldPath.Child("sniServerName"), "sniServerName can only be set when sniEnabled is true"))
	}

	// if SNI is enabled and SNI server name is provided, make sure it's a valid URI
	if jwt.SNIEnabled && jwt.SNIName != "" {
		err := validation2.ValidateURI(jwt.SNIName,
			validation2.WithAllowedSchemes("https"),
			validation2.WithUserAllowed(false),
			validation2.WithDefaultScheme("https"))
		if err != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("sniServerName"), jwt.SNIName, "sniServerName is not a valid URI"))
		}
	}
	return allErrs
}

func validateBasic(basic *v1.BasicAuth, fieldPath *field.Path) field.ErrorList {
	if basic.Secret == "" {
		return field.ErrorList{field.Required(fieldPath.Child("secret"), "")}
	}

	allErrs := field.ErrorList{}
	if basic.Realm != "" {
		allErrs = append(allErrs, validateRealm(basic.Realm, fieldPath.Child("realm"))...)
	}
	return append(allErrs, validateSecretName(basic.Secret, fieldPath.Child("secret"))...)
}

func validateIngressMTLS(ingressMTLS *v1.IngressMTLS, fieldPath *field.Path) field.ErrorList {
	if ingressMTLS.ClientCertSecret == "" {
		return field.ErrorList{field.Required(fieldPath.Child("clientCertSecret"), "")}
	}
	allErrs := validateSecretName(ingressMTLS.ClientCertSecret, fieldPath.Child("clientCertSecret"))
	allErrs = append(allErrs, validateIngressMTLSVerifyClient(ingressMTLS.VerifyClient, fieldPath.Child("verifyClient"))...)
	allErrs = append(allErrs, validateCRLFileName(ingressMTLS.CrlFileName, fieldPath.Child("crlFileName"))...)
	if ingressMTLS.VerifyDepth != nil {
		allErrs = append(allErrs, validatePositiveIntOrZero(*ingressMTLS.VerifyDepth, fieldPath.Child("verifyDepth"))...)
	}
	return allErrs
}

func validateEgressMTLS(egressMTLS *v1.EgressMTLS, fieldPath *field.Path) field.ErrorList {
	allErrs := validateSecretName(egressMTLS.TLSSecret, fieldPath.Child("tlsSecret"))

	if egressMTLS.VerifyServer && egressMTLS.TrustedCertSecret == "" {
		return append(allErrs, field.Required(fieldPath.Child("trustedCertSecret"), "must be set when verifyServer is 'true'"))
	}
	allErrs = append(allErrs, validateSecretName(egressMTLS.TrustedCertSecret, fieldPath.Child("trustedCertSecret"))...)

	if egressMTLS.VerifyDepth != nil {
		allErrs = append(allErrs, validatePositiveIntOrZero(*egressMTLS.VerifyDepth, fieldPath.Child("verifyDepth"))...)
	}
	if egressMTLS.Ciphers != "" && !validation2.SSLCiphersRegex.MatchString(egressMTLS.Ciphers) {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("ciphers"), egressMTLS.Ciphers, "contains invalid characters"))
	}
	if egressMTLS.Protocols != "" {
		if err := validation2.ValidateTLSProtocols(egressMTLS.Protocols); err != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("protocols"), egressMTLS.Protocols, err.Error()))
		}
	}
	return append(allErrs, validateSSLName(egressMTLS.SSLName, fieldPath.Child("sslName"))...)
}

func validateOIDC(oidc *v1.OIDC, fieldPath *field.Path) field.ErrorList {
	if oidc.AuthEndpoint == "" {
		return field.ErrorList{field.Required(fieldPath.Child("authEndpoint"), "")}
	}
	if oidc.TokenEndpoint == "" {
		return field.ErrorList{field.Required(fieldPath.Child("tokenEndpoint"), "")}
	}
	if oidc.JWKSURI == "" {
		return field.ErrorList{field.Required(fieldPath.Child("jwksURI"), "")}
	}
	if oidc.ClientID == "" {
		return field.ErrorList{field.Required(fieldPath.Child("clientID"), "")}
	}
	if oidc.EndSessionEndpoint == "" && oidc.PostLogoutRedirectURI != "" {
		msg := "postLogoutRedirectURI can only be set when endSessionEndpoint is set"
		return field.ErrorList{field.Forbidden(fieldPath.Child("postLogoutRedirectURI"), msg)}
	}

	allErrs := field.ErrorList{}

	allErrs = append(allErrs, validatePKCE(oidc.PKCEEnable, oidc.ClientSecret, fieldPath.Child("clientSecret"))...)

	if oidc.Scope != "" {
		allErrs = append(allErrs, validateOIDCScope(oidc.Scope, fieldPath.Child("scope"))...)
	}
	if oidc.RedirectURI != "" {
		allErrs = append(allErrs, validatePath(oidc.RedirectURI, fieldPath.Child("redirectURI"))...)
	}
	if oidc.EndSessionEndpoint != "" {
		allErrs = append(allErrs, validateURL(oidc.EndSessionEndpoint, fieldPath.Child("endSessionEndpoint"))...)
	}
	if oidc.PostLogoutRedirectURI != "" {
		allErrs = append(allErrs, validatePath(oidc.PostLogoutRedirectURI, fieldPath.Child("postLogoutRedirectURI"))...)
	}
	if oidc.ZoneSyncLeeway != nil {
		allErrs = append(allErrs, validatePositiveIntOrZero(*oidc.ZoneSyncLeeway, fieldPath.Child("zoneSyncLeeway"))...)
	}
	if oidc.AuthExtraArgs != nil {
		allErrs = append(allErrs, validateQueryString(strings.Join(oidc.AuthExtraArgs, "&"), fieldPath.Child("authExtraArgs"))...)
	}

	if oidc.TrustedCertSecret != "" {
		allErrs = append(allErrs, validateSecretName(oidc.TrustedCertSecret, fieldPath.Child("trustedCertSecret"))...)
	}
	allErrs = append(allErrs, validateURL(oidc.AuthEndpoint, fieldPath.Child("authEndpoint"))...)
	allErrs = append(allErrs, validateURL(oidc.TokenEndpoint, fieldPath.Child("tokenEndpoint"))...)
	allErrs = append(allErrs, validateURL(oidc.JWKSURI, fieldPath.Child("jwksURI"))...)
	allErrs = append(allErrs, validateSecretName(oidc.ClientSecret, fieldPath.Child("clientSecret"))...)
	return append(allErrs, validateClientID(oidc.ClientID, fieldPath.Child("clientID"))...)
}

func validateOIDCNative(oidcNative *v1.OIDCNative, fieldPath *field.Path) field.ErrorList {
	// Each field gets the validator appropriate to its type — URL, path,
	// hostname, cookie name, query string, secret name. The kubebuilder
	// markers on OIDCNative complement these checks rather than replace
	// them; sessionTimeout, proxyBufferSize, sslVerifyDepth and the
	// pkce/clientSecret combination is checked below

	if oidcNative.Issuer == "" {
		return field.ErrorList{field.Required(fieldPath.Child("issuer"), "")}
	}
	if oidcNative.ClientID == "" {
		return field.ErrorList{field.Required(fieldPath.Child("clientID"), "")}
	}

	allErrs := field.ErrorList{}

	allErrs = append(allErrs, validateIssuerURL(oidcNative.Issuer, fieldPath.Child("issuer"))...)
	allErrs = append(allErrs, validateClientID(oidcNative.ClientID, fieldPath.Child("clientID"))...)
	if oidcNative.Scope != "" {
		allErrs = append(allErrs, validateOIDCNativeScope(oidcNative.Scope, fieldPath.Child("scope"))...)
	}
	allErrs = append(allErrs, validateOIDCNativeSecrets(oidcNative, fieldPath)...)

	if oidcNative.ConfigURL != "" {
		if ContainsWhitespaceOrQuotes(oidcNative.ConfigURL) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("configURL"), oidcNative.ConfigURL, "must not include whitespace, quotes, or dangerous characters"))
		}
		allErrs = append(allErrs, validateURL(oidcNative.ConfigURL, fieldPath.Child("configURL"))...)
	}

	allErrs = append(allErrs, validateOIDCNativeURIs(oidcNative, fieldPath)...)

	if oidcNative.CookieName != "" {
		for _, msg := range isCookieName(oidcNative.CookieName) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("cookieName"), oidcNative.CookieName, msg))
		}
	}

	if oidcNative.ExtraAuthArgs != "" {
		allErrs = append(allErrs, validateQueryString(oidcNative.ExtraAuthArgs, fieldPath.Child("extraAuthArgs"))...)
	}

	allErrs = append(allErrs, validateSSLName(oidcNative.SSLName, fieldPath.Child("sslName"))...)
	allErrs = append(allErrs, validateOIDCNativeLimits(oidcNative, fieldPath)...)

	if oidcNative.SessionTimeout != "" {
		allErrs = append(allErrs, validateTime(oidcNative.SessionTimeout, fieldPath.Child("sessionTimeout"))...)
		if len(oidcNative.SessionTimeout) > 10 {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("sessionTimeout"), oidcNative.SessionTimeout, "sessionTimeout value is too large"))
		}
	}
	if oidcNative.ProxyBufferSize != "" {
		allErrs = append(allErrs, validateSize(oidcNative.ProxyBufferSize, fieldPath.Child("proxyBufferSize"))...)
		if len(oidcNative.ProxyBufferSize) > 10 {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("proxyBufferSize"), oidcNative.ProxyBufferSize, "proxyBufferSize value is too large"))
		}
	}

	switch oidcNative.PKCE {
	case "on":
		allErrs = append(allErrs, validatePKCE(true, oidcNative.ClientSecret, fieldPath.Child("clientSecret"))...)
	case "off":
		allErrs = append(allErrs, validatePKCE(false, oidcNative.ClientSecret, fieldPath.Child("clientSecret"))...)
	}

	return allErrs
}

func validateOIDCNativeSecrets(oidcNative *v1.OIDCNative, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	if oidcNative.SSLVerify != nil && !*oidcNative.SSLVerify && oidcNative.TrustedCertSecret != "" {
		allErrs = append(allErrs, field.Forbidden(fieldPath.Child("trustedCertSecret"),
			"trustedCertSecret can be set only if sslVerify is true"))
	}
	if oidcNative.ClientSecret != "" {
		allErrs = append(allErrs, validateSecretName(oidcNative.ClientSecret, fieldPath.Child("clientSecret"))...)
	}
	if oidcNative.TrustedCertSecret != "" {
		allErrs = append(allErrs, validateSecretName(oidcNative.TrustedCertSecret, fieldPath.Child("trustedCertSecret"))...)
	}
	return allErrs
}

func validateOIDCNativeLimits(oidcNative *v1.OIDCNative, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	if oidcNative.SessionTimeout != "" {
		allErrs = append(allErrs, validateTime(oidcNative.SessionTimeout, fieldPath.Child("sessionTimeout"))...)
		if len(oidcNative.SessionTimeout) > 10 {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("sessionTimeout"), oidcNative.SessionTimeout, "sessionTimeout value is too large"))
		}
	}
	if oidcNative.ProxyBufferSize != "" {
		allErrs = append(allErrs, validateSize(oidcNative.ProxyBufferSize, fieldPath.Child("proxyBufferSize"))...)
		if len(oidcNative.ProxyBufferSize) > 10 {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("proxyBufferSize"), oidcNative.ProxyBufferSize, "proxyBufferSize value is too large"))
		}
	}
	return allErrs
}

func validateOIDCNativeURIs(oidcNative *v1.OIDCNative, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if oidcNative.RedirectURI != "" {
		if ContainsWhitespaceOrQuotes(oidcNative.RedirectURI) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("redirectURI"), oidcNative.RedirectURI, "must not include whitespace, quotes, or dangerous characters"))
		}
		allErrs = append(allErrs, validatePath(oidcNative.RedirectURI, fieldPath.Child("redirectURI"))...)
	}

	if oidcNative.LogoutURI != "" {
		if ContainsWhitespaceOrQuotes(oidcNative.LogoutURI) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("logoutURI"), oidcNative.LogoutURI, "must not include whitespace, quotes, or dangerous characters"))
		}
		allErrs = append(allErrs, validatePath(oidcNative.LogoutURI, fieldPath.Child("logoutURI"))...)
	}

	if oidcNative.PostLogoutRedirectURI != "" {
		if ContainsWhitespaceOrQuotes(oidcNative.PostLogoutRedirectURI) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("postLogoutRedirectURI"), oidcNative.PostLogoutRedirectURI, "must not include whitespace, quotes, or dangerous characters"))
		}
		allErrs = append(allErrs, validatePath(oidcNative.PostLogoutRedirectURI, fieldPath.Child("postLogoutRedirectURI"))...)
	}

	if oidcNative.FrontChannelLogoutURI != "" {
		if ContainsWhitespaceOrQuotes(oidcNative.FrontChannelLogoutURI) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("frontChannelLogoutURI"), oidcNative.FrontChannelLogoutURI, "must not include whitespace, quotes, or dangerous characters"))
		}
		allErrs = append(allErrs, validatePath(oidcNative.FrontChannelLogoutURI, fieldPath.Child("frontChannelLogoutURI"))...)
	}

	return allErrs
}

func validateOIDCNativeScope(scope string, fieldPath *field.Path) field.ErrorList {
	tokens := strings.FieldsFunc(scope, func(r rune) bool { return r == '+' || unicode.IsSpace(r) })
	hasOpenID := false
	for _, token := range tokens {
		if token == "openid" {
			hasOpenID = true
		}
		for _, r := range token {
			if !unicode.Is(validOIDCScopeRanges, r) {
				return field.ErrorList{field.Invalid(fieldPath, scope, fmt.Sprintf("not allowed character %q in scope %s", r, scope))}
			}
			if strings.ContainsRune(";{}$`#", r) {
				return field.ErrorList{field.Invalid(fieldPath, scope, fmt.Sprintf("character %q is not allowed in scope %s", r, scope))}
			}
		}
	}
	if !hasOpenID {
		return field.ErrorList{field.Required(fieldPath, "openid is required as a scope token")}
	}
	return nil
}

func validateAPIKey(apiKey *v1.APIKey, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if apiKey == nil {
		allErrs = append(allErrs, field.Required(fieldPath, "apiKey cannot be nil"))
		return allErrs
	}

	if apiKey.SuppliedIn == nil {
		allErrs = append(allErrs, field.Required(fieldPath.Child("suppliedIn"), "suppliedIn cannot be nil"))
		return allErrs
	}

	if apiKey.SuppliedIn.Query == nil && apiKey.SuppliedIn.Header == nil {
		msg := "at least one query or header name must be provided"
		allErrs = append(allErrs, field.Required(fieldPath.Child("suppliedIn"), msg))
	}

	if apiKey.SuppliedIn.Header != nil {
		for _, header := range apiKey.SuppliedIn.Header {
			for _, msg := range validation.IsHTTPHeaderName(header) {
				allErrs = append(allErrs, field.Invalid(fieldPath.Child("suppliedIn.header"), header, msg))
			}
		}
	}

	if apiKey.SuppliedIn.Query != nil {
		for i, query := range apiKey.SuppliedIn.Query {
			for _, msg := range isArgumentName(query) {
				allErrs = append(allErrs, field.Invalid(fieldPath.Child("suppliedIn").Child("query").Index(i), query, msg))
			}
		}
	}

	if apiKey.ClientSecret == "" {
		allErrs = append(allErrs, field.Required(fieldPath.Child("clientSecret"), "clientSecret cannot be empty"))
	} else {
		allErrs = append(allErrs, validateSecretName(apiKey.ClientSecret, fieldPath.Child("clientSecret"))...)
	}

	return allErrs
}

func validateWAF(waf *v1.WAF, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	// Three-way mutual exclusivity.
	setCount := 0
	if waf.ApPolicy != "" {
		setCount++
	}
	if waf.ApBundle != "" {
		setCount++
	}
	if waf.ApBundleSource != nil {
		setCount++
	}
	if setCount > 1 {
		msg := "apPolicy, apBundle, and apBundleSource are mutually exclusive"
		if waf.ApPolicy != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apPolicy"), waf.ApPolicy, msg))
		}
		if waf.ApBundle != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apBundle"), waf.ApBundle, msg))
		}
		if waf.ApBundleSource != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apBundleSource"), waf.ApBundleSource.URL, msg))
		}
	}

	if waf.ApPolicy != "" {
		for _, msg := range validation.IsQualifiedName(waf.ApPolicy) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apPolicy"), waf.ApPolicy, msg))
		}
	}

	if waf.ApBundle != "" {
		for _, msg := range validation.IsQualifiedName(waf.ApBundle) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apBundle"), waf.ApBundle, msg))
		}
	}

	if waf.ApBundleSource != nil {
		allErrs = append(allErrs, validateBundleSource(waf.ApBundleSource, fieldPath.Child("apBundleSource"))...)
	}

	bundleMode := waf.ApBundle != "" || waf.ApBundleSource != nil

	if waf.SecurityLog != nil {
		allErrs = append(allErrs, validateLogConf(waf.SecurityLog, fieldPath.Child("securityLog"), bundleMode)...)
	}

	if waf.SecurityLogs != nil {
		allErrs = append(allErrs, validateLogConfs(waf.SecurityLogs, fieldPath.Child("securityLogs"), bundleMode)...)
	}
	return allErrs
}

func validateLogConfs(logs []*v1.SecurityLog, fieldPath *field.Path, bundleMode bool) field.ErrorList {
	allErrs := field.ErrorList{}

	for i := range logs {
		allErrs = append(allErrs, validateLogConf(logs[i], fieldPath.Index(i), bundleMode)...)
	}

	return allErrs
}

const minBundlePollInterval = 1 * time.Minute

// validateBundleSource validates a BundleSource. CEL rules on the CRD handle structural
// constraints; this is a secondary layer for rules CEL cannot express (duration minimums).
func validateBundleSource(bs *v1.BundleSource, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	srcType := bs.Type
	if srcType == "" {
		srcType = v1.BundleSourceTypeHTTPS
	}

	if bs.URL == "" {
		allErrs = append(allErrs, field.Required(fieldPath.Child("url"), "url is required"))
		return allErrs
	}
	allErrs = append(allErrs, validateBundleSourceURL(bs.URL, fieldPath.Child("url"))...)

	typeErrs, earlyReturn := validateBundleSourceType(bs, srcType, fieldPath)
	allErrs = append(allErrs, typeErrs...)
	if earlyReturn {
		return allErrs
	}

	if bs.Secret != "" {
		allErrs = append(allErrs, validateSecretName(bs.Secret, fieldPath.Child("secret"))...)
	}
	if bs.TrustedCertSecret != "" {
		allErrs = append(allErrs, validateSecretName(bs.TrustedCertSecret, fieldPath.Child("trustedCertSecret"))...)
	}

	if bs.EnablePolling && bs.PollInterval != nil && bs.PollInterval.Duration < minBundlePollInterval {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("pollInterval"), bs.PollInterval,
			fmt.Sprintf("pollInterval must be at least %v when enablePolling is true", minBundlePollInterval)))
	}
	if bs.Timeout != nil && bs.Timeout.Duration <= 0 {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("timeout"), bs.Timeout, "timeout must be positive"))
	}

	return allErrs
}

// validateBundleSourceType validates type-specific field requirements for a BundleSource.
func validateBundleSourceType(bs *v1.BundleSource, srcType v1.BundleSourceType, fieldPath *field.Path) (field.ErrorList, bool) {
	allErrs := field.ErrorList{}

	switch srcType {
	case v1.BundleSourceTypeHTTPS:
		if bs.Name != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("name"), bs.Name, "name is only valid for NIM and N1C"))
		}
		if bs.Namespace != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("namespace"), bs.Namespace, "namespace is only valid for N1C"))
		}
	case v1.BundleSourceTypeNIM:
		if bs.Name == "" {
			allErrs = append(allErrs, field.Required(fieldPath.Child("name"), "name is required for NIM"))
		} else if ContainsDangerousChars(bs.Name) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("name"), bs.Name, "name contains dangerous characters"))
		}
		if bs.Namespace != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("namespace"), bs.Namespace, "namespace is only valid for N1C"))
		}
		if bs.VerifyChecksum {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("verifyChecksum"), bs.VerifyChecksum, "verifyChecksum is only supported for HTTPS type"))
		}
	case v1.BundleSourceTypeN1C:
		if bs.Name == "" {
			allErrs = append(allErrs, field.Required(fieldPath.Child("name"), "name is required for N1C"))
		} else if ContainsDangerousChars(bs.Name) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("name"), bs.Name, "name contains dangerous characters"))
		}
		if bs.Namespace == "" {
			allErrs = append(allErrs, field.Required(fieldPath.Child("namespace"), "namespace is required for N1C"))
		} else if ContainsDangerousChars(bs.Namespace) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("namespace"), bs.Namespace, "namespace contains dangerous characters"))
		}
		if bs.VerifyChecksum {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("verifyChecksum"), bs.VerifyChecksum, "verifyChecksum is only supported for HTTPS type"))
		}
	default:
		allErrs = append(allErrs, field.NotSupported(fieldPath.Child("type"), srcType,
			[]string{
				string(v1.BundleSourceTypeHTTPS), string(v1.BundleSourceTypeNIM),
				string(v1.BundleSourceTypeN1C),
			}))
		return allErrs, true
	}

	return allErrs, false
}

// validateBundleSourceURL checks that a URL is well-formed HTTPS with no dangerous characters.
func validateBundleSourceURL(rawURL string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	if ContainsDangerousChars(rawURL) {
		allErrs = append(allErrs, field.Invalid(fieldPath, rawURL, "url contains dangerous characters"))
		return allErrs
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(fieldPath, rawURL, fmt.Sprintf("invalid URL: %v", err)))
		return allErrs
	}
	if parsed.Scheme != "https" {
		allErrs = append(allErrs, field.Invalid(fieldPath, rawURL, "url must use https://"))
	}
	if parsed.Host == "" {
		allErrs = append(allErrs, field.Invalid(fieldPath, rawURL, "url must contain a host"))
	}
	return allErrs
}

// validateCache validates a cache policy
func validateCache(cache *v1.Cache, fieldPath *field.Path, isPlus bool) field.ErrorList {
	allErrs := field.ErrorList{}

	allErrs = append(allErrs, validateCacheAllowedCodes(cache, fieldPath)...)

	// Validate NGINX Plus features
	allErrs = append(allErrs, validateCachePlusFeatures(cache, fieldPath, isPlus)...)

	// Validate time fields
	if cache.Inactive != "" {
		allErrs = append(allErrs, validateTime(cache.Inactive, fieldPath.Child("inactive"))...)
	}

	// Validate size fields
	if cache.MaxSize != "" {
		allErrs = append(allErrs, validateOffset(cache.MaxSize, fieldPath.Child("maxSize"))...)
	}
	if cache.MinFree != "" {
		allErrs = append(allErrs, validateOffset(cache.MinFree, fieldPath.Child("minFree"))...)
	}
	if cache.CacheZoneSize != "" {
		allErrs = append(allErrs, validateSize(cache.CacheZoneSize, fieldPath.Child("cacheZoneSize"))...)
	}

	// cacheZoneName becomes both a proxy_cache_path keys_zone name and a path
	// segment under the cache root, so it has to be a bare identifier.
	allErrs = append(allErrs, validateCacheZoneName(cache.CacheZoneName, fieldPath.Child("cacheZoneName"))...)

	if cache.Levels != "" {
		allErrs = append(allErrs, validateCacheLevels(cache.Levels, fieldPath.Child("levels"))...)
	}
	if cache.Time != "" {
		allErrs = append(allErrs, validateTime(cache.Time, fieldPath.Child("time"))...)
	}
	allErrs = append(allErrs, validateCacheMethods(cache.AllowedMethods, fieldPath.Child("allowedMethods"))...)

	// Validate manager fields
	if cache.Manager != nil {
		managerPath := fieldPath.Child("manager")
		if cache.Manager.Files != nil && *cache.Manager.Files <= 0 {
			allErrs = append(allErrs, field.Invalid(managerPath.Child("files"), *cache.Manager.Files, "must be a positive integer"))
		}
		if cache.Manager.Sleep != "" {
			allErrs = append(allErrs, validateTime(cache.Manager.Sleep, managerPath.Child("sleep"))...)
		}
		if cache.Manager.Threshold != "" {
			allErrs = append(allErrs, validateTime(cache.Manager.Threshold, managerPath.Child("threshold"))...)
		}
	}

	// Validate cache min uses
	if cache.CacheMinUses != nil && *cache.CacheMinUses <= 0 {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("cacheMinUses"), *cache.CacheMinUses, "must be a positive integer"))
	}

	// Validate lock fields
	if cache.Lock != nil {
		lockPath := fieldPath.Child("lock")
		if cache.Lock.Timeout != "" {
			allErrs = append(allErrs, validateTime(cache.Lock.Timeout, lockPath.Child("timeout"))...)
		}
		if cache.Lock.Age != "" {
			allErrs = append(allErrs, validateTime(cache.Lock.Age, lockPath.Child("age"))...)
		}
	}

	// Validate cache key
	if cache.CacheKey != "" {
		if err := ValidateEscapedString(cache.CacheKey); err != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("cacheKey"), cache.CacheKey, err.Error()))
		}
		allErrs = append(allErrs, validateDirectiveValueWithVariables(cache.CacheKey, fieldPath.Child("cacheKey"))...)
		// Cache keys support both ${var} and $var NGINX syntax, so we skip variable braces validation
		// but still validate basic syntax rules like not ending with $
		if strings.HasSuffix(cache.CacheKey, "$") {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("cacheKey"), cache.CacheKey, "must not end with $"))
		}
	}

	// Validate conditions
	if cache.Conditions != nil {
		conditionsPath := fieldPath.Child("conditions")
		for i, condition := range cache.Conditions.NoCache {
			if condition != "" {
				if err := ValidateEscapedString(condition); err != nil {
					allErrs = append(allErrs, field.Invalid(conditionsPath.Child("noCache").Index(i), condition, err.Error()))
				}
				allErrs = append(allErrs, validateDirectiveValueWithVariables(condition, conditionsPath.Child("noCache").Index(i))...)
			}
		}
		for i, condition := range cache.Conditions.Bypass {
			if condition != "" {
				if err := ValidateEscapedString(condition); err != nil {
					allErrs = append(allErrs, field.Invalid(conditionsPath.Child("bypass").Index(i), condition, err.Error()))
				}
				allErrs = append(allErrs, validateDirectiveValueWithVariables(condition, conditionsPath.Child("bypass").Index(i))...)
			}
		}
	}

	// Validate use stale
	allErrs = append(allErrs, validateCacheUseStale(cache, fieldPath)...)

	return allErrs
}

// validateCacheAllowedCodes validates the allowedCodes field
// cacheZoneNameFmt matches a bare identifier. cacheZoneName is interpolated
// into a proxy_cache_path keys_zone name, a proxy_cache argument and a
// filesystem path under the cache root, so anything outside this set is either
// an injection or a path that does not mean what it appears to.
const cacheZoneNameFmt = `[a-zA-Z0-9_-]+`

var cacheZoneNameRegexp = regexp.MustCompile("^" + cacheZoneNameFmt + "$")

func validateCacheZoneName(name string, fieldPath *field.Path) field.ErrorList {
	if name == "" {
		// An unset zone name is filled in from the VirtualServer's own name.
		return field.ErrorList{}
	}
	if !cacheZoneNameRegexp.MatchString(name) {
		return field.ErrorList{field.Invalid(fieldPath, name, fmt.Sprintf("must consist of letters, digits, %q or %q, matching the regex %q", "-", "_", cacheZoneNameFmt))}
	}
	return field.ErrorList{}
}

// cacheLevelsFmt matches the levels argument of proxy_cache_path: one to three
// digits separated by colons, as documented for the directive.
const cacheLevelsFmt = `[12](:[12]){0,2}`

var cacheLevelsRegexp = regexp.MustCompile("^" + cacheLevelsFmt + "$")

func validateCacheLevels(levels string, fieldPath *field.Path) field.ErrorList {
	if !cacheLevelsRegexp.MatchString(levels) {
		return field.ErrorList{field.Invalid(fieldPath, levels, fmt.Sprintf("must be up to three colon-separated levels of 1 or 2, matching the regex %q", cacheLevelsFmt))}
	}
	return field.ErrorList{}
}

// validateCacheMethods validates the allowedMethods of a cache policy, which
// become the arguments of proxy_cache_methods. NGINX accepts only this set for
// that directive; GET and HEAD are always cached and need not be listed.
func validateCacheMethods(methods []string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	validMethods := map[string]bool{"GET": true, "HEAD": true, "POST": true}

	for i, method := range methods {
		if !validMethods[method] {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), method, "must be one of GET, HEAD or POST, the methods proxy_cache_methods accepts"))
		}
	}
	return allErrs
}

func validateCacheAllowedCodes(cache *v1.Cache, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if len(cache.AllowedCodes) == 0 {
		return allErrs // No validation needed for empty slice
	}

	// Check if it's the special case: single element "any"
	if len(cache.AllowedCodes) == 1 && cache.AllowedCodes[0].Type == intstr.String && cache.AllowedCodes[0].StrVal == "any" {
		return allErrs // Valid: single "any" string
	}

	// Check if it contains "any" mixed with other codes (invalid)
	hasAny := false
	for i, code := range cache.AllowedCodes {
		if code.Type == intstr.String && code.StrVal == "any" {
			hasAny = true
			if len(cache.AllowedCodes) > 1 {
				allErrs = append(allErrs, field.Invalid(fieldPath.Child("allowedCodes").Index(i), code.StrVal, "the string 'any' cannot be mixed with other codes"))
			}
		}
	}

	// If we have "any" mixed with others, we already reported the error above
	if hasAny {
		return allErrs
	}

	// Validate all elements are integers in the range 100-599
	for i, code := range cache.AllowedCodes {
		if code.Type == intstr.String { // String type
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("allowedCodes").Index(i), code.StrVal, "must be an integer HTTP status code (100-599) or the single string 'any'"))
		} else { // Integer type
			intVal := int(code.IntVal)
			if intVal < 100 || intVal > 599 {
				allErrs = append(allErrs, field.Invalid(fieldPath.Child("allowedCodes").Index(i), intVal, "HTTP status code must be between 100 and 599"))
			}
		}
	}

	return allErrs
}

// validateCachePlusFeatures validates NGINX Plus specific features, such as cache purge allow IPs
func validateCachePlusFeatures(cache *v1.Cache, fieldPath *field.Path, isPlus bool) field.ErrorList {
	allErrs := field.ErrorList{}

	// Validate cache purge allow IPs if provided
	if len(cache.CachePurgeAllow) > 0 {
		// Check if NGINX Plus is required for cache purge
		if !isPlus {
			allErrs = append(allErrs, field.Forbidden(fieldPath.Child("cachePurgeAllow"), "cache purge is only supported in NGINX Plus"))
		} else {
			// Validate IP addresses/CIDRs if NGINX Plus is available
			for i, ip := range cache.CachePurgeAllow {
				if net.ParseIP(ip) == nil {
					// Try parsing as CIDR
					if _, _, err := net.ParseCIDR(ip); err != nil {
						allErrs = append(allErrs, field.Invalid(fieldPath.Child("cachePurgeAllow").Index(i), ip, "must be a valid IP address or CIDR"))
					}
				}
			}
		}
	}

	return allErrs
}

// validateCacheUseStale validates the cacheUseStale field values
// The directive's parameters match the parameters of the proxy_next_upstream directive plus "updating"
func validateCacheUseStale(cache *v1.Cache, fieldPath *field.Path) field.ErrorList {
	if len(cache.CacheUseStale) == 0 {
		return nil
	}

	allErrs := field.ErrorList{}
	allParams := sets.Set[string]{}

	for _, para := range cache.CacheUseStale {
		// Check if parameter is valid (either from validNextUpstreamParams or "updating" which is specific to cache)
		if !validNextUpstreamParams[para] && para != "updating" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("cacheUseStale"), para, "not a valid parameter"))
		}
		if allParams.Has(para) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("cacheUseStale"), para, "can not have duplicate parameters"))
		} else {
			allParams.Insert(para)
		}
	}
	return allErrs
}

func validateLogConf(logConf *v1.SecurityLog, fieldPath *field.Path, bundleMode bool) field.ErrorList {
	allErrs := field.ErrorList{}

	// Three-way mutual exclusivity.
	setCount := 0
	if logConf.ApLogConf != "" {
		setCount++
	}
	if logConf.ApLogBundle != "" {
		setCount++
	}
	if logConf.ApLogBundleSource != nil {
		setCount++
	}
	if setCount > 1 {
		msg := "apLogConf, apLogBundle, and apLogBundleSource are mutually exclusive"
		if logConf.ApLogConf != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogConf"), logConf.ApLogConf, msg))
		}
		if logConf.ApLogBundle != "" {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogBundle"), logConf.ApLogBundle, msg))
		}
		if logConf.ApLogBundleSource != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogBundleSource"), logConf.ApLogBundleSource.URL, msg))
		}
	}

	if logConf.ApLogConf != "" {
		if bundleMode {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogConf"), logConf.ApLogConf, "apLogConf is not supported with apBundle or apBundleSource"))
		}
		for _, msg := range validation.IsQualifiedName(logConf.ApLogConf) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogConf"), logConf.ApLogConf, msg))
		}
	}

	if logConf.ApLogBundle != "" {
		if !bundleMode {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogBundle"), logConf.ApLogBundle, "apLogBundle is not supported with apPolicy"))
		}
		for _, msg := range validation.IsQualifiedName(logConf.ApLogBundle) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogBundle"), logConf.ApLogBundle, msg))
		}
	}

	if logConf.ApLogBundleSource != nil {
		if !bundleMode {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("apLogBundleSource"), logConf.ApLogBundleSource.URL,
				"apLogBundleSource requires the parent WAF to use apBundle or apBundleSource"))
		}
		allErrs = append(allErrs, validateBundleSource(logConf.ApLogBundleSource, fieldPath.Child("apLogBundleSource"))...)
	}

	if err := validation2.ValidateDirectiveToken(logConf.LogDest); err != nil {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("logDest"), logConf.LogDest, err.Error()))
	} else if err := ValidateAppProtectLogDestination(logConf.LogDest); err != nil {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("logDest"), logConf.LogDest, err.Error()))
	}
	return allErrs
}

func validateClientID(client string, fieldPath *field.Path) field.ErrorList {
	// isValidHeaderValue checks for $ and " in the string
	if isValidHeaderValue(client) != nil {
		return field.ErrorList{field.Invalid(
			fieldPath,
			client,
			`invalid string. String must contain valid ASCII characters, must have all '"' escaped and must not contain any '$' or end with an unescaped '\'`,
		)}
	}
	return nil
}

// Allowed unicode ranges in OIDC scope tokens.
// Ref. https://datatracker.ietf.org/doc/html/rfc6749#section-3.3
var validOIDCScopeRanges = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x21, 0x21, 1},
		{0x23, 0x5B, 1},
		{0x5D, 0x7E, 1},
	},
}

// validateOIDCScope takes a scope representing OIDC scope tokens and
// checks if the scope is valid. OIDC scope must contain scope token
// "openid". Additionally, custom scope tokens can be added to the scope.
//
// Ref:
// - https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims
//
// Scope tokens must be separated by "+", and the "+" can't be a part of the token.
func validateOIDCScope(scope string, fieldPath *field.Path) field.ErrorList {
	if !strings.Contains(scope, "openid") {
		return field.ErrorList{field.Required(fieldPath, "openid is required")}
	}

	for _, token := range strings.Split(scope, "+") {
		for _, v := range token {
			if !unicode.Is(validOIDCScopeRanges, v) {
				msg := fmt.Sprintf("not allowed character %v in scope %s", v, scope)
				return field.ErrorList{field.Invalid(fieldPath, scope, msg)}
			}
		}
	}
	return nil
}

// validatePKCE checks for the duo of PKCEEnable and clientSecret settings.
//
//   - yes PKCE and not empty client secret is bad, because PKCE does not use
//     client secret
//   - no PKCE and empty client secret is bad because standard OIDC uses client
//     secrets
func validatePKCE(PKCEEnable bool, clientSecret string,
	clientSecretPath *field.Path,
) field.ErrorList {
	if !PKCEEnable && clientSecret == "" {
		return field.ErrorList{field.Required(clientSecretPath, "clientSecret is required when PKCE is not used")}
	}

	if PKCEEnable && clientSecret != "" {
		return field.ErrorList{field.Forbidden(clientSecretPath, "clientSecret cannot be used when PKCE is used")}
	}

	return nil
}

// validateIssuerURL validates an OIDC issuer URL, which requires https scheme and a hostname
// but does not require a path (unlike validateURL). Per the OpenID Connect spec, the issuer
// identifier is a URL using the https scheme with no query or fragment components.
func validateIssuerURL(issuer string, fieldPath *field.Path) field.ErrorList {
	if ContainsWhitespaceOrQuotes(issuer) {
		return field.ErrorList{field.Invalid(fieldPath, issuer, "must not include whitespace, quotes, or dangerous characters")}
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, issuer, err.Error())}
	}
	if u.Scheme != "https" {
		return field.ErrorList{field.Invalid(fieldPath, issuer, "scheme must be https")}
	}
	if u.Host == "" {
		return field.ErrorList{field.Invalid(fieldPath, issuer, "hostname required")}
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return field.ErrorList{field.Invalid(fieldPath, issuer, "must not include userinfo, query, or fragment")}
	}

	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Host
	}

	allErrs := validateSSLName(host, fieldPath)
	if port != "" {
		allErrs = append(allErrs, validatePortNumber(port, fieldPath)...)
	}
	return allErrs
}

func validateURL(name string, fieldPath *field.Path) field.ErrorList {
	if err := validation2.ValidateQuotedDirectiveValue(name); err != nil {
		return field.ErrorList{field.Invalid(fieldPath, name, err.Error())}
	}
	u, err := url.Parse(name)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, name, err.Error())}
	}
	if u.Scheme == "" {
		return field.ErrorList{field.Invalid(fieldPath, name, "scheme required, please use the prefix http(s)://")}
	}
	if u.Host == "" {
		return field.ErrorList{field.Invalid(fieldPath, name, "hostname required")}
	}
	if u.Path == "" {
		return field.ErrorList{field.Invalid(fieldPath, name, "path required")}
	}

	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Host
	}

	allErrs := validateSSLName(host, fieldPath)
	if port != "" {
		allErrs = append(allErrs, validatePortNumber(port, fieldPath)...)
	}
	return allErrs
}

func validateJWKsURI(name string, fieldPath *field.Path) field.ErrorList {
	allErrs := validateURL(name, fieldPath)
	u, err := url.Parse(name)
	if err != nil {
		return allErrs
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		allErrs = append(allErrs, field.NotSupported(fieldPath, u.Scheme, []string{"http", "https"}))
	}
	// url.Parse exposes Path in decoded form, so encoded NGINX delimiters are
	// checked exactly as they would be rendered by config generation.
	if u.Path != "" {
		if err := validation2.ValidateDirectiveToken(u.Path); err != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath, name, "path must remain a single NGINX token after percent-decoding"))
		}
	}

	return allErrs
}

func validateQueryString(queryString string, fieldPath *field.Path) field.ErrorList {
	if err := validation2.ValidateQuotedDirectiveValue(queryString); err != nil {
		return field.ErrorList{field.Invalid(fieldPath, queryString, err.Error())}
	}
	_, err := url.ParseQuery(queryString)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, queryString, err.Error())}
	}
	return nil
}

func validatePortNumber(port string, fieldPath *field.Path) field.ErrorList {
	portInt, err := strconv.Atoi(port)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, port, "invalid port")}
	}
	msg := validation.IsValidPortNum(portInt)
	if msg != nil {
		return field.ErrorList{field.Invalid(fieldPath, port, msg[0])}
	}
	return nil
}

func validateSSLName(name string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if name != "" {
		for _, msg := range validation.IsDNS1123Subdomain(name) {
			allErrs = append(allErrs, field.Invalid(fieldPath, name, msg))
		}
	}
	return allErrs
}

var validateVerifyClientKeyParameters = map[string]bool{
	"on":             true,
	"off":            true,
	"optional":       true,
	"optional_no_ca": true,
}

func validateIngressMTLSVerifyClient(verifyClient string, fieldPath *field.Path) field.ErrorList {
	if verifyClient != "" {
		return ValidateParameter(verifyClient, validateVerifyClientKeyParameters, fieldPath)
	}
	return nil
}

const (
	rateFmt    = `[1-9]\d*r/[sSmM]`
	rateErrMsg = "must consist of numeric characters followed by a valid rate suffix. 'r/s|r/m"
)

var rateRegexp = regexp.MustCompile("^" + rateFmt + "$")

func validateRate(rate string, fieldPath *field.Path) field.ErrorList {
	if rate == "" {
		return field.ErrorList{field.Required(fieldPath, "")}
	}
	if !rateRegexp.MatchString(rate) {
		msg := validation.RegexError(rateErrMsg, rateFmt, "16r/s", "32r/m", "64r/s")
		return field.ErrorList{field.Invalid(fieldPath, rate, msg)}
	}
	return nil
}

func validateRateLimitZoneSize(zoneSize string, fieldPath *field.Path) field.ErrorList {
	if zoneSize == "" {
		return field.ErrorList{field.Required(fieldPath, "")}
	}

	allErrs := validateSize(zoneSize, fieldPath)
	kbZoneSize := strings.TrimSuffix(strings.ToLower(zoneSize), "k")
	kbZoneSizeNum, err := strconv.Atoi(kbZoneSize)
	mbZoneSize := strings.TrimSuffix(strings.ToLower(zoneSize), "m")
	mbZoneSizeNum, mbErr := strconv.Atoi(mbZoneSize)

	if err == nil && kbZoneSizeNum < 32 || mbErr == nil && mbZoneSizeNum == 0 {
		allErrs = append(allErrs, field.Invalid(fieldPath, zoneSize, "must be greater than 31k"))
	}
	return allErrs
}

var rateLimitKeySpecialVariables = []string{"arg_", "http_", "cookie_", "jwt_claim_", "apikey_"}

// rateLimitKeyVariables includes NGINX variables allowed to be used in a rateLimit policy key.
var rateLimitKeyVariables = map[string]bool{
	"binary_remote_addr": true,
	"request_uri":        true,
	"uri":                true,
	"args":               true,
	"request_method":     true,
}

func validateRateLimitKey(key string, fieldPath *field.Path, isPlus bool) field.ErrorList {
	if key == "" {
		return field.ErrorList{field.Required(fieldPath, "")}
	}
	allErrs := field.ErrorList{}
	if err := ValidateEscapedString(key, `Hello World! \n`, `\"${request_uri}\" is unavailable. \n`); err != nil {
		allErrs = append(allErrs, field.Invalid(fieldPath, key, err.Error()))
	}
	allErrs = append(allErrs, validateDirectiveValueWithVariables(key, fieldPath)...)
	return append(allErrs, validateStringWithVariables(key, fieldPath, rateLimitKeySpecialVariables, rateLimitKeyVariables, isPlus)...)
}

func validateDirectiveValueWithVariables(value string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	maskedValue := nginxVariableRegexp.ReplaceAllStringFunc(value, func(variable string) string {
		name := strings.TrimSuffix(strings.TrimPrefix(variable, "${"), "}")
		if !nginxVariableNameRegexp.MatchString(name) {
			allErrs = append(allErrs, field.Invalid(fieldPath, value, "contains an invalid NGINX variable"))
		} else if err := validation2.ValidateDirectiveToken(name); err != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath, value, "contains an invalid NGINX variable"))
		}
		return "$variable"
	})
	if err := validation2.ValidateDirectiveValue(maskedValue); err != nil {
		allErrs = append(allErrs, field.Invalid(fieldPath, value, err.Error()))
	}
	return allErrs
}

// validateCRLFileName validates a CRL file name, which addIngressMTLSConfig
// joins onto the secret directory with path.Join and which the template then
// renders unquoted into ssl_crl.
//
// Quotes are rejected even though ValidateDirectiveToken permits them and NGINX
// would accept them, because this value is read as a Go path as well as written
// to the config. A name of "ca.crl" would make Go look for
// /etc/nginx/secrets/"ca.crl" while NGINX reads /etc/nginx/secrets/ca.crl, and
// the mismatch surfaces only as a missing file at runtime.
func validateCRLFileName(name string, fieldPath *field.Path) field.ErrorList {
	if name == "" {
		return nil
	}
	if err := validation2.ValidateDirectiveToken(name); err != nil ||
		strings.ContainsAny(name, `"'`) ||
		name == "." || name == ".." || path.Base(name) != name {
		return field.ErrorList{field.Invalid(fieldPath, name, "must be a safe file basename")}
	}
	return nil
}

var jwtTokenSpecialVariables = []string{"arg_", "http_", "cookie_"}

func validateJWTToken(token string, fieldPath *field.Path) field.ErrorList {
	if token == "" {
		return nil
	}

	nginxVars := strings.Split(token, "$")
	if len(nginxVars) != 2 {
		return field.ErrorList{field.Invalid(fieldPath, token, "must have 1 var")}
	}

	nVar := token[1:]

	special := false
	for _, specialVar := range jwtTokenSpecialVariables {
		if strings.HasPrefix(nVar, specialVar) {
			special = true
			break
		}
	}

	if !special {
		return field.ErrorList{field.Invalid(fieldPath, token, "must only have special vars")}
	}
	// validateJWTToken is called only when NGINX Plus is running
	return validateSpecialVariable(nVar, fieldPath, true)
}

var validLogLevels = map[string]bool{
	"info":   true,
	"notice": true,
	"warn":   true,
	"error":  true,
}

func validateRateLimitLogLevel(logLevel string, fieldPath *field.Path) field.ErrorList {
	if !validLogLevels[logLevel] {
		return field.ErrorList{field.Invalid(fieldPath, logLevel, fmt.Sprintf("Accepted values: %s",
			mapToPrettyString(validLogLevels)))}
	}
	return nil
}

// connectionLimitKeySpecialVariables are the variable families allowed in a connectionLimit key.
var connectionLimitKeySpecialVariables = []string{"arg_", "http_", "cookie_"}

// connectionLimitKeyVariables are the variables allowed in a connectionLimit key.
var connectionLimitKeyVariables = map[string]bool{
	"binary_remote_addr": true,
	"request_uri":        true,
	"uri":                true,
	"args":               true,
	"request_method":     true,
}

var connectionLimitZoneSizeRegexp = regexp.MustCompile(`^([0-9]+)([kKmM]?)$`)

func validateConnectionLimit(cl *v1.ConnectionLimit, fieldPath *field.Path, pageSize int) field.ErrorList {
	var allErrs field.ErrorList

	if cl.Connections < 1 || cl.Connections > 65535 {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("connections"), cl.Connections, "must be within the range [1-65535]"))
	}
	if cl.Key != "" {
		allErrs = append(allErrs, validateConnectionLimitKey(cl.Key, fieldPath.Child("key"))...)
	}
	if cl.ZoneSize != "" {
		allErrs = append(allErrs, validateConnectionLimitZoneSize(cl.ZoneSize, pageSize, fieldPath.Child("zoneSize"))...)
	}
	if cl.RejectCode != nil && (*cl.RejectCode < 400 || *cl.RejectCode > 599) {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("rejectCode"), *cl.RejectCode, "must be within the range [400-599]"))
	}
	if cl.LogLevel != "" {
		allErrs = append(allErrs, validateRateLimitLogLevel(cl.LogLevel, fieldPath.Child("logLevel"))...)
	}

	return allErrs
}

// connectionLimitKeyMaxLength is the longest key NGINX counts: limit_conn stores a key's length in one byte.
const connectionLimitKeyMaxLength = 255

// validateConnectionLimitKey accepts one NGINX token made of literal text and allowed ${name} references.
func validateConnectionLimitKey(key string, fieldPath *field.Path) field.ErrorList {
	if len(key) > connectionLimitKeyMaxLength {
		return field.ErrorList{field.TooLong(fieldPath, key, connectionLimitKeyMaxLength)}
	}
	if strings.ContainsAny(key, `"'`) {
		return field.ErrorList{field.Invalid(fieldPath, key, "must not contain quotes")}
	}
	if err := validation2.ValidateDirectiveToken(key); err != nil {
		return field.ErrorList{field.Invalid(fieldPath, key, err.Error())}
	}
	return validateStringWithVariables(key, fieldPath, connectionLimitKeySpecialVariables, connectionLimitKeyVariables, false)
}

// validateConnectionLimitZoneSize accepts the sizes NGINX accepts for limit_conn_zone.
func validateConnectionLimitZoneSize(zoneSize string, pageSize int, fieldPath *field.Path) field.ErrorList {
	if allErrs := validateSize(zoneSize, fieldPath); len(allErrs) > 0 {
		return allErrs
	}
	m := connectionLimitZoneSizeRegexp.FindStringSubmatch(zoneSize)
	if m == nil {
		return field.ErrorList{field.Invalid(fieldPath, zoneSize, "must not contain whitespace")}
	}

	unit := int64(1)
	switch m[2] {
	case "k", "K":
		unit = 1 << 10
	case "m", "M":
		unit = 1 << 20
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n > math.MaxInt64/unit {
		return field.ErrorList{field.Invalid(fieldPath, zoneSize, "must not exceed 9223372036854775807 bytes")}
	}

	if pageSize <= 0 {
		pageSize = os.Getpagesize()
	}
	if minSize := 8 * int64(pageSize); n*unit < minSize {
		return field.ErrorList{field.Invalid(fieldPath, zoneSize, fmt.Sprintf("must be at least %dk, eight memory pages", minSize/1024))}
	}

	return nil
}

const (
	realmFmt              = `([^"$\\]|\\[^$])*`
	realmFmtErrMsg string = `a valid realm must have all '"' escaped and must not contain any '$' or end with an unescaped '\'`
)

var realmFmtRegexp = regexp.MustCompile("^" + realmFmt + "$")

func validateRealm(realm string, fieldPath *field.Path) field.ErrorList {
	if !realmFmtRegexp.MatchString(realm) {
		msg := validation.RegexError(realmFmtErrMsg, realmFmt, "MyAPI", "My Product API")
		return field.ErrorList{field.Invalid(fieldPath, realm, msg)}
	}
	return nil
}

func validateIPorCIDR(ipOrCIDR string, fieldPath *field.Path) field.ErrorList {
	_, _, err := net.ParseCIDR(ipOrCIDR)
	if err == nil {
		// valid CIDR
		return nil
	}
	ip := net.ParseIP(ipOrCIDR)
	if ip != nil {
		// valid IP
		return nil
	}
	return field.ErrorList{field.Invalid(fieldPath, ipOrCIDR, "must be a CIDR or IP")}
}

func validatePositiveInt(n int, fieldPath *field.Path) field.ErrorList {
	if n <= 0 {
		return field.ErrorList{field.Invalid(fieldPath, n, "must be positive")}
	}
	return nil
}

func validateCORS(cors *v1.CORS, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	// Validate origins
	allErrs = append(allErrs, validateCORSOrigins(cors.AllowOrigin, fieldPath.Child("allowOrigin"))...)

	// Validate allow headers
	allErrs = append(allErrs, validateCORSAllowHeaders(cors.AllowHeaders, fieldPath.Child("allowHeaders"))...)

	// Validate methods
	allErrs = append(allErrs, validateCORSMethods(cors.AllowMethods, fieldPath.Child("allowMethods"))...)

	// Validate expose headers
	allErrs = append(allErrs, validateCORSExposeHeaders(cors.ExposeHeaders, fieldPath.Child("exposeHeaders"))...)

	return allErrs
}

// validateCORSOrigins validates the allowOrigin field
func validateCORSOrigins(origins []string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	originSet := make(map[string]int) // Track origins and their first occurrence index

	for i, origin := range origins {
		// Check for duplicates
		if firstIndex, exists := originSet[origin]; exists {
			allErrs = append(allErrs, field.Duplicate(fieldPath.Index(i),
				fmt.Sprintf("origin '%s' already specified at index %d, duplicates cause nginx configuration conflicts", origin, firstIndex)))
		} else {
			originSet[origin] = i
		}

		// Validate origin format - must be wildcard, exact URL, or wildcard subdomain pattern
		if err := validateOriginFormat(origin); err != nil {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), origin, err.Error()))
		}

		// Check for dangerous characters that could cause nginx injection
		if ContainsDangerousChars(origin) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), origin, "origin contains dangerous characters that could cause nginx configuration injection"))
		}
	}

	return allErrs
}

// validateOriginFormat validates a single origin format
func validateOriginFormat(origin string) error {
	// Global wildcard
	if origin == "*" {
		return nil
	}

	parsedOrigin, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("invalid origin URL format")
	}

	if err := validateParsedOriginBase(parsedOrigin); err != nil {
		return err
	}

	host := parsedOrigin.Host
	if strings.HasPrefix(host, "*.") {
		return validateWildcardOriginHost(origin, host)
	}

	if err := validateOriginPort(parsedOrigin.Port(), origin); err != nil {
		return err
	}

	return validateExactOriginHost(host)
}

func validateParsedOriginBase(parsedOrigin *url.URL) error {
	// Must have protocol
	if parsedOrigin.Scheme != "http" && parsedOrigin.Scheme != "https" {
		return fmt.Errorf("origin must start with http:// or https:// (or be '*')")
	}

	// Origin must contain only scheme://host[:port]
	if parsedOrigin.Host == "" {
		return fmt.Errorf("origin host cannot be empty")
	}
	if parsedOrigin.User != nil {
		return fmt.Errorf("origin must not include @")
	}
	if parsedOrigin.Path != "" && parsedOrigin.Path != "/" {
		return fmt.Errorf("origin must not include a path")
	}
	if parsedOrigin.RawQuery != "" {
		return fmt.Errorf("origin must not include query parameters")
	}
	if parsedOrigin.Fragment != "" {
		return fmt.Errorf("origin must not include a fragment")
	}

	return nil
}

func validateWildcardOriginHost(origin, host string) error {
	// Validate wildcard subdomain format
	domain := host[2:] // Remove "*."
	if domain == "" {
		return fmt.Errorf("wildcard subdomain cannot be empty (invalid format: %s)", origin)
	}

	// Ensure domain doesn't contain additional wildcards
	if strings.Contains(domain, "*") {
		return fmt.Errorf("only single-level wildcard subdomains are supported (invalid: %s)", origin)
	}

	// Split domain and port if port exists
	domainPart, port, hasPort := strings.Cut(domain, ":")
	if hasPort {
		if port == "" {
			return fmt.Errorf("port cannot be empty when colon is present (invalid: %s)", origin)
		}
		if err := validateOriginPort(port, origin); err != nil {
			return err
		}
	}

	// Validate domain part using Kubernetes DNS validation
	if errs := validation.IsDNS1123Subdomain(domainPart); len(errs) > 0 {
		return fmt.Errorf("wildcard subdomain is not a valid DNS name: %s (invalid: %s)", strings.Join(errs, ", "), origin)
	}

	return nil
}

func validateOriginPort(port, origin string) error {
	if port == "" {
		return nil
	}

	portNum, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("port must be numeric (invalid: %s)", origin)
	}

	errs := validation.IsValidPortNum(portNum)
	if len(errs) > 0 {
		return fmt.Errorf("port number out of range: %s", errs[0])
	}

	return nil
}

func validateExactOriginHost(host string) error {
	// For exact origins, basic validation that host is not empty
	if host == "" {
		return fmt.Errorf("origin host cannot be empty")
	}

	// Check for any wildcards in non-wildcard origins
	if strings.Contains(host, "*") {
		return fmt.Errorf("wildcards are only supported in subdomain format (*.domain.com), not in other positions")
	}

	return nil
}

// validateCORSAllowHeaders validates the allowHeaders field
func validateCORSAllowHeaders(headers []string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	for i, header := range headers {
		// '*' is accepted here as a valid standalone wildcard value for
		// Access-Control-Allow-Headers. Browser handling may differ when
		// credentials are used, but that is not enforced by this validator.
		if header == "*" {
			continue
		}

		allErrs = append(allErrs, validateHeaderName(header, fieldPath.Index(i))...)

		// Embedded wildcards (e.g. "X-*-Header") are not valid header names.
		if strings.Contains(header, "*") {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), header, "wildcard '*' may only be used as a standalone value, not embedded in a header name"))
		}

		// Check for forbidden request headers that cannot be set by JavaScript
		if isForbiddenRequestHeader(header) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), header, "forbidden request header cannot be set by JavaScript and should not be listed in allowHeaders"))
		}
	}

	return allErrs
}

// validateCORSMethods validates the allowMethods field
func validateCORSMethods(methods []string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	validMethods := map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "OPTIONS": true, "PATCH": true}
	hasGet := false
	hasHead := false

	for i, method := range methods {
		// Check for dangerous characters
		if ContainsDangerousChars(method) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), method, "method contains dangerous characters that could cause nginx configuration injection"))
		}

		// Check for valid HTTP methods using map lookup (O(1) vs O(n))
		if !validMethods[method] {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), method, "allowed methods must be valid HTTP methods"))
		}

		// Track GET/HEAD for redundancy check
		switch method {
		case "GET":
			hasGet = true
		case "HEAD":
			hasHead = true
		}
	}

	// Check for redundant HEAD method when GET is present
	if hasGet && hasHead && len(methods) > 1 {
		allErrs = append(allErrs, field.Invalid(fieldPath, methods, "HEAD method should not be explicitly listed when GET is present as browsers automatically support HEAD for GET endpoints"))
	}

	return allErrs
}

// validateCORSExposeHeaders validates the exposeHeaders field
func validateCORSExposeHeaders(headers []string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	for i, header := range headers {
		// '*' is accepted here as a valid standalone wildcard for
		// Access-Control-Expose-Headers. Browsers apply additional CORS
		// semantics for credentialed requests; that behavior is not enforced
		// by this validator.
		if header == "*" {
			continue
		}

		allErrs = append(allErrs, validateHeaderName(header, fieldPath.Index(i))...)

		// Embedded wildcards (e.g. "X-*-Header") are not valid header names.
		if strings.Contains(header, "*") {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), header, "wildcard '*' may only be used as a standalone value, not embedded in a header name"))
		}

		// Check for forbidden response headers that cannot be exposed
		if isForbiddenResponseHeader(header) {
			allErrs = append(allErrs, field.Invalid(fieldPath.Index(i), header, "forbidden response header cannot be exposed via CORS and should not be listed in exposeHeaders"))
		}
	}

	return allErrs
}

// validateHeaderName validates a header name for RFC compliance and security
func validateHeaderName(header string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if !isValidHeaderName(header) {
		allErrs = append(allErrs, field.Invalid(fieldPath, header, "RFC 7230 violation: invalid header name, must contain only letters, digits, hyphens"))
	}

	// Check for dangerous characters that could cause nginx injection
	if ContainsDangerousChars(header) {
		allErrs = append(allErrs, field.Invalid(fieldPath, header, "header name contains dangerous characters that could cause nginx configuration injection"))
	}

	return allErrs
}

// isForbiddenRequestHeader checks if a header is forbidden for request headers according to MDN spec
// https://developer.mozilla.org/en-US/docs/Glossary/Forbidden_request_header
func isForbiddenRequestHeader(header string) bool {
	lower := strings.ToLower(header)

	// Map of forbidden request headers that browsers control (as per MDN spec) for O(1) lookup
	forbiddenHeaders := map[string]bool{
		"accept-charset": true, "accept-encoding": true, "access-control-request-headers": true, "access-control-request-method": true,
		"connection": true, "content-length": true, "cookie": true, "date": true, "dnt": true, "expect": true, "host": true, "keep-alive": true,
		"origin": true, "referer": true, "set-cookie": true, "te": true, "trailer": true, "transfer-encoding": true, "upgrade": true, "via": true,
	}

	if forbiddenHeaders[lower] {
		return true
	}

	// Headers starting with proxy- or sec- are also forbidden per MDN spec
	return strings.HasPrefix(lower, "proxy-") || strings.HasPrefix(lower, "sec-")
}

// isForbiddenResponseHeader checks if a header is forbidden for response headers according to CORS spec
func isForbiddenResponseHeader(header string) bool {
	lower := strings.ToLower(header)

	// Set-Cookie headers cannot be exposed via CORS (per MDN specification)
	return lower == "set-cookie" || lower == "set-cookie2"
}

// ContainsDangerousChars checks if a string contains characters that could cause nginx injection
func ContainsDangerousChars(value string) bool {
	// Map of dangerous characters for O(1) lookup per character
	dangerousChars := map[rune]bool{
		';':  true, // End nginx directive - NEVER ALLOWED
		'{':  true, // Start nginx block - NEVER ALLOWED
		'}':  true, // End nginx block - NEVER ALLOWED
		'\n': true, // Line break - NEVER ALLOWED
		'\r': true, // Carriage return - NEVER ALLOWED
		'$':  true, // Variable expansion in nginx - NEVER ALLOWED
		'`':  true, // Command substitution - NEVER ALLOWED
	}

	for _, char := range value {
		if dangerousChars[char] {
			return true
		}
	}
	return false
}

// ContainsWhitespace checks if a string contains any whitespace character (space, tab, newline, carriage return, etc.)
func ContainsWhitespace(value string) bool {
	return strings.IndexFunc(value, unicode.IsSpace) != -1
}

// ContainsWhitespaceOrQuotes checks if a string contains whitespace, quotes, backslashes, or dangerous NGINX injection characters
func ContainsWhitespaceOrQuotes(value string) bool {
	return ContainsWhitespace(value) || ContainsDangerousChars(value) || strings.ContainsAny(value, "\"'\\")
}

func validateExternalAuth(externalAuth *v1.ExternalAuth, fieldPath *field.Path, enableSnippets bool) field.ErrorList {
	allErrs := field.ErrorList{}

	// Validate AuthSnippets requires enableSnippets
	if externalAuth.AuthSnippets != "" && !enableSnippets {
		allErrs = append(allErrs, field.Forbidden(fieldPath.Child("authSnippets"),
			"snippets must be enabled via cli argument -enable-snippets to use authSnippets"))
	}

	// Validate AuthURI
	allErrs = append(allErrs, validateAuthURI(externalAuth.AuthURI, fieldPath.Child("authURI"))...)

	// Validate AuthServiceName
	parts := strings.Split(externalAuth.AuthServiceName, "/")
	if len(parts) > 2 || len(parts) < 1 {
		return field.ErrorList{field.Invalid(fieldPath, externalAuth.AuthServiceName, "service reference must be in the format service-name or namespace/service-name")}
	}
	ns := ""
	if len(parts) == 2 {
		ns = parts[0]
	}
	name := parts[len(parts)-1]
	if ns != "" {
		allErrs = append(allErrs, validateDNS1123Label(ns, fieldPath.Child("authServiceName").Child("namespace"))...)
	}
	allErrs = append(allErrs, validateServiceName(name, fieldPath.Child("authServiceName").Child("name"))...)

	// Validate AuthServicePorts
	allErrs = append(allErrs, validateServicePorts(externalAuth.AuthServicePorts, fieldPath.Child("authServicePorts"))...)

	// Validate AuthSigninURI
	if externalAuth.AuthSigninURI != "" {
		allErrs = append(allErrs, validateAuthURI(externalAuth.AuthSigninURI, fieldPath.Child("authSigninURI"))...)
	}

	// Validate AuthSigninRedirectBasePath
	if externalAuth.AuthSigninRedirectBasePath != "" {
		allErrs = append(allErrs, validateAuthURI(externalAuth.AuthSigninRedirectBasePath, fieldPath.Child("authSigninRedirectBasePath"))...)
	}

	// Validate SSL fields
	allErrs = append(allErrs, validateExternalAuthSSLFields(externalAuth, fieldPath)...)

	allErrs = append(allErrs, validateAuthResponseHeaders(externalAuth.AuthResponseHeaders, fieldPath.Child("authResponseHeaders"))...)

	return allErrs
}

const (
	maxAuthResponseHeaders = 32
	// maxAuthResponseHeaderNameLength is the longest header name that fits the 64-byte proxy and
	// gRPC header hash buckets of NGINX on 64-bit platforms.
	maxAuthResponseHeaderNameLength = 46
)

// reservedAuthResponseHeaders are managed by NGINX or NGINX Ingress Controller on every backend
// request, so they cannot be taken from the auth response.
var reservedAuthResponseHeaders = map[string]bool{
	"host":              true,
	"connection":        true,
	"proxy-connection":  true,
	"content-length":    true,
	"transfer-encoding": true,
	"te":                true,
	"keep-alive":        true,
	"expect":            true,
	"upgrade":           true,
	"x-real-ip":         true,
	"x-forwarded-for":   true,
	"x-forwarded-host":  true,
	"x-forwarded-port":  true,
	"x-forwarded-proto": true,
}

func validateAuthResponseHeaders(headers []string, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if len(headers) > maxAuthResponseHeaders {
		allErrs = append(allErrs, field.TooMany(fieldPath, len(headers), maxAuthResponseHeaders))
	}

	seen := make(map[string]bool, len(headers))
	for i, name := range headers {
		idxPath := fieldPath.Index(i)

		for _, msg := range validation.IsHTTPHeaderName(name) {
			allErrs = append(allErrs, field.Invalid(idxPath, name, msg))
		}
		if ContainsDangerousChars(name) {
			allErrs = append(allErrs, field.Invalid(idxPath, name, "contains invalid characters"))
		}
		if len(name) > maxAuthResponseHeaderNameLength {
			allErrs = append(allErrs, field.TooLong(idxPath, name, maxAuthResponseHeaderNameLength))
		}

		lower := strings.ToLower(name)
		if reservedAuthResponseHeaders[lower] {
			allErrs = append(allErrs, field.Forbidden(idxPath, fmt.Sprintf("%s is managed by NGINX and cannot be taken from the auth response", name)))
		}
		if seen[lower] {
			allErrs = append(allErrs, field.Duplicate(idxPath, name))
		}
		seen[lower] = true
	}

	return allErrs
}

// validateExternalAuthSSLFields validates the SSL-related fields of an ExternalAuth policy.
func validateExternalAuthSSLFields(externalAuth *v1.ExternalAuth, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if externalAuth.SSLVerify && !externalAuth.SSLEnabled {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("sslVerify"), externalAuth.SSLVerify, "sslEnabled must be true when sslVerify is true"))
	}

	if externalAuth.TrustedCertSecret != "" {
		if !externalAuth.SSLEnabled {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("trustedCertSecret"), externalAuth.TrustedCertSecret, "sslEnabled must be true when trustedCertSecret is set"))
		}
		if !externalAuth.SSLVerify {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("trustedCertSecret"), externalAuth.TrustedCertSecret, "sslVerify must be true when trustedCertSecret is set"))
		}
		parts := strings.Split(externalAuth.TrustedCertSecret, "/")
		if len(parts) > 2 || len(parts) < 1 {
			return field.ErrorList{field.Invalid(fieldPath, externalAuth.TrustedCertSecret, "secret reference must be in the format secret-name or namespace/secret-name")}
		}
		ns := ""
		if len(parts) == 2 {
			ns = parts[0]
		}
		name := parts[len(parts)-1]
		if ns != "" {
			allErrs = append(allErrs, validateDNS1123Label(ns, fieldPath.Child("trustedCertSecret").Child("namespace"))...)
		}
		allErrs = append(allErrs, validateSecretName(name, fieldPath.Child("trustedCertSecret"))...)
	}

	if externalAuth.SNIName != "" && ContainsDangerousChars(externalAuth.SNIName) {
		allErrs = append(allErrs, field.Invalid(fieldPath.Child("sniName"), externalAuth.SNIName, "contains invalid characters"))
	}

	if externalAuth.SSLVerifyDepth != nil {
		if *externalAuth.SSLVerifyDepth < 0 {
			allErrs = append(allErrs, field.Invalid(fieldPath.Child("sslVerifyDepth"), *externalAuth.SSLVerifyDepth, "must be a non-negative integer"))
		}
	}

	return allErrs
}

func validateHSTS(hsts *v1.HSTS, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	const minAgeValueForPreload = 31536000

	if hsts.MaxAge == nil {
		return append(allErrs, field.Required(fieldPath.Child("maxAge"), "maxAge is required for HSTS policy"))
	}

	allErrs = append(allErrs, validatePositiveIntOrZero(*hsts.MaxAge, fieldPath.Child("maxAge"))...)

	if hsts.Preload {
		if !hsts.IncludeSubDomains {
			allErrs = append(allErrs, field.Invalid(
				fieldPath.Child("preload"), hsts.Preload,
				"preload requires includeSubDomains to be enabled",
			))
		}

		if *hsts.MaxAge < minAgeValueForPreload {
			allErrs = append(allErrs, field.Invalid(
				fieldPath.Child("preload"), hsts.Preload,
				"preload requires maxAge to be at least 31536000 (one year)",
			))
		}
	}

	return allErrs
}

// validateServicePorts validates the authServicePorts field to ensure it contains valid port numbers
func validateServicePorts(ports []int, fieldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	for i, port := range ports {
		allErrs = append(allErrs, validatePortNumber(strconv.Itoa(port), fieldPath.Index(i))...)
	}
	return allErrs
}

// validateAuthURI validates that the authURI is a valid path and not empty
func validateAuthURI(authURI string, child *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if authURI == "" {
		return append(allErrs, field.Required(child, "authURI is required"))
	}

	allErrs = append(allErrs, validatePath(authURI, child)...)

	return allErrs
}
