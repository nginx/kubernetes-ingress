package configs

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/nginx/kubernetes-ingress/internal/configs/version2"
	"github.com/nginx/kubernetes-ingress/internal/configs/wafbundle"
	"github.com/nginx/kubernetes-ingress/internal/helpers"
	"github.com/nginx/kubernetes-ingress/internal/k8s/secrets"
	nl "github.com/nginx/kubernetes-ingress/internal/logger"
	"github.com/nginx/kubernetes-ingress/internal/nsutils"
	conf_v1 "github.com/nginx/kubernetes-ingress/pkg/apis/configuration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// DefaultSigninRedirectBasePath is the default base path for the NGINX location
// that handles sign-in redirect requests (e.g. oauth2-proxy expects /oauth2).
const DefaultSigninRedirectBasePath = "/oauth2"

// oidcNativePostLogoutMessage is the plain-text response body served by the
// auto-generated post-logout location when an OIDCNative policy sets
// PostLogoutRedirectURI.
const oidcNativePostLogoutMessage = "You have been logged out.\n"

// rateLimit hold the configuration for the ratelimiting Policy
type rateLimit struct {
	Reqs             []version2.LimitReq
	Zones            []version2.LimitReqZone
	GroupMaps        []version2.Map
	PolicyGroupMaps  []version2.Map
	Options          version2.LimitReqOptions
	AuthJWTClaimSets []version2.AuthJWTClaimSet
}

// connectionLimit holds the ConnectionLimit configuration of one context.
type connectionLimit struct {
	Zones   []version2.LimitConnZone
	Conns   []version2.LimitConn
	Options version2.LimitConnOptions
}

// jwtAuth hold the configuration for the JWTAuth & JWKSAuth Policies
type jwtAuth struct {
	Auth        *version2.JWTAuth
	List        map[string]*version2.JWTAuth
	JWKSEnabled bool
	ClaimSets   []version2.AuthJWTClaimSet
	Maps        []version2.Map
}

type apiKeyClient struct {
	ClientID  string
	HashedKey string
}

// apiKeyAuth hold the configuration for the APIKey Policy
type apiKeyAuth struct {
	Enabled   bool
	Key       *version2.APIKey
	Clients   []apiKeyClient
	ClientMap map[string][]apiKeyClient
}

type policiesCfg struct {
	Allow           []string
	Context         context.Context
	Deny            []string
	RateLimit       rateLimit
	ConnectionLimit connectionLimit
	JWTAuth         jwtAuth
	ExternalAuth    *version2.ExternalAuth
	BasicAuth       *version2.BasicAuth
	IngressMTLS     *version2.IngressMTLS
	EgressMTLS      *version2.EgressMTLS
	OIDC            *version2.OIDC
	OIDCProvider    *version2.OIDCProvider
	APIKey          apiKeyAuth
	WAF             *version2.WAF
	Cache           *version2.Cache
	CORSHeaders     []version2.AddHeader
	CORSMap         *version2.Map
	HSTS            *version2.HSTS
	ErrorReturn     *version2.Return
	BundleValidator bundleValidator
}

type policyOwnerDetails struct {
	owner           runtime.Object
	ownerName       string
	ownerNamespace  string
	parentNamespace string
	parentName      string
	parentType      string
	// ownerType is "vsr" for a VirtualServerRoute subroute with its own policies and "ing" for a
	// mergeable minion. It is empty when the references belong to the parent itself.
	ownerType string
}

type policyOptions struct {
	tls             bool
	zoneSync        bool
	secretRefs      map[secrets.SecretRefKey]*secrets.SecretReference
	apResources     *appProtectPolicyResources
	defaultCABundle string
	replicas        int
	oidcPolicyName  string
	// oidcConfig holds the already-built OIDC config from the first route or spec that defined
	// this OIDC policy. It is reused by addOIDCConfig() when the same policy name is encountered
	// on subsequent routes.
	oidcConfig *version2.OIDC
	// plmEnabled routes apPolicy/apLogConf references to PLM-fetched bundles.
	plmEnabled bool
	// oidcNativeLocations maps generated exact-match location paths to the
	// owner and role that first claimed them. It is shared by both OIDC
	// implementations: addOIDCNativeConfig() registers each provider's
	// callback/proxy/post-logout locations, and addOIDCConfig() registers the
	// NJS OIDC module's fixed internal locations plus its callback. This
	// prevents either implementation from silently rendering two `location`
	// blocks with the same path (which nginx -t rejects outright) when NJS
	// and native OIDC are used on different routes of the same VS. Post-logout
	// locations claimed by two different OIDCNative providers are exempt --
	// see oidcNativeLocationOwner and oidcNJSRoleReserved.
	oidcNativeLocations map[string]oidcNativeLocationOwner
}

// oidcNativeLocationOwner identifies which OIDCNative provider and role
// (callback, proxy, post-logout) generated a given location path.
type oidcNativeLocationOwner struct {
	provider string
	role     string
}

func (o oidcNativeLocationOwner) String() string {
	return fmt.Sprintf("%s:%s", o.provider, o.role)
}

// Roles used to key oidcNativeLocations. callback and proxy locations carry
// provider identity (auth_oidc <provider>, per-provider SNI/TLS) and can never
// be shared; post-logout locations are identity-free and may be deduplicated
// -- but only between two OIDCNative providers (see oidcNJSRoleReserved).
const (
	oidcNativeRoleCallback   = "callback"
	oidcNativeRoleProxy      = "proxy"
	oidcNativeRolePostLogout = "post-logout"
	oidcNativeRoleLogout     = "logout"
	// oidcNJSRoleReserved marks the seven fixed internal locations the NJS
	// OIDC module always renders (independent of any policy field) whenever
	// spec.oidc is used anywhere in a VirtualServer/VirtualServerRoute set --
	// /_jwks_uri, /_token, /_refresh, /_token_validation, /logout,
	// /front_channel_logout, and the static /_logout fallback page. Because
	// each has module-specific behavior (js_content handlers, auth_jwt, or a
	// fixed confirmation string), a collision here is always an error, even
	// against OIDCNative's otherwise-mergeable post-logout role: the two
	// implementations have no way to reconcile which body/handler wins.
	oidcNJSRoleReserved = "njs-reserved"
	// oidcNJSOwner is the constant owner name used for every location the
	// NJS OIDC module registers. Only one NJS OIDC policy is allowed per
	// VS/VSR set (see the "Multiple oidc policies" check in addOIDCConfig()),
	// so there is no per-policy identity to track, unlike OIDCNative
	// providers.
	oidcNJSOwner = "njs"
)

func newPoliciesConfig(bv bundleValidator) *policiesCfg {
	return &policiesCfg{
		BundleValidator: bv,
	}
}

// IsPolicySupportedOnIngress reports whether the given policy type is supported
// on Ingress resources.
// This is the single source of truth for the Ingress policy allowlist and must be kept
// in sync with any callers that filter policies for Ingress resources (e.g. syncPolicy).
// To add support for a new policy type on Ingress, add its Spec field to this function.
// Also ensure that createIngressEx() in controller.go loads any required secret or service
// references for that policy type.
func IsPolicySupportedOnIngress(pol *conf_v1.Policy) bool {
	return pol.Spec.AccessControl != nil ||
		pol.Spec.ConnectionLimit != nil ||
		pol.Spec.CORS != nil ||
		pol.Spec.ExternalAuth != nil ||
		pol.Spec.IngressMTLS != nil ||
		pol.Spec.EgressMTLS != nil ||
		pol.Spec.WAF != nil ||
		pol.Spec.OIDCNative != nil
}

func (p *policiesCfg) addAccessControlConfig(accessControl *conf_v1.AccessControl) *validationResults {
	res := newValidationResults()
	p.Allow = append(p.Allow, accessControl.Allow...)
	p.Deny = append(p.Deny, accessControl.Deny...)
	if len(p.Allow) > 0 && len(p.Deny) > 0 {
		res.addWarningf(
			"AccessControl policy (or policies) with deny rules is overridden by policy (or policies) with allow rules",
		)
	}
	return res
}

func (p *policiesCfg) addRateLimitConfig(
	policy *conf_v1.Policy,
	ownerDetails policyOwnerDetails,
	podReplicas int,
	zoneSync bool,
	context string,
	path string,
	jwtClaims jwtClaimRegistry,
) *validationResults {
	res := newValidationResults()
	rateLimit := policy.Spec.RateLimit
	polKey := fmt.Sprintf("%v/%v", policy.Namespace, policy.Name)
	l := nl.LoggerFromContext(p.Context)

	claimConflict := rateLimitJWTClaimConflict(rateLimit, ownerDetails, jwtClaims)
	if claimConflict != "" {
		// The rate limit is kept, but it keys on the authorization claim.
		res.addWarningf("RateLimit policy %s keys on a claim that collides with a JWT authorization claim and will read that claim instead: %s", polKey, claimConflict)
	}

	rlZoneName := rfc1123ToSnake(fmt.Sprintf("pol_rl_%v_%v_%v_%v_%v", policy.Namespace, policy.Name, ownerDetails.parentNamespace, ownerDetails.parentName, ownerDetails.parentType))
	if zoneSync {
		rlZoneName = fmt.Sprintf("%v_sync", rlZoneName)
	}
	if rateLimit.Condition != nil {
		lrz, warningText := generateGroupedLimitReqZone(rlZoneName, policy, podReplicas, ownerDetails, zoneSync, context, path)
		if warningText != "" {
			nl.Warn(l, warningText)
		}
		p.RateLimit.PolicyGroupMaps = append(p.RateLimit.PolicyGroupMaps, *generateLRZPolicyGroupMap(lrz))
		if rateLimit.Condition.JWT != nil && rateLimit.Condition.JWT.Claim != "" && rateLimit.Condition.JWT.Match != "" && claimConflict == "" {
			// On a conflict the variable already resolves to the authorization's claim set. A second
			// set differing only in case would be emitted as a duplicate variable.
			p.RateLimit.AuthJWTClaimSets = append(p.RateLimit.AuthJWTClaimSets, generateAuthJwtClaimSet(*rateLimit.Condition.JWT, ownerDetails))
		}
		p.RateLimit.Zones = append(p.RateLimit.Zones, lrz)
	} else {
		lrz, warningText := generateLimitReqZone(rlZoneName, policy, podReplicas, zoneSync)
		if warningText != "" {
			nl.Warn(l, warningText)
		}
		p.RateLimit.Zones = append(p.RateLimit.Zones, lrz)
	}

	p.RateLimit.Reqs = append(p.RateLimit.Reqs, generateLimitReq(rlZoneName, rateLimit))
	if len(p.RateLimit.Reqs) == 1 {
		p.RateLimit.Options = generateLimitReqOptions(rateLimit)
	} else {
		curOptions := generateLimitReqOptions(rateLimit)
		if curOptions.DryRun != p.RateLimit.Options.DryRun {
			res.addWarningf("RateLimit policy %s with limit request option dryRun='%v' is overridden to dryRun='%v' by the first policy reference in this context", polKey, curOptions.DryRun, p.RateLimit.Options.DryRun)
		}
		if curOptions.LogLevel != p.RateLimit.Options.LogLevel {
			res.addWarningf("RateLimit policy %s with limit request option logLevel='%v' is overridden to logLevel='%v' by the first policy reference in this context", polKey, curOptions.LogLevel, p.RateLimit.Options.LogLevel)
		}
		if curOptions.RejectCode != p.RateLimit.Options.RejectCode {
			res.addWarningf("RateLimit policy %s with limit request option rejectCode='%v' is overridden to rejectCode='%v' by the first policy reference in this context", polKey, curOptions.RejectCode, p.RateLimit.Options.RejectCode)
		}
	}
	return res
}

// connectionLimitZoneName returns a zone name unique to the Policy, the parent whose configuration
// file defines the zone, the referencing object, and the key.
func connectionLimitZoneName(policy *conf_v1.Policy, owner policyOwnerDetails, key string) string {
	name := fmt.Sprintf("pol_cl_%s_%s_%s_%s_%s", policy.Namespace, policy.Name, owner.parentType, owner.parentNamespace, owner.parentName)
	if owner.ownerType != "" {
		name = fmt.Sprintf("%s_%s_%s_%s", name, owner.ownerType, owner.ownerNamespace, owner.ownerName)
	}
	sum := sha256.Sum256([]byte(key))
	return name + "_" + hex.EncodeToString(sum[:])
}

func (p *policiesCfg) addConnectionLimitConfig(policy *conf_v1.Policy, ownerDetails policyOwnerDetails, podReplicas int) *validationResults {
	res := newValidationResults()
	// The CRD schema defaults key, zoneSize, rejectCode, and logLevel, so they are never empty here.
	cl := policy.Spec.ConnectionLimit
	polKey := fmt.Sprintf("%v/%v", policy.Namespace, policy.Name)
	zoneName := connectionLimitZoneName(policy, ownerDetails, cl.Key)

	connections := cl.Connections
	if cl.Scale && podReplicas > 0 {
		connections = cl.Connections / podReplicas
		if connections < 1 {
			connections = 1
			res.addWarningf("ConnectionLimit policy %s: scaling %d connections across %d replicas gives less than one connection per replica; using 1",
				polKey, cl.Connections, podReplicas)
		}
	}

	p.ConnectionLimit.Zones = append(p.ConnectionLimit.Zones, version2.LimitConnZone{Key: cl.Key, ZoneName: zoneName, ZoneSize: cl.ZoneSize})
	p.ConnectionLimit.Conns = append(p.ConnectionLimit.Conns, version2.LimitConn{ZoneName: zoneName, Connections: connections})

	options := version2.LimitConnOptions{DryRun: cl.DryRun, LogLevel: cl.LogLevel}
	if cl.RejectCode != nil {
		options.RejectCode = *cl.RejectCode
	}

	if len(p.ConnectionLimit.Conns) == 1 {
		p.ConnectionLimit.Options = options
		return res
	}
	first := p.ConnectionLimit.Options
	if options.DryRun != first.DryRun {
		res.addWarningf("ConnectionLimit policy %s with limit connection option dryRun='%v' is overridden to dryRun='%v' by the first policy reference in this context",
			polKey, options.DryRun, first.DryRun)
	}
	if options.LogLevel != first.LogLevel {
		res.addWarningf("ConnectionLimit policy %s with limit connection option logLevel='%v' is overridden to logLevel='%v' by the first policy reference in this context",
			polKey, options.LogLevel, first.LogLevel)
	}
	if options.RejectCode != first.RejectCode {
		res.addWarningf("ConnectionLimit policy %s with limit connection option rejectCode='%v' is overridden to rejectCode='%v' by the first policy reference in this context",
			polKey, options.RejectCode, first.RejectCode)
	}
	return res
}

// rateLimitJWTClaimConflict registers the rate limit's claim and returns a description if it
// collides with an authorization claim.
func rateLimitJWTClaimConflict(rateLimit *conf_v1.RateLimit, ownerDetails policyOwnerDetails, jwtClaims jwtClaimRegistry) string {
	cond := rateLimit.Condition
	if cond == nil || cond.JWT == nil || cond.JWT.Claim == "" || cond.JWT.Match == "" {
		return ""
	}
	claimSet := generateAuthJwtClaimSet(*cond.JWT, ownerDetails)
	return jwtClaims.claimRateLimit(claimSet)
}

// nolint:gocyclo
func (p *policiesCfg) addJWTAuthConfig(
	jwtAuth *conf_v1.JWTAuth,
	polKey string,
	polNamespace string,
	polName string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
	ownerDetails policyOwnerDetails,
	jwtClaims jwtClaimRegistry,
) *validationResults {
	res := newValidationResults()
	if p.JWTAuth.Auth != nil {
		res.addWarningf("Multiple jwt policies in the same context is not valid. JWT policy %s will be ignored", polKey)
		return res
	}
	if jwtAuth.Secret != "" {
		jwtSecretKey := fmt.Sprintf("%v/%v", polNamespace, jwtAuth.Secret)
		secretRef := secretRefs[secrets.RefKey(jwtSecretKey, secrets.RoleJWK)]
		if secretRef == nil {
			res.addWarningf("JWT policy %s references a secret %s that could not be resolved", polKey, jwtSecretKey)
			res.isError = true
			return res
		}
		if secretRef.Error != nil {
			res.addWarningf("JWT policy %s references an invalid secret %s: %v", polKey, jwtSecretKey, secretRef.Error)
			res.isError = true
			return res
		}

		p.JWTAuth.Auth = &version2.JWTAuth{
			Secret: secretRef.Path,
			Realm:  jwtAuth.Realm,
			Token:  jwtAuth.Token,
		}
		p.addJWTAuthorization(jwtAuth.Authorization, polKey, polNamespace, polName, ownerDetails, jwtClaims, res)
		return res
	} else if jwtAuth.JwksURI != "" {
		uri, _ := url.Parse(jwtAuth.JwksURI)

		// Handle SSL verification for JWKS
		var trustedCertPath string
		if jwtAuth.SSLVerify && jwtAuth.TrustedCertSecret != "" {
			trustedCertSecretKey := fmt.Sprintf("%s/%s", polNamespace, jwtAuth.TrustedCertSecret)
			trustedCertSecretRef := secretRefs[secrets.RefKey(trustedCertSecretKey, secrets.RoleCA)]

			// Check if secret reference exists
			if trustedCertSecretRef == nil {
				res.addWarningf("JWT policy %s references a secret %s that could not be resolved", polKey, trustedCertSecretKey)
				res.isError = true
				return res
			}

			if trustedCertSecretRef.Error != nil {
				res.addWarningf("JWT policy %s references an invalid trusted cert secret %s: %v", polKey, trustedCertSecretKey, trustedCertSecretRef.Error)
				res.isError = true
				return res
			}

			trustedCertPath = trustedCertSecretRef.Path
		}

		sslVerifyDepth := 1
		if jwtAuth.SSLVerifyDepth != nil {
			sslVerifyDepth = *jwtAuth.SSLVerifyDepth
		}

		JwksURI := &version2.JwksURI{
			JwksScheme:     uri.Scheme,
			JwksHost:       uri.Hostname(),
			JwksPort:       uri.Port(),
			JwksPath:       uri.Path,
			JwksSNIName:    jwtAuth.SNIName,
			JwksSNIEnabled: jwtAuth.SNIEnabled,
			SSLVerify:      jwtAuth.SSLVerify,
			TrustedCert:    trustedCertPath,
			SSLVerifyDepth: sslVerifyDepth,
		}

		p.JWTAuth.Auth = &version2.JWTAuth{
			Key:           polKey,
			JwksURI:       *JwksURI,
			Realm:         jwtAuth.Realm,
			Token:         jwtAuth.Token,
			KeyCache:      generateTime(jwtAuth.KeyCache),
			RefreshOnMiss: jwtAuth.RefreshOnMiss,
		}
		p.JWTAuth.JWKSEnabled = true
		p.addJWTAuthorization(jwtAuth.Authorization, polKey, polNamespace, polName, ownerDetails, jwtClaims, res)
		return res
	}
	return res
}

func (p *policiesCfg) addJWTAuthorization(
	authz *conf_v1.JWTAuthorization,
	polKey string,
	polNamespace string,
	polName string,
	ownerDetails policyOwnerDetails,
	jwtClaims jwtClaimRegistry,
	res *validationResults,
) {
	if authz == nil {
		return
	}

	generated := generateJWTAuthorization(authz, polNamespace, polName, ownerDetails)
	if conflict := jwtClaims.claimAuthorization(generated.ClaimSets); conflict != "" {
		res.addWarningf("JWT policy %s is rejected: %s", polKey, conflict)
		res.isError = true
		return
	}

	p.JWTAuth.Auth.RequireVariable = generated.RequireVariable
	p.JWTAuth.Auth.RequireErrorCode = generated.ErrorCode
	p.JWTAuth.Auth.ProxySetHeaders = generated.ProxySetHeaders
	p.JWTAuth.ClaimSets = generated.ClaimSets
	p.JWTAuth.Maps = generated.Maps
}

func (p *policiesCfg) addExternalAuthConfig(
	externalAuth *conf_v1.ExternalAuth,
	polKey string,
	polNamespace string,
	polName string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
	policyOpts policyOptions,
	ownerDetails policyOwnerDetails,
) *validationResults {
	res := newValidationResults()
	if p.ExternalAuth != nil {
		res.addWarningf("Multiple external auth policies in the same context is not valid. External auth policy %s will be ignored", polNamespace+"/"+polName)
		return res
	}

	var upstreamName string
	if ownerDetails.parentType == "ing" {
		upstreamName = fmt.Sprintf("ing_%s_%s_exauth_%s_%s",
			ownerDetails.parentNamespace, ownerDetails.parentName,
			polNamespace, polName)
	} else {
		upstreamName = fmt.Sprintf("%s_exauth_%s_%s",
			ownerDetails.parentType, polNamespace, polName)
	}
	internalPath := fmt.Sprintf("/_external_auth%s", externalAuth.AuthURI)

	p.ExternalAuth = &version2.ExternalAuth{
		URI: &version2.AuthURI{
			Service:      externalAuth.AuthServiceName,
			Upstream:     upstreamName,
			Path:         externalAuth.AuthURI,
			InternalPath: internalPath,
		},
		ServicePorts:    externalAuth.AuthServicePorts,
		SSLEnabled:      externalAuth.SSLEnabled,
		ResponseHeaders: newAuthResponseHeaders(polKey, externalAuth.AuthResponseHeaders),
	}
	if externalAuth.AuthSigninURI != "" {
		p.ExternalAuth.SigninURL = externalAuth.AuthSigninURI

		// Set the SigninRedirectBasePath to the default value, and override it if the user has specified a custom value. This is needed to ensure that the correct default path is used when the user specifies a custom signin URI but does not specify a custom signin redirect base path.
		p.ExternalAuth.SigninRedirectBasePath = DefaultSigninRedirectBasePath
		if externalAuth.AuthSigninRedirectBasePath != "" {
			p.ExternalAuth.SigninRedirectBasePath = externalAuth.AuthSigninRedirectBasePath
		}
	}
	if externalAuth.AuthSnippets != "" {
		p.ExternalAuth.Snippets = externalAuth.AuthSnippets
	}

	// Handle SSL verification for external auth
	if externalAuth.SSLEnabled && externalAuth.SSLVerify {
		sslRes := p.configureExternalAuthSSL(externalAuth, polKey, polNamespace, secretRefs, policyOpts)
		res.warnings = append(res.warnings, sslRes.warnings...)
		if sslRes.isError {
			res.isError = true
			return res
		}
	}

	return res
}

// configureExternalAuthSSL configures SSL verification settings for external auth.
func (p *policiesCfg) configureExternalAuthSSL(
	externalAuth *conf_v1.ExternalAuth,
	polKey string,
	polNamespace string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
	policyOpts policyOptions,
) *validationResults {
	res := newValidationResults()
	p.ExternalAuth.SSLVerify = true

	sslVerifyDepth := 1
	if externalAuth.SSLVerifyDepth != nil {
		sslVerifyDepth = *externalAuth.SSLVerifyDepth
	}
	p.ExternalAuth.SSLVerifyDepth = sslVerifyDepth

	trustedCertPath := policyOpts.defaultCABundle
	if externalAuth.TrustedCertSecret != "" {
		secretNS, secretName := ParseResourceReference(externalAuth.TrustedCertSecret, polNamespace)
		trustedCertSecretRefName := fmt.Sprintf("%s/%s", secretNS, secretName)
		trustedCertSecretRef := secretRefs[secrets.RefKey(trustedCertSecretRefName, secrets.RoleCA)]

		if trustedCertSecretRef == nil {
			res.addWarningf("ExternalAuth policy %s references a secret %s that could not be resolved", polKey, trustedCertSecretRefName)
			res.isError = true
			return res
		}

		if trustedCertSecretRef.Error != nil {
			res.addWarningf("ExternalAuth policy %s references an invalid trusted cert secret %s: %v", polKey, trustedCertSecretRefName, trustedCertSecretRef.Error)
			res.isError = true
			return res
		}

		trustedCertPath = trustedCertSecretRef.Path
	}
	p.ExternalAuth.SSLTrustedCert = trustedCertPath

	if externalAuth.SNIName != "" {
		p.ExternalAuth.SNIName = externalAuth.SNIName
	} else {
		svcNs, svcName := ParseServiceReference(externalAuth.AuthServiceName, polNamespace)
		p.ExternalAuth.SNIName = fmt.Sprintf("%s.%s.svc", svcName, svcNs)
	}

	return res
}

func (p *policiesCfg) addBasicAuthConfig(
	basicAuth *conf_v1.BasicAuth,
	polKey string,
	polNamespace string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
) *validationResults {
	res := newValidationResults()
	if p.BasicAuth != nil {
		res.addWarningf("Multiple basic auth policies in the same context is not valid. Basic auth policy %s will be ignored", polKey)
		return res
	}

	basicSecretKey := fmt.Sprintf("%v/%v", polNamespace, basicAuth.Secret)
	secretRef := secretRefs[secrets.RefKey(basicSecretKey, secrets.RoleHtpasswd)]
	if secretRef == nil {
		res.addWarningf("Basic Auth policy %s references a secret %s that could not be resolved", polKey, basicSecretKey)
		res.isError = true
		return res
	}
	if secretRef.Error != nil {
		res.addWarningf("Basic Auth policy %s references an invalid secret %s: %v", polKey, basicSecretKey, secretRef.Error)
		res.isError = true
		return res
	}

	p.BasicAuth = &version2.BasicAuth{
		Secret: secretRef.Path,
		Realm:  basicAuth.Realm,
	}
	return res
}

func (p *policiesCfg) addIngressMTLSConfig(
	ingressMTLS *conf_v1.IngressMTLS,
	polKey string,
	polNamespace string,
	context string,
	tls bool,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
) *validationResults {
	res := newValidationResults()
	if context != specContext {
		res.addWarningf("IngressMTLS policy %s is not allowed in the %v context", polKey, context)
		res.isError = true
		return res
	}
	if !tls {
		res.addWarningf("TLS must be enabled for IngressMTLS policy %s", polKey)
		res.isError = true
		return res
	}
	if p.IngressMTLS != nil {
		res.addWarningf("Multiple ingressMTLS policies are not allowed. IngressMTLS policy %s will be ignored", polKey)
		return res
	}

	secretKey := fmt.Sprintf("%v/%v", polNamespace, ingressMTLS.ClientCertSecret)
	secretRef := secretRefs[secrets.RefKey(secretKey, secrets.RoleCA)]
	if secretRef == nil {
		res.addWarningf("IngressMTLS policy %s references a secret %s that could not be resolved", polKey, secretKey)
		res.isError = true
		return res
	}
	if secretRef.Error != nil {
		res.addWarningf("IngressMTLS policy %s references an invalid secret %s: %v", polKey, secretKey, secretRef.Error)
		res.isError = true
		return res
	}

	verifyDepth := 1
	verifyClient := "on"
	if ingressMTLS.VerifyDepth != nil {
		verifyDepth = *ingressMTLS.VerifyDepth
	}
	if ingressMTLS.VerifyClient != "" {
		verifyClient = ingressMTLS.VerifyClient
	}

	if _, hasCrlKey := secretRef.Secret.Data[CACrlKey]; hasCrlKey && ingressMTLS.CrlFileName != "" {
		res.addWarningf("Both ca.crl in the Secret and ingressMTLS.crlFileName fields cannot be used. ca.crl in %s will be ignored and %s will be applied", secretKey, polKey)
	}

	mtls := &version2.IngressMTLS{
		ClientCert:   secretRef.Path,
		VerifyClient: verifyClient,
		VerifyDepth:  verifyDepth,
	}

	switch {
	case ingressMTLS.CrlFileName != "":
		mtls.ClientCrl = path.Join(DefaultSecretPath, path.Base(ingressMTLS.CrlFileName))
	case secretRef.CRLPath != "":
		mtls.ClientCrl = secretRef.CRLPath
	}
	p.IngressMTLS = mtls

	return res
}

func (p *policiesCfg) addEgressMTLSConfig(
	egressMTLS *conf_v1.EgressMTLS,
	polKey string,
	polNamespace string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
) *validationResults {
	res := newValidationResults()
	if p.EgressMTLS != nil {
		res.addWarningf(
			"Multiple egressMTLS policies in the same context is not valid. EgressMTLS policy %s will be ignored",
			polKey,
		)
		return res
	}

	var tlsSecretPath string

	if egressMTLS.TLSSecret != "" {
		egressTLSSecret := fmt.Sprintf("%v/%v", polNamespace, egressMTLS.TLSSecret)

		secretRef := secretRefs[secrets.RefKey(egressTLSSecret, secrets.RoleTLS)]
		if secretRef == nil {
			res.addWarningf("EgressMTLS policy %s references a secret %s that could not be resolved", polKey, egressTLSSecret)
			res.isError = true
			return res
		}
		if secretRef.Error != nil {
			res.addWarningf("EgressMTLS policy %s references an invalid secret %s: %v", polKey, egressTLSSecret, secretRef.Error)
			res.isError = true
			return res
		}

		tlsSecretPath = secretRef.Path
	}

	var trustedSecretPath string

	if egressMTLS.TrustedCertSecret != "" {
		trustedCertSecret := fmt.Sprintf("%v/%v", polNamespace, egressMTLS.TrustedCertSecret)

		secretRef := secretRefs[secrets.RefKey(trustedCertSecret, secrets.RoleCA)]
		if secretRef == nil {
			res.addWarningf("EgressMTLS policy %s references a secret %s that could not be resolved", polKey, trustedCertSecret)
			res.isError = true
			return res
		}
		if secretRef.Error != nil {
			res.addWarningf("EgressMTLS policy %s references an invalid secret %s: %v", polKey, trustedCertSecret, secretRef.Error)
			res.isError = true
			return res
		}

		trustedSecretPath = secretRef.Path
	}

	p.EgressMTLS = &version2.EgressMTLS{
		Certificate:    tlsSecretPath,
		CertificateKey: tlsSecretPath,
		Ciphers:        generateString(egressMTLS.Ciphers, "DEFAULT"),
		Protocols:      generateString(egressMTLS.Protocols, "TLSv1 TLSv1.1 TLSv1.2"),
		VerifyServer:   egressMTLS.VerifyServer,
		VerifyDepth:    generateIntFromPointer(egressMTLS.VerifyDepth, 1),
		SessionReuse:   generateBool(egressMTLS.SessionReuse, true),
		ServerName:     egressMTLS.ServerName,
		TrustedCert:    trustedSecretPath,
		SSLName:        generateString(egressMTLS.SSLName, "$proxy_host"),
	}
	return res
}

// nolint:gocyclo
func (p *policiesCfg) addOIDCConfig(
	oidc *conf_v1.OIDC,
	polKey string,
	polNamespace string,
	policyOpts policyOptions,
) *validationResults {
	secretRefs := policyOpts.secretRefs
	res := newValidationResults()
	if p.OIDC != nil {
		res.addWarningf(
			"Multiple oidc policies in the same context is not valid. OIDC policy %s will be ignored",
			polKey,
		)
		return res
	}

	if p.OIDCProvider != nil {
		res.addWarningf(
			"OIDC (NJS) policy %s conflicts with OIDCNative policy in the same context. Only one OIDC implementation can be used per context",
			polKey,
		)
		res.isError = true
		return res
	}

	var policy *version2.OIDC
	if policyOpts.oidcPolicyName != "" {
		if policyOpts.oidcPolicyName != polKey {
			res.addWarningf(
				"Only one oidc policy is allowed in a VirtualServer and its VirtualServerRoutes. Can't use %s. Use %s",
				polKey,
				policyOpts.oidcPolicyName,
			)
			res.isError = true
			return res
		}
		// Same policy seen again on a subsequent route: reuse the already-built config so that
		// location.OIDC is set to true for every route that references the policy.
		p.OIDC = policyOpts.oidcConfig
		return res
	} else {
		secretKey := fmt.Sprintf("%v/%v", polNamespace, oidc.ClientSecret)
		secretRef, ok := secretRefs[secrets.RefKey(secretKey, secrets.RoleOIDC)]
		clientSecret := []byte("")

		if ok {
			if secretRef.Error != nil && !oidc.PKCEEnable {
				res.addWarningf("OIDC policy %s references an invalid secret %s: %v", polKey, secretKey, secretRef.Error)
				res.isError = true
				return res
			} else if oidc.PKCEEnable {
				res.addWarningf("OIDC policy %s has a secret and PKCE enabled. Secrets can't be used with PKCE", polKey)
				res.isError = true
				return res
			}

			clientSecret = secretRef.Secret.Data[ClientSecretKey]
		} else if !oidc.PKCEEnable {
			res.addWarningf("Client secret is required for OIDC policy %s when not using PKCE", polKey)
			res.isError = true
			return res
		}

		redirectURI := oidc.RedirectURI
		if redirectURI == "" {
			redirectURI = "/_codexch"
		}
		postLogoutRedirectURI := oidc.PostLogoutRedirectURI
		if postLogoutRedirectURI == "" {
			postLogoutRedirectURI = "/_logout"
		}

		// Register every exact-match location oidc.tmpl renders in the
		// shared per-VS registry (see oidcNativeLocations), so an OIDCNative
		// provider on a different route of the same VS can't silently claim
		// one of these paths and produce a duplicate `location` block that
		// nginx -t would reject. redirectURI is the only one of these that's
		// user-configurable; the rest are fixed, unconditional locations in
		// oidc.tmpl regardless of any policy field -- including /_logout,
		// which is the static fallback page and is rendered even when
		// postLogoutRedirectURI is customized to a different path.
		njsLocations := []string{
			redirectURI,
			"/_jwks_uri",
			"/_token",
			"/_refresh",
			"/_token_validation",
			"/logout",
			"/front_channel_logout",
			"/_logout",
		}
		for _, path := range njsLocations {
			owner := oidcNativeLocationOwner{provider: oidcNJSOwner, role: oidcNJSRoleReserved}
			if path == redirectURI {
				owner.role = oidcNativeRoleCallback
			}
			existing, exists := policyOpts.oidcNativeLocations[path]
			if exists && existing != owner {
				res.addWarningf("OIDC policy %s uses generated location %s, which conflicts with %s", polKey, path, existing)
				res.isError = true
				return res
			}
		}
		for _, path := range njsLocations {
			if policyOpts.oidcNativeLocations == nil {
				continue
			}
			owner := oidcNativeLocationOwner{provider: oidcNJSOwner, role: oidcNJSRoleReserved}
			if path == redirectURI {
				owner.role = oidcNativeRoleCallback
			}
			policyOpts.oidcNativeLocations[path] = owner
		}

		scope := oidc.Scope
		if scope == "" {
			scope = "openid"
		}
		authExtraArgs := ""
		if oidc.AuthExtraArgs != nil {
			authExtraArgs = strings.Join(oidc.AuthExtraArgs, "&")
		}

		trustedCertPath := policyOpts.defaultCABundle
		if oidc.SSLVerify && oidc.TrustedCertSecret != "" {
			// Override default CA bundle if trusted cert secret is provided
			trustedCertSecretKey := fmt.Sprintf("%s/%s", polNamespace, oidc.TrustedCertSecret)
			trustedCertSecretRef := secretRefs[secrets.RefKey(trustedCertSecretKey, secrets.RoleCA)]

			// Check if secret reference exists
			if trustedCertSecretRef == nil {
				res.addWarningf("OIDC policy %s references a secret %s that could not be resolved", polKey, trustedCertSecretKey)
				res.isError = true
				return res
			}
			if trustedCertSecretRef.Error != nil {
				res.addWarningf("OIDC policy %s references an invalid trusted cert secret %s: %v", polKey, trustedCertSecretKey, trustedCertSecretRef.Error)
				res.isError = true
				return res
			}

			trustedCertPath = trustedCertSecretRef.Path
		}

		sslVerifyDepth := 1
		if oidc.SSLVerifyDepth != nil {
			sslVerifyDepth = *oidc.SSLVerifyDepth
		}

		policy = &version2.OIDC{
			AuthEndpoint:          oidc.AuthEndpoint,
			AuthExtraArgs:         authExtraArgs,
			TokenEndpoint:         oidc.TokenEndpoint,
			JwksURI:               oidc.JWKSURI,
			EndSessionEndpoint:    oidc.EndSessionEndpoint,
			ClientID:              oidc.ClientID,
			ClientSecret:          string(clientSecret),
			Scope:                 scope,
			RedirectURI:           redirectURI,
			PostLogoutRedirectURI: postLogoutRedirectURI,
			ZoneSyncLeeway:        generateIntFromPointer(oidc.ZoneSyncLeeway, 200),
			AccessTokenEnable:     oidc.AccessTokenEnable,
			PKCEEnable:            oidc.PKCEEnable,
			TLSVerify:             oidc.SSLVerify,
			VerifyDepth:           sslVerifyDepth,
			CAFile:                trustedCertPath,
			PolicyName:            polKey,
		}
	}

	p.OIDC = policy

	return res
}

func resolveOIDCNativeClientSecret(
	oidcNative *conf_v1.OIDCNative,
	polKey string,
	polNamespace string,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
	res *validationResults,
) (string, bool) {
	if oidcNative.ClientSecret == "" {
		return "", true
	}
	secretKey := fmt.Sprintf("%v/%v", polNamespace, oidcNative.ClientSecret)
	secretRef, ok := secretRefs[secrets.RefKey(secretKey, secrets.RoleOIDC)]
	if !ok {
		res.addWarningf("OIDCNative policy %s references a secret %s that could not be resolved", polKey, secretKey)
		res.isError = true
		return "", false
	}
	if secretRef.Error != nil {
		res.addWarningf("OIDCNative policy %s references an invalid secret %s: %v", polKey, secretKey, secretRef.Error)
		res.isError = true
		return "", false
	}
	if secretRef.Secret == nil {
		res.addWarningf("OIDCNative policy %s references an invalid secret %s: secret doesn't exist", polKey, secretKey)
		res.isError = true
		return "", false
	}

	clientSecretBytes := secretRef.Secret.Data[ClientSecretKey]

	return string(clientSecretBytes), true
}

func resolveOIDCNativeTrustedCert(
	oidcNative *conf_v1.OIDCNative,
	polKey string,
	polNamespace string,
	policyOpts policyOptions,
	res *validationResults,
) (string, string, bool) {
	trustedCertPath := policyOpts.defaultCABundle
	trustedCrlPath := ""
	if oidcNative.TrustedCertSecret == "" {
		return trustedCertPath, trustedCrlPath, true
	}

	trustedCertKey := fmt.Sprintf("%s/%s", polNamespace, oidcNative.TrustedCertSecret)
	trustedCertRef, ok := policyOpts.secretRefs[secrets.RefKey(trustedCertKey, secrets.RoleCA)]
	if !ok {
		res.addWarningf("OIDCNative policy %s references a secret %s that could not be resolved", polKey, trustedCertKey)
		res.isError = true
		return "", "", false
	}
	if trustedCertRef.Error != nil {
		res.addWarningf("OIDCNative policy %s references an invalid trusted cert secret %s: %v", polKey, trustedCertKey, trustedCertRef.Error)
		res.isError = true
		return "", "", false
	}

	trustedCertPath = trustedCertRef.Path
	trustedCrlPath = trustedCertRef.CRLPath
	return trustedCertPath, trustedCrlPath, true
}

func validateAndRegisterOIDCNativeLocations(
	polKey string,
	providerName string,
	redirectURI string,
	postLogoutURI string,
	proxyLocation string,
	policyOpts policyOptions,
	res *validationResults,
) (*version2.AuthOIDCReturnLocation, bool) {
	var postLogoutLoc *version2.AuthOIDCReturnLocation
	if postLogoutURI != "" {
		postLogoutLoc = &version2.AuthOIDCReturnLocation{
			Path:        postLogoutURI,
			DefaultType: "text/plain",
			Return: version2.Return{
				Code: 200,
				Text: oidcNativePostLogoutMessage,
			},
		}
	}

	locations := []struct {
		path string
		role string
	}{
		{path: redirectURI, role: oidcNativeRoleCallback},
		{path: postLogoutURI, role: oidcNativeRolePostLogout},
		{path: proxyLocation, role: oidcNativeRoleProxy},
	}
	for _, location := range locations {
		if location.path == "" {
			continue
		}
		owner := oidcNativeLocationOwner{provider: providerName, role: location.role}
		existing, exists := policyOpts.oidcNativeLocations[location.path]
		if !exists || existing == owner {
			continue
		}
		if location.role == oidcNativeRolePostLogout && existing.role == oidcNativeRolePostLogout {
			postLogoutLoc = nil
			continue
		}
		res.addWarningf("OIDCNative policy %s uses generated location %s, which conflicts with %s", polKey, location.path, existing)
		res.isError = true
		return nil, false
	}
	for _, location := range locations {
		if location.path == "" || policyOpts.oidcNativeLocations == nil {
			continue
		}
		if location.role == oidcNativeRolePostLogout && postLogoutLoc == nil {
			continue
		}
		policyOpts.oidcNativeLocations[location.path] = oidcNativeLocationOwner{provider: providerName, role: location.role}
	}

	return postLogoutLoc, true
}

func (p *policiesCfg) addOIDCNativeConfig(
	oidcNative *conf_v1.OIDCNative,
	polKey string,
	polNamespace string,
	ownerDetails policyOwnerDetails,
	policyOpts policyOptions,
) *validationResults {
	secretRefs := policyOpts.secretRefs
	res := newValidationResults()

	if p.OIDCProvider != nil {
		res.addWarningf(
			"Multiple oidcNative policies in the same context is not valid. OIDCNative policy %s will be ignored",
			polKey,
		)
		return res
	}

	if p.OIDC != nil {
		res.addWarningf(
			"OIDCNative policy %s conflicts with OIDC (NJS) policy in the same context. Only one OIDC implementation can be used per context",
			polKey,
		)
		res.isError = true
		return res
	}

	// Resolve client secret if specified.
	clientSecret, ok := resolveOIDCNativeClientSecret(oidcNative, polKey, polNamespace, secretRefs, res)
	if !ok {
		return res
	}

	// Resolve trusted CA cert (and optional CRL) if specified.
	trustedCertPath, trustedCrlPath, ok := resolveOIDCNativeTrustedCert(oidcNative, polKey, polNamespace, policyOpts, res)
	if !ok {
		return res
	}

	_, polName := ParseResourceReference(polKey, polNamespace)
	providerName := rfc1123ToSnake(fmt.Sprintf("oidc_%s_%s_%s_%s_%s", polNamespace, polName, ownerDetails.parentNamespace, ownerDetails.parentName, ownerDetails.parentType))

	redirectURI := oidcNative.RedirectURI
	if redirectURI == "" {
		redirectURI = fmt.Sprintf("/oidc_callback_%s", providerName)
	}

	cookieName := oidcNative.CookieName
	if cookieName == "" {
		cookieName = fmt.Sprintf("NGX_OIDC_%s", providerName)
	}

	scope := strings.ReplaceAll(oidcNative.Scope, "+", " ")
	sessionStore := fmt.Sprintf("oidc_sessions_%s", providerName)
	sync := policyOpts.zoneSync
	proxyLocation := fmt.Sprintf("/_oidc_idp_%s", providerName)

	sslName := oidcNative.SSLName

	sslVerify := true
	if oidcNative.SSLVerify != nil {
		sslVerify = *oidcNative.SSLVerify
	}
	sslVerifyDepth := 1
	if oidcNative.SSLVerifyDepth != nil {
		sslVerifyDepth = *oidcNative.SSLVerifyDepth
	}
	proxyBufferSize := oidcNative.ProxyBufferSize
	if proxyBufferSize == "" {
		proxyBufferSize = "32k"
	}

	proxyTrustedCertPath := ""
	sslTrustedCert := ""
	if sslVerify {
		sslTrustedCert = trustedCertPath
		if trustedCertPath != "" {
			proxyTrustedCertPath = trustedCertPath
		}
	}

	postLogoutLoc, ok := validateAndRegisterOIDCNativeLocations(polKey, providerName, redirectURI, oidcNative.PostLogoutRedirectURI, proxyLocation, policyOpts, res)
	if !ok {
		return res
	}

	p.OIDCProvider = &version2.OIDCProvider{
		Name:                  providerName,
		PolicyKey:             polKey,
		Issuer:                oidcNative.Issuer,
		ClientID:              oidcNative.ClientID,
		ClientSecret:          clientSecret,
		ConfigURL:             oidcNative.ConfigURL,
		Scope:                 scope,
		RedirectURI:           redirectURI,
		CookieName:            cookieName,
		ExtraAuthArgs:         oidcNative.ExtraAuthArgs,
		PKCE:                  oidcNative.PKCE,
		LogoutURI:             oidcNative.LogoutURI,
		PostLogoutURI:         oidcNative.PostLogoutRedirectURI,
		FrontChannelLogoutURI: oidcNative.FrontChannelLogoutURI,
		LogoutTokenHint:       oidcNative.LogoutTokenHint,
		SessionStore:          sessionStore,
		SessionTimeout:        oidcNative.SessionTimeout,
		Sync:                  sync,
		UserInfoEnable:        oidcNative.UserInfoEnable,
		SSLTrustedCert:        sslTrustedCert,
		SSLCrl:                trustedCrlPath,
		SSLVerify:             sslVerify,
		SSLName:               sslName,
		SSLVerifyDepth:        sslVerifyDepth,
		ProxyLocation:         proxyLocation,
		ProxyBufferSize:       proxyBufferSize,
		ProxyTrustedCertPath:  proxyTrustedCertPath,
		PostLogoutLocation:    postLogoutLoc,
	}

	return res
}

func (p *policiesCfg) addAPIKeyConfig(
	apiKey *conf_v1.APIKey,
	polKey string,
	polNamespace string,
	ownerDetails policyOwnerDetails,
	secretRefs map[secrets.SecretRefKey]*secrets.SecretReference,
) *validationResults {
	res := newValidationResults()
	if p.APIKey.Key != nil {
		res.addWarningf(
			"Multiple API Key policies in the same context is not valid. API Key policy %s will be ignored",
			polKey,
		)
		res.isError = true
		return res
	}

	secretKey := fmt.Sprintf("%v/%v", polNamespace, apiKey.ClientSecret)
	secretRef := secretRefs[secrets.RefKey(secretKey, secrets.RoleAPIKey)]
	if secretRef == nil {
		res.addWarningf("API Key %s references a secret %s that could not be resolved", polKey, secretKey)
		res.isError = true
		return res
	}
	if secretRef.Error != nil {
		res.addWarningf("API Key %s references an invalid secret %s: %v", polKey, secretKey, secretRef.Error)
		res.isError = true
		return res
	}

	p.APIKey.Clients = generateAPIKeyClients(secretRef.Secret.Data)

	mapName := fmt.Sprintf(
		"apikey_auth_client_name_%s_%s_%s",
		variableSafeName(ownerDetails.parentNamespace+"/"+ownerDetails.parentName),
		rfc1123ToSnake(ownerDetails.parentType),
		variableSafeName(strings.Split(polKey, "/")[1]),
	)
	p.APIKey.Key = &version2.APIKey{
		Header:  apiKey.SuppliedIn.Header,
		Query:   apiKey.SuppliedIn.Query,
		MapName: mapName,
	}
	p.APIKey.Enabled = true
	return res
}

// nolint:gocyclo
func (p *policiesCfg) addWAFConfig(
	ctx context.Context,
	waf *conf_v1.WAF,
	polKey string,
	polNamespace string,
	apResources *appProtectPolicyResources,
	plmEnabled bool,
) *validationResults {
	l := nl.LoggerFromContext(ctx)
	res := newValidationResults()
	if p.WAF != nil {
		res.addWarningf("Multiple WAF policies in the same context is not valid. WAF policy %s will be ignored", polKey)
		return res
	}

	if waf.Enable {
		p.WAF = &version2.WAF{Enable: "on"}
	} else {
		p.WAF = &version2.WAF{Enable: "off"}
	}

	// Under PLM, apPolicy names a PLM-compiled APPolicy whose bundle is fetched to
	// disk, so it resolves through the bundle path rather than apResources.
	usePLMPolicyBundle := plmEnabled && waf.ApPolicy != ""

	if waf.ApPolicy != "" && !plmEnabled {
		apPolKey := waf.ApPolicy
		if !nsutils.HasNamespace(apPolKey) {
			apPolKey = fmt.Sprintf("%v/%v", polNamespace, apPolKey)
		}

		if apPolPath, exists := apResources.Policies[apPolKey]; exists {
			p.WAF.ApPolicy = apPolPath
		} else {
			res.addWarningf("WAF policy %s references an invalid or non-existing App Protect policy %s", polKey, apPolKey)
			res.isError = true
			return res
		}
	}

	if waf.ApBundle != "" {
		bundlePath, err := p.BundleValidator.validate(waf.ApBundle)
		if err != nil {
			res.addWarningf("WAF policy %s references an invalid or non-existing App Protect bundle %s", polKey, bundlePath)
			res.isError = true
		}
		p.WAF.ApBundle = bundlePath
	}

	if waf.ApBundleSource != nil || usePLMPolicyBundle {
		// Bundle was written to disk by syncPolicy() before config generation runs.
		ns, name, _ := helpers.ParseNamespaceName(polKey)
		filename := wafbundle.FetchedBundleFilename(ns, name, "policy")
		bundlePath, err := p.BundleValidator.validate(filename)
		if err != nil {
			res.addWarningf("WAF policy %s: bundle not yet available (%s) — WAF inactive until bundle is fetched", polKey, filename)
			res.isError = true
		} else {
			p.WAF.ApBundle = bundlePath
		}
	}

	if waf.SecurityLog != nil && waf.SecurityLogs == nil {
		nl.Debug(l, "the field securityLog is deprecated and will be removed in future releases. Use field securityLogs instead")
		waf.SecurityLogs = append(waf.SecurityLogs, waf.SecurityLog)
	}

	if waf.SecurityLogs != nil {
		p.WAF.ApSecurityLogEnable = true
		p.WAF.ApLogConf = []string{}
		for idx, loco := range waf.SecurityLogs {
			logDest := generateString(loco.LogDest, defaultLogOutput)

			usePLMLogBundle := plmEnabled && loco.ApLogConf != ""

			if loco.ApLogConf != "" && !plmEnabled {
				logConfKey := loco.ApLogConf
				if !nsutils.HasNamespace(logConfKey) {
					logConfKey = fmt.Sprintf("%v/%v", polNamespace, logConfKey)
				}
				if logConfPath, ok := apResources.LogConfs[logConfKey]; ok {
					p.WAF.ApLogConf = append(p.WAF.ApLogConf, fmt.Sprintf("%s %s", logConfPath, logDest))
				} else {
					res.addWarningf("WAF policy %s references an invalid or non-existing log config %s", polKey, logConfKey)
					res.isError = true
				}
			}

			if loco.ApLogBundle != "" {
				logBundle, err := p.BundleValidator.validate(loco.ApLogBundle)
				if err != nil {
					res.addWarningf("WAF policy %s references an invalid or non-existing log config bundle %s", polKey, logBundle)
					res.isError = true
				} else {
					p.WAF.ApLogConf = append(p.WAF.ApLogConf, fmt.Sprintf("%s %s", logBundle, logDest))
				}
			}

			if loco.ApLogBundleSource != nil || usePLMLogBundle {
				ns, name, _ := helpers.ParseNamespaceName(polKey)
				filename := wafbundle.FetchedBundleFilename(ns, name, fmt.Sprintf("log_%d", idx))
				logBundle, err := p.BundleValidator.validate(filename)
				if err != nil {
					res.addWarningf("WAF policy %s: log bundle %d not yet available (%s) — log profile inactive", polKey, idx, filename)
					res.isError = true
				} else {
					p.WAF.ApLogConf = append(p.WAF.ApLogConf, fmt.Sprintf("%s %s", logBundle, logDest))
				}
			}
		}
	}
	return res
}

func (p *policiesCfg) addCacheConfig(
	cache *conf_v1.Cache,
	polKey string,
	ownerDetails policyOwnerDetails,
) *validationResults {
	res := newValidationResults()
	if p.Cache != nil {
		res.addWarningf("Multiple cache policies in the same context is not valid. Cache policy %s will be ignored", polKey)
		return res
	}

	p.Cache = generateCacheConfig(
		cache,
		ownerDetails,
	)
	return res
}

// generateCORSVariableName creates a unique variable name for CORS map based on VS/VSR owner details.
func generateCORSVariableName(polKey string, ownerDetails policyOwnerDetails) string {
	parentNamespace := ownerDetails.parentNamespace
	parentName := ownerDetails.parentName
	ownerNamespace := ownerDetails.ownerNamespace
	ownerName := ownerDetails.ownerName
	parentType := ownerDetails.parentType

	polNamespace, polName, ok := strings.Cut(polKey, "/")
	if !ok || polNamespace == "" || polName == "" {
		if parentNamespace == ownerNamespace && parentName == ownerName {
			return fmt.Sprintf("cors_origin_%s_%s", variableSafeName(parentNamespace+"/"+parentName), rfc1123ToSnake(parentType))
		}
		return fmt.Sprintf(
			"cors_origin_%s_%s_%s",
			variableSafeName(parentNamespace+"/"+parentName),
			rfc1123ToSnake(parentType),
			variableSafeName(ownerNamespace+"/"+ownerName),
		)
	}

	if parentNamespace == ownerNamespace && parentName == ownerName {
		return fmt.Sprintf(
			"cors_origin_%s_%s_%s",
			variableSafeName(parentNamespace+"/"+parentName),
			rfc1123ToSnake(parentType),
			variableSafeName(polKey),
		)
	}

	return fmt.Sprintf(
		"cors_origin_%s_%s_%s_%s",
		variableSafeName(parentNamespace+"/"+parentName),
		rfc1123ToSnake(parentType),
		variableSafeName(ownerNamespace+"/"+ownerName),
		variableSafeName(polKey),
	)
}

// buildOriginRegex converts a wildcard origin pattern to nginx-compatible regex
// Supports single-level wildcard subdomains: https://*.example.com -> ~^https://[^.]+\.example\.com$
func buildOriginRegex(origin string) string {
	// Global wildcard - return as-is
	if origin == "*" {
		return origin
	}

	parsedOrigin, err := url.Parse(origin)
	if err != nil {
		// Not a valid origin format, return as-is (validation should catch this)
		return origin
	}

	if parsedOrigin.Scheme != "http" && parsedOrigin.Scheme != "https" {
		// Not a valid origin format, return as-is (validation should catch this)
		return origin
	}

	if parsedOrigin.Host == "" {
		// Not a valid origin format, return as-is (validation should catch this)
		return origin
	}

	scheme := parsedOrigin.Scheme + "://"
	host := parsedOrigin.Host

	// Check for wildcard subdomain pattern
	if !strings.HasPrefix(host, "*.") {
		// For exact origins, return as-is (no regex needed)
		return origin
	}

	// Convert wildcard subdomain to regex
	domain := host[2:] // Remove "*."

	// Build regex pattern: ^https://[^.]+\.example\.com$
	// [^.]+  matches one or more characters except dots (single-level subdomain)
	// \.     escaped literal dot
	// ^...$  anchored to match full string
	return fmt.Sprintf("~^%s[^.]+\\.%s$", regexp.QuoteMeta(scheme), regexp.QuoteMeta(domain))
}

// isWildcardOrigin checks if an origin contains a wildcard subdomain pattern
func isWildcardOrigin(origin string) bool {
	if origin == "*" {
		return false // Global wildcard is handled differently
	}

	parsedOrigin, err := url.Parse(origin)
	if err != nil {
		return false
	}

	if parsedOrigin.Scheme != "http" && parsedOrigin.Scheme != "https" {
		return false
	}

	if parsedOrigin.Host == "" {
		return false
	}

	return strings.HasPrefix(parsedOrigin.Host, "*.")
}

func generateCORSOriginMap(origins []string, variableName string) *version2.Map {
	params := []version2.Parameter{{
		Value:  "default",
		Result: `""`,
	}}

	for _, origin := range origins {
		if origin == "" {
			continue
		}

		if isWildcardOrigin(origin) {
			params = append(params, version2.Parameter{
				Value:  buildOriginRegex(origin),
				Result: "$http_origin",
			})
			continue
		}

		escapedOrigin := escapeNginxString(origin)
		quotedOrigin := fmt.Sprintf(`"%s"`, escapedOrigin)
		params = append(params, version2.Parameter{
			Value:  quotedOrigin,
			Result: escapedOrigin,
		})
	}

	return &version2.Map{
		Source:     "$http_origin",
		Variable:   fmt.Sprintf("$%s", variableName),
		Parameters: params,
	}
}

func generateCORSHeaders(cors *conf_v1.CORS, originValue string) []version2.AddHeader {
	var corsHeaders []version2.AddHeader

	hasOriginValidation := len(cors.AllowOrigin) > 0 && (len(cors.AllowOrigin) != 1 || cors.AllowOrigin[0] != "*")
	if hasOriginValidation {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Vary", Value: "Origin"},
			Always: true,
		})
	}

	if originValue != "" {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Access-Control-Allow-Origin", Value: originValue},
			Always: true,
		})
	}

	if len(cors.AllowMethods) > 0 {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Access-Control-Allow-Methods", Value: escapeNginxString(strings.Join(cors.AllowMethods, ", "))},
			Always: true,
		})
	}

	if len(cors.AllowHeaders) > 0 {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Access-Control-Allow-Headers", Value: escapeNginxString(strings.Join(cors.AllowHeaders, ", "))},
			Always: true,
		})
	}

	if cors.AllowCredentials != nil {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Access-Control-Allow-Credentials", Value: fmt.Sprintf("%t", *cors.AllowCredentials)},
			Always: true,
		})
	}

	if len(cors.ExposeHeaders) > 0 {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Access-Control-Expose-Headers", Value: escapeNginxString(strings.Join(cors.ExposeHeaders, ", "))},
			Always: true,
		})
	}

	if cors.MaxAge != nil {
		corsHeaders = append(corsHeaders, version2.AddHeader{
			Header: version2.Header{Name: "Access-Control-Max-Age", Value: fmt.Sprintf("%d", *cors.MaxAge)},
			Always: true,
		})
	}

	return corsHeaders
}

func (p *policiesCfg) addCORSConfig(
	cors *conf_v1.CORS,
	polKey string,
	ownerDetails policyOwnerDetails,
) *validationResults {
	res := newValidationResults()

	var originValue string
	if len(cors.AllowOrigin) > 0 {
		if len(cors.AllowOrigin) == 1 && cors.AllowOrigin[0] == "*" {
			originValue = "*"
		} else if len(cors.AllowOrigin) == 1 && !isWildcardOrigin(cors.AllowOrigin[0]) {
			originValue = escapeNginxString(cors.AllowOrigin[0])
		} else {
			policyVarName := generateCORSVariableName(polKey, ownerDetails)
			originValue = fmt.Sprintf("$%s", policyVarName)
			p.CORSMap = generateCORSOriginMap(cors.AllowOrigin, policyVarName)
		}
	}

	p.CORSHeaders = generateCORSHeaders(cors, originValue)

	return res
}

func (p *policiesCfg) addHSTSConfig(
	hsts *conf_v1.HSTS,
	polKey string,
	context string,
	tls bool,
) *validationResults {
	res := newValidationResults()

	if context != specContext {
		res.addWarningf("HSTS policy %s is not allowed in the %v context", polKey, context)
		res.isError = true
		return res
	}

	if !tls && !hsts.BehindProxy {
		res.addWarningf("TLS must be enabled for HSTS policy %s", polKey)
		res.isError = true
		return res
	}

	if p.HSTS != nil {
		res.addWarningf("Multiple HSTS policies in the same context are not valid. HSTS policy %s will be ignored", polKey)
		return res
	}

	if hsts.MaxAge == nil {
		res.addWarningf("HSTS policy %s is missing required field maxAge", polKey)
		res.isError = true
		return res
	}

	p.HSTS = &version2.HSTS{
		MaxAge:            *hsts.MaxAge,
		IncludeSubDomains: hsts.IncludeSubDomains,
		BehindProxy:       hsts.BehindProxy,
		Preload:           hsts.Preload,
	}

	return res
}

// generatePolicies builds the configuration of the policies that one resource references.
//
// jwtClaims is VirtualServer-wide state: the caller passes the same registry to every call for
// one VirtualServer. Ingress passes nil, which accepts everything.
//
// nolint:gocyclo
func generatePolicies(
	ctx context.Context,
	ownerDetails policyOwnerDetails,
	policyRefs []conf_v1.PolicyReference,
	policies map[string]*conf_v1.Policy,
	pathContext string,
	path string,
	policyOpts policyOptions,
	bundleValidator bundleValidator,
	jwtClaims jwtClaimRegistry,
) (policiesCfg, Warnings) {
	warnings := make(Warnings)
	config := newPoliciesConfig(bundleValidator)
	config.Context = ctx

	// Register into a copy, merged back on success. A failed call renders none of its claims.
	claims := jwtClaims.fork()

	for _, p := range policyRefs {
		polNamespace := p.Namespace
		if polNamespace == "" {
			polNamespace = ownerDetails.ownerNamespace
		}

		key := fmt.Sprintf("%s/%s", polNamespace, p.Name)

		if pol, exists := policies[key]; exists {
			// Reject policy types that are not supported on Ingress resources.
			// IsPolicySupportedOnIngress is the single source of truth for the allowlist.
			// If a new resource type with a subset of supported policy types is added,
			// a matching parentType check must also be added in syncPolicy() in internal/k8s/policy.go.
			if ownerDetails.parentType == "ing" && !IsPolicySupportedOnIngress(pol) {
				warnings.AddWarningf(ownerDetails.owner, "Policy %s is not supported on Ingress resources", key)
				return policiesCfg{
					ErrorReturn: &version2.Return{Code: 500},
				}, warnings
			}
			var res *validationResults
			switch {
			case pol.Spec.AccessControl != nil:
				res = config.addAccessControlConfig(pol.Spec.AccessControl)
			case pol.Spec.RateLimit != nil:
				res = config.addRateLimitConfig(
					pol,
					ownerDetails,
					policyOpts.replicas,
					policyOpts.zoneSync,
					pathContext,
					path,
					claims,
				)
			case pol.Spec.ConnectionLimit != nil:
				res = config.addConnectionLimitConfig(pol, ownerDetails, policyOpts.replicas)
			case pol.Spec.JWTAuth != nil:
				res = config.addJWTAuthConfig(pol.Spec.JWTAuth, key, polNamespace, p.Name, policyOpts.secretRefs, ownerDetails, claims)
			case pol.Spec.ExternalAuth != nil:
				res = config.addExternalAuthConfig(pol.Spec.ExternalAuth, key, polNamespace, p.Name, policyOpts.secretRefs, policyOpts, ownerDetails)
			case pol.Spec.BasicAuth != nil:
				res = config.addBasicAuthConfig(pol.Spec.BasicAuth, key, polNamespace, policyOpts.secretRefs)
			case pol.Spec.IngressMTLS != nil:
				res = config.addIngressMTLSConfig(
					pol.Spec.IngressMTLS,
					key,
					polNamespace,
					pathContext,
					policyOpts.tls,
					policyOpts.secretRefs,
				)
			case pol.Spec.EgressMTLS != nil:
				res = config.addEgressMTLSConfig(pol.Spec.EgressMTLS, key, polNamespace, policyOpts.secretRefs)
			case pol.Spec.OIDC != nil:
				res = config.addOIDCConfig(pol.Spec.OIDC, key, polNamespace, policyOpts)
			case pol.Spec.OIDCNative != nil:
				res = config.addOIDCNativeConfig(pol.Spec.OIDCNative, key, polNamespace, ownerDetails, policyOpts)
			case pol.Spec.APIKey != nil:
				res = config.addAPIKeyConfig(pol.Spec.APIKey, key, polNamespace, ownerDetails, policyOpts.secretRefs)
			case pol.Spec.WAF != nil:
				res = config.addWAFConfig(ctx, pol.Spec.WAF, key, polNamespace, policyOpts.apResources, policyOpts.plmEnabled)
			case pol.Spec.Cache != nil:
				res = config.addCacheConfig(pol.Spec.Cache, key, ownerDetails)
			case pol.Spec.CORS != nil:
				res = config.addCORSConfig(pol.Spec.CORS, key, ownerDetails)
			case pol.Spec.HSTS != nil:
				res = config.addHSTSConfig(pol.Spec.HSTS, key, pathContext, policyOpts.tls)
			default:
				res = newValidationResults()
			}
			for _, msg := range res.warnings {
				warnings.AddWarning(ownerDetails.owner, msg)
			}
			if res.isError {
				return policiesCfg{
					ErrorReturn: &version2.Return{Code: 500},
				}, warnings
			}
		} else {
			warnings.AddWarningf(ownerDetails.owner, "Policy %s is missing or invalid", key)
			return policiesCfg{
				ErrorReturn: &version2.Return{Code: 500},
			}, warnings
		}
	}

	if len(config.RateLimit.PolicyGroupMaps) > 0 {
		for _, v := range generateLRZGroupMaps(config.RateLimit.Zones) {
			if hasDuplicateMapDefaults(v) {
				warnings.AddWarningf(ownerDetails.owner, "Tiered rate-limit Policies on [%v/%v] contain conflicting default values", ownerDetails.ownerNamespace, ownerDetails.ownerName)
				return policiesCfg{
					ErrorReturn: &version2.Return{Code: 500},
				}, warnings
			}
			config.RateLimit.GroupMaps = append(config.RateLimit.GroupMaps, *v)
		}
	}

	jwtClaims.merge(claims)

	return *config, warnings
}

func generateAPIKeyClients(secretData map[string][]byte) []apiKeyClient {
	var clients []apiKeyClient
	for clientID, apiKey := range secretData {

		h := sha256.New()
		h.Write(apiKey)
		sha256Hash := hex.EncodeToString(h.Sum(nil))
		clients = append(clients, apiKeyClient{ClientID: clientID, HashedKey: sha256Hash}) //
	}
	return clients
}

func generateLimitReq(zoneName string, rateLimitPol *conf_v1.RateLimit) version2.LimitReq {
	var limitReq version2.LimitReq

	limitReq.ZoneName = zoneName

	if rateLimitPol.Burst != nil {
		limitReq.Burst = *rateLimitPol.Burst
	}
	if rateLimitPol.Delay != nil {
		limitReq.Delay = *rateLimitPol.Delay
	}

	limitReq.NoDelay = generateBool(rateLimitPol.NoDelay, false)
	if limitReq.NoDelay {
		limitReq.Delay = 0
	}

	return limitReq
}

func generateLimitReqZone(zoneName string, policy *conf_v1.Policy, podReplicas int, zoneSync bool) (version2.LimitReqZone, string) {
	rateLimitPol := policy.Spec.RateLimit
	rate := rateLimitPol.Rate
	warningText := ""

	if rateLimitPol.Scale {
		if zoneSync {
			warningText = fmt.Sprintf("Policy %s/%s: both zone sync and rate limit scale are enabled, the rate limit scale value will not be used.", policy.Namespace, policy.Name)
		} else {
			rate = scaleRatelimit(rateLimitPol.Rate, podReplicas)
		}
	}
	return version2.LimitReqZone{
		ZoneName: zoneName,
		Key:      rateLimitPol.Key,
		ZoneSize: rateLimitPol.ZoneSize,
		Rate:     rate,
		Sync:     zoneSync,
	}, warningText
}

func generateGroupedLimitReqZone(
	zoneName string,
	policy *conf_v1.Policy,
	podReplicas int,
	ownerDetails policyOwnerDetails,
	zoneSync bool,
	context string,
	path string,
) (version2.LimitReqZone, string) {
	rateLimitPol := policy.Spec.RateLimit
	rate := rateLimitPol.Rate
	warningText := ""

	if rateLimitPol.Scale {
		if zoneSync {
			warningText = fmt.Sprintf("Policy %s/%s: both zone sync and rate limit scale are enabled, the rate limit scale value will not be used.", policy.Namespace, policy.Name)
		} else {
			rate = scaleRatelimit(rateLimitPol.Rate, podReplicas)
		}
	}
	lrz := version2.LimitReqZone{
		ZoneName: zoneName,
		Key:      rateLimitPol.Key,
		ZoneSize: rateLimitPol.ZoneSize,
		Rate:     rate,
		Sync:     zoneSync,
	}

	encoder := base64.URLEncoding.WithPadding(base64.NoPadding)
	encPath := encoder.EncodeToString([]byte(path))
	if rateLimitPol.Condition != nil && rateLimitPol.Condition.JWT != nil {
		lrz.GroupValue = rateLimitPol.Condition.JWT.Match
		lrz.PolicyValue = fmt.Sprintf(
			"rl_%s_%s_%s_match_%s",
			ownerDetails.parentNamespace,
			ownerDetails.parentName,
			ownerDetails.parentType,
			strings.ToLower(rateLimitPol.Condition.JWT.Match),
		)

		lrz.GroupVariable = rfc1123ToSnake(fmt.Sprintf(
			"$rl_%s_%s_group_%s_%s_%s",
			variableSafeName(ownerDetails.parentNamespace+"/"+ownerDetails.parentName),
			ownerDetails.parentType,
			strings.ToLower(
				strings.Join(
					strings.Split(rateLimitPol.Condition.JWT.Claim, "."), "_",
				),
			),
			context,
			encPath,
		))
		lrz.Key = "$" + variableSafeName(zoneName)
		lrz.PolicyResult = rateLimitPol.Key
		lrz.GroupDefault = rateLimitPol.Condition.Default
		lrz.GroupSource = generateAuthJwtClaimSetVariable(rateLimitPol.Condition.JWT.Claim, ownerDetails)
	}
	if rateLimitPol.Condition != nil && rateLimitPol.Condition.Variables != nil && len(*rateLimitPol.Condition.Variables) > 0 {
		variable := (*rateLimitPol.Condition.Variables)[0]
		lrz.GroupValue = fmt.Sprintf("\"%s\"", variable.Match)
		lrz.PolicyValue = rfc1123ToSnake(fmt.Sprintf(
			"rl_%s_%s_%s_match_%s",
			ownerDetails.parentNamespace,
			ownerDetails.parentName,
			ownerDetails.parentType,
			strings.ToLower(policy.Name),
		))

		lrz.GroupVariable = rfc1123ToSnake(fmt.Sprintf(
			"$rl_%s_%s_variable_%s_%s_%s",
			variableSafeName(ownerDetails.parentNamespace+"/"+ownerDetails.parentName),
			ownerDetails.parentType,
			strings.ReplaceAll(variable.Name, "$", ""),
			context,
			encPath,
		))
		lrz.Key = "$" + variableSafeName(zoneName)
		lrz.PolicyResult = rateLimitPol.Key
		lrz.GroupDefault = rateLimitPol.Condition.Default
		lrz.GroupSource = variable.Name
	}

	return lrz, warningText
}

func generateLRZGroupMaps(rlzs []version2.LimitReqZone) map[string]*version2.Map {
	m := make(map[string]*version2.Map)

	for _, lrz := range rlzs {
		if lrz.GroupVariable != "" {
			s := &version2.Map{
				Source:   lrz.GroupSource,
				Variable: lrz.GroupVariable,
				Parameters: []version2.Parameter{
					{
						Value:  lrz.GroupValue,
						Result: lrz.PolicyValue,
					},
				},
			}
			if lrz.GroupDefault {
				s.Parameters = append(s.Parameters, version2.Parameter{
					Value:  "default",
					Result: lrz.PolicyValue,
				})
			}
			if _, ok := m[lrz.GroupVariable]; ok {
				s.Parameters = append(s.Parameters, m[lrz.GroupVariable].Parameters...)
			}
			m[lrz.GroupVariable] = s
		}
	}

	return m
}

func generateLRZPolicyGroupMap(lrz version2.LimitReqZone) *version2.Map {
	defaultParam := version2.Parameter{
		Value:  "default",
		Result: "''",
	}

	params := []version2.Parameter{defaultParam}
	params = append(params, version2.Parameter{
		Value: lrz.PolicyValue,
		// Result needs prefixing with a value here, otherwise the zone key may end up being an empty value
		//   and the default rate limit would not be applied
		Result: fmt.Sprintf("Val%s", lrz.PolicyResult),
	})
	return &version2.Map{
		Source:     lrz.GroupVariable,
		Variable:   "$" + variableSafeName(lrz.ZoneName),
		Parameters: params,
	}
}

func generateLimitReqOptions(rateLimitPol *conf_v1.RateLimit) version2.LimitReqOptions {
	return version2.LimitReqOptions{
		DryRun:     generateBool(rateLimitPol.DryRun, false),
		LogLevel:   generateString(rateLimitPol.LogLevel, "error"),
		RejectCode: generateIntFromPointer(rateLimitPol.RejectCode, 503),
	}
}

func generateAuthJwtClaimSet(jwtCondition conf_v1.JWTCondition, owner policyOwnerDetails) version2.AuthJWTClaimSet {
	return version2.AuthJWTClaimSet{
		Variable: generateAuthJwtClaimSetVariable(jwtCondition.Claim, owner),
		Claim:    generateAuthJwtClaimSetClaim(jwtCondition.Claim),
	}
}

func generateAuthJwtClaimSetVariable(claim string, ownerDetails policyOwnerDetails) string {
	return "$" + jwtVariableSafe(fmt.Sprintf(
		"jwt_%v_%v_%v",
		variableSafeName(ownerDetails.parentNamespace+"/"+ownerDetails.parentName),
		ownerDetails.parentType,
		claim,
	))
}

func generateAuthJwtClaimSetClaim(claim string) string {
	return strings.Join(strings.Split(claim, "."), " ")
}

func generateCacheConfig(cache *conf_v1.Cache, ownerDetails policyOwnerDetails) *version2.Cache {
	parentNamespace := ownerDetails.parentNamespace
	parentName := ownerDetails.parentName
	ownerNamespace := ownerDetails.ownerNamespace
	ownerName := ownerDetails.ownerName
	parentType := ownerDetails.parentType

	// Create unique zone name including VS namespace/name and owner namespace/name for policy reuse
	// This ensures that the same cache policy can be safely reused across different VS/VSR
	var uniqueZoneName string
	if parentNamespace == ownerNamespace && parentName == ownerName {
		// Policy is applied directly to VirtualServer, use VS namespace/name only
		uniqueZoneName = fmt.Sprintf("%s_%s_%s_%s", parentNamespace, parentName, parentType, cache.CacheZoneName)
	} else {
		// Policy is applied to VirtualServerRoute, include both VS and owner info
		uniqueZoneName = fmt.Sprintf("%s_%s_%s_%s_%s_%s", parentNamespace, parentName, parentType, ownerNamespace, ownerName, cache.CacheZoneName)
	}

	// Set cache key with default if not provided
	cacheKey := "$scheme$proxy_host$request_uri"
	if cache.CacheKey != "" {
		cacheKey = cache.CacheKey
	}

	cacheConfig := &version2.Cache{
		ZoneName:              uniqueZoneName,
		Time:                  cache.Time,
		Valid:                 make(map[string]string),
		AllowedMethods:        cache.AllowedMethods,
		CachePurgeAllow:       cache.CachePurgeAllow,
		ZoneSize:              cache.CacheZoneSize,
		OverrideUpstreamCache: cache.OverrideUpstreamCache,
		Levels:                cache.Levels, // Pass Levels from Cache to CacheZone
		Inactive:              cache.Inactive,
		UseTempPath:           cache.UseTempPath,
		MaxSize:               cache.MaxSize,
		MinFree:               cache.MinFree,
		CacheKey:              cacheKey,
		CacheUseStale:         cache.CacheUseStale,
		CacheRevalidate:       cache.CacheRevalidate,
		CacheBackgroundUpdate: cache.CacheBackgroundUpdate,
		CacheMinUses:          cache.CacheMinUses,
	}

	// Map lock fields
	if cache.Lock != nil {
		cacheConfig.CacheLock = cache.Lock.Enable
		cacheConfig.CacheLockTimeout = cache.Lock.Timeout
		cacheConfig.CacheLockAge = cache.Lock.Age
	}

	// Map manager fields
	if cache.Manager != nil {
		cacheConfig.ManagerFiles = cache.Manager.Files
		cacheConfig.ManagerSleep = cache.Manager.Sleep
		cacheConfig.ManagerThreshold = cache.Manager.Threshold
	}

	// Map conditions
	if cache.Conditions != nil {
		cacheConfig.NoCacheConditions = cache.Conditions.NoCache
		cacheConfig.CacheBypassConditions = cache.Conditions.Bypass
	}

	// Convert allowed codes to proxy_cache_valid entries
	for _, code := range cache.AllowedCodes {
		if cache.Time != "" {
			if code.Type == intstr.String {
				// Handle the "any" string case
				cacheConfig.Valid[code.StrVal] = cache.Time
			} else {
				// Handle integer status codes
				cacheConfig.Valid[fmt.Sprintf("%d", code.IntVal)] = cache.Time
			}
		}
	}

	return cacheConfig
}

func rfc1123ToSnake(rfc1123String string) string {
	return strings.ReplaceAll(rfc1123String, "-", "_")
}

// variableSafeName converts a "namespace/name" key or a name for use in an NGINX variable name, where
// '.' would end the variable. Dotted names get a hash suffix so that "cafe.v1" stays distinct from
// "cafe-v1" and, because the suffix ends in '_', from "cafe-v1-<hash>".
func variableSafeName(name string) string {
	safe := strings.ReplaceAll(rfc1123ToSnake(name), "/", "_")
	if !strings.Contains(safe, ".") {
		return safe
	}
	sum := sha256.Sum256([]byte(name))
	return strings.ReplaceAll(safe, ".", "_") + "_" + hex.EncodeToString(sum[:4]) + "_"
}
