# Policy

**Group:** `k8s.nginx.org`  
**Version:** `v1`  
**Kind:** `Policy`  
**Scope:** `Namespaced`

## Description

The `Policy` resource defines a security policy for `VirtualServer` and `VirtualServerRoute` resources. It allows you to apply various policies such as access control, authentication, rate limiting, and WAF protection.

## Spec Fields

The `.spec` object supports the following fields:

| Field | Type | Description |
|---|---|---|
| `accessControl` | `object` | The access control policy based on the client IP address. |
| `accessControl.allow` | `array[string]` | Configuration field. |
| `accessControl.deny` | `array[string]` | Configuration field. |
| `apiKey` | `object` | The API Key policy configures NGINX to authorize requests which provide a valid API Key in a specified header or query param. |
| `apiKey.clientSecret` | `string` | The name of a Kubernetes secret in the Policy namespace. A secret of the type Opaque is recommended. The secret is resolved with the APIKey role; each data key is a client ID and its value is that client API key. Can contain text, variables, or a combination of them. Accepted variables are $http_, $arg_, $cookie_. |
| `apiKey.suppliedIn` | `object` | The location of the API Key. For example, $http_auth, $arg_apikey, $cookie_auth. Accepted variables are $http_, $arg_, $cookie_. |
| `apiKey.suppliedIn.header` | `array[string]` | The location of the API Key as a request header. For example, $http_auth. Accepted variables are $http_. |
| `apiKey.suppliedIn.query` | `array[string]` | The location of the API Key as a query param. For example, $arg_apikey. Accepted variables are $arg_. |
| `basicAuth` | `object` | The basic auth policy configures NGINX to authenticate client requests using HTTP Basic authentication credentials. |
| `basicAuth.realm` | `string` | The realm for the basic authentication. |
| `basicAuth.secret` | `string` | The name of the Kubernetes secret that stores the Htpasswd configuration. It must be in the same namespace as the Policy resource. A secret of type Opaque is recommended. The secret is resolved with the Htpasswd role and must store the configuration under the htpasswd key. |
| `cache` | `object` | The Cache Key defines a cache policy for proxy caching |
| `cache.allowedCodes` | `array` | AllowedCodes defines which HTTP response codes should be cached. Accepts either: - The string "any" to cache all response codes (must be the only element) - A list of HTTP status codes as integers (100-599) Examples: ["any"], [200, 301, 404], [200]. Invalid: ["any", 200] (cannot mix "any" with specific codes). |
| `cache.allowedMethods` | `array[string]` | AllowedMethods defines which HTTP methods should be cached. Only "GET", "HEAD", and "POST" are supported by NGINX proxy_cache_methods directive. GET and HEAD are always cached by default even if not specified. Maximum of 3 items allowed. Examples: ["GET"], ["GET", "HEAD", "POST"]. Invalid methods: PUT, DELETE, PATCH, etc. |
| `cache.cacheBackgroundUpdate` | `boolean` | CacheBackgroundUpdate allows starting a background subrequest to update an expired cache item (proxy_cache_background_update). A stale cached response is returned to the client while the cache is being updated. |
| `cache.cacheKey` | `string` | CacheKey defines a key for caching (proxy_cache_key). By default, close to "$scheme$proxy_host$uri$is_args$args". Must not contain command execution patterns: $(, `, ;, &&, || |
| `cache.cacheMinUses` | `integer` | CacheMinUses sets the number of requests after which the response will be cached (proxy_cache_min_uses). |
| `cache.cachePurgeAllow` | `array[string]` | CachePurgeAllow defines IP addresses or CIDR blocks allowed to purge cache. This feature is only available in NGINX Plus. Examples: ["192.168.1.100", "10.0.0.0/8", "::1"]. Invalid in NGINX OSS (will be ignored). |
| `cache.cacheRevalidate` | `boolean` | CacheRevalidate enables revalidation of expired cache items using conditional requests (proxy_cache_revalidate). Uses "If-Modified-Since" and "If-None-Match" header fields. |
| `cache.cacheUseStale` | `array[string]` | CacheUseStale determines in which cases a stale cached response can be used (proxy_cache_use_stale). Valid parameters: error, timeout, invalid_header, updating, http_500, http_502, http_503, http_504, http_403, http_404, http_429, off. |
| `cache.cacheZoneName` | `string` | CacheZoneName defines the name of the cache zone. Must start with a lowercase letter, followed by alphanumeric characters or underscores, and end with an alphanumeric character. Single lowercase letters are also allowed. Examples: "cache", "my_cache", "cache1". |
| `cache.cacheZoneSize` | `string` | CacheZoneSize defines the size of the cache zone. Must be a number followed by a size unit: 'k' or 'K' for kilobytes, 'm' or 'M' for megabytes, or 'g' or 'G' for gigabytes. Examples: "10m", "1g", "512k". |
| `cache.conditions` | `object` | Conditions defines when responses should not be cached or taken from cache. |
| `cache.conditions.bypass` | `array[string]` | Bypass defines conditions under which the response will not be taken from a cache (proxy_cache_bypass). If at least one value of the string parameters is not empty and is not equal to "0" then the response will not be taken from the cache. |
| `cache.conditions.noCache` | `array[string]` | NoCache defines conditions under which the response will not be saved to a cache (proxy_no_cache). If at least one value of the string parameters is not empty and is not equal to "0" then the response will not be saved. |
| `cache.inactive` | `string` | Inactive sets the time after which cached data that are not accessed get removed from the cache (inactive parameter). By default, inactive is set to 10 minutes. |
| `cache.levels` | `string` | Levels defines the cache directory hierarchy levels for storing cached files. Must be in format "X:Y" or "X:Y:Z" where X, Y, Z are either 1 or 2. This controls the number of subdirectory levels and their name lengths. Examples: "1:2", "2:2", "1:2:2". Invalid: "3:1", "1:3", "1:2:3". |
| `cache.lock` | `object` | Lock configures cache locking to prevent multiple identical requests from populating the same cache element simultaneously. |
| `cache.lock.age` | `string` | Age sets the maximum time a cache lock can be held (proxy_cache_lock_age). If the last request passed to the proxied server for populating a new cache element has not completed for the specified time, one more request may be passed. |
| `cache.lock.enable` | `boolean` | Enable sets whether cache locking is enabled (proxy_cache_lock). When enabled, only one request at a time will be allowed to populate a new cache element according to the proxy_cache_key. |
| `cache.lock.timeout` | `string` | Timeout sets a timeout for proxy_cache_lock. When the time expires, the request will be passed to the proxied server, however, the response will not be cached. |
| `cache.manager` | `object` | Manager configures the cache manager process parameters (manager_files, manager_sleep, manager_threshold). |
| `cache.manager.files` | `integer` | Files sets the maximum number of files that will be deleted in one iteration by the cache manager. During one iteration no more than manager_files items are deleted (by default, 100). |
| `cache.manager.sleep` | `string` | Sleep sets the pause between cache manager iterations. Between iterations, a pause configured by manager_sleep (by default, 50 milliseconds) is made. |
| `cache.manager.threshold` | `string` | Threshold sets the maximum duration of one cache manager iteration. The duration of one iteration is limited by manager_threshold (by default, 200 milliseconds). |
| `cache.maxSize` | `string` | MaxSize sets the maximum cache size (max_size parameter). When the size is exceeded, the cache manager removes the least recently used data. |
| `cache.minFree` | `string` | MinFree sets the minimum amount of free space required on the file system with cache (min_free parameter). When there is not enough free space, the cache manager removes the least recently used data. |
| `cache.overrideUpstreamCache` | `boolean` | OverrideUpstreamCache controls whether to override upstream cache headers (using proxy_ignore_headers directive). When true, NGINX will ignore cache-related headers from upstream servers like Cache-Control, Expires, etc. Default: false. |
| `cache.time` | `string` | Time defines the default cache time. Required when allowedCodes is specified. Must be a number followed by a time unit: 's' for seconds, 'm' for minutes, 'h' for hours, 'd' for days. Examples: "30s", "5m", "1h", "2d". |
| `cache.useTempPath` | `boolean` | UseTempPath controls whether temporary files and the cache are put on different file systems (use_temp_path parameter). If set to false, temporary files will be put directly in the cache directory (use_temp_path=off). Default: false (use_temp_path=off, which puts temp files directly in cache directory for better performance). |
| `connectionLimit` | `object` | The connection limit policy limits the number of requests in progress at the same time per a defined key. |
| `connectionLimit.connections` | `integer` | The maximum number of requests in progress at the same time for each value of the key. |
| `connectionLimit.dryRun` | `boolean` | Enables dry-run mode: requests over the limit are logged but not rejected. |
| `connectionLimit.key` | `string` | The key that decides which requests share a counter: literal text and variables written as ${name}. Accepted variables are ${binary_remote_addr}, ${request_uri}, ${uri}, ${args}, ${request_method}, ${arg_<name>}, ${http_<name>}, and ${cookie_<name>}. It can be at most 255 bytes long, because NGINX does not limit a request whose key value is longer than 255 bytes and logs an error instead. The default is ${binary_remote_addr}. |
| `connectionLimit.logLevel` | `string` | The level at which rejected requests are logged. The default is error. Allowed values: `"info"`, `"notice"`, `"warn"`, `"error"`. |
| `connectionLimit.rejectCode` | `integer` | The status code returned for rejected requests. The default is 503. |
| `connectionLimit.scale` | `boolean` | Divides connections by the number of NGINX Ingress Controller replicas. |
| `connectionLimit.zoneSize` | `string` | The size of the shared memory zone, in bytes or with a k, K, m, or M suffix. It must be at least eight memory pages, for example 32k with 4 KiB pages. The default is 10m. |
| `cors` | `object` | The CORS policy configures Cross-Origin Resource Sharing headers |
| `cors.allowCredentials` | `boolean` | AllowCredentials indicates whether the response to the request can be exposed when the credentials flag is true. When used as part of a response to a preflight request, this indicates whether the actual request can be made using credentials. |
| `cors.allowHeaders` | `array[string]` | AllowHeaders defines the headers that are allowed in cross-origin requests. Common safe headers: ["Accept", "Accept-Language", "Content-Language", "Content-Type"] Custom headers: ["Authorization", "X-Requested-With", "X-Custom-Header"] |
| `cors.allowMethods` | `array[string]` | AllowMethods defines the HTTP methods that are allowed for cross-origin requests. |
| `cors.allowOrigin` | `array[string]` | AllowOrigin defines the origins that are allowed to make cross-origin requests. Can be exact domains, single wildcards, or "*" for all origins. Examples: ["https://example.com", "https://*.mydomain.com", "*"] Security: When allowCredentials is true, wildcard "*" is not allowed per CORS specification. The server must specify explicit origins for credentialed requests. |
| `cors.exposeHeaders` | `array[string]` | ExposeHeaders defines the headers that browsers are allowed to access. Use this field to expose additional custom headers to the browser. Example: ["X-Total-Count", "X-Page-Size", "X-RateLimit-Remaining"] Note: Set-Cookie headers cannot be exposed via CORS per official MDN specification. |
| `cors.maxAge` | `integer` | MaxAge defines how long (in seconds) the results of a preflight request can be cached. Default: 86400 (24 hours). Maximum recommended value is 86400 (24 hours). |
| `egressMTLS` | `object` | The EgressMTLS policy configures upstreams authentication and certificate verification. |
| `egressMTLS.ciphers` | `string` | Specifies the enabled ciphers for requests to an upstream HTTPS server. The default is DEFAULT. |
| `egressMTLS.protocols` | `string` | Specifies the protocols for requests to an upstream HTTPS server. The default is TLSv1 TLSv1.1 TLSv1.2. |
| `egressMTLS.serverName` | `boolean` | Enables passing of the server name through Server Name Indication extension. |
| `egressMTLS.sessionReuse` | `boolean` | Enables reuse of SSL sessions to the upstreams. The default is true. |
| `egressMTLS.sslName` | `string` | Allows overriding the server name used to verify the certificate of the upstream HTTPS server. |
| `egressMTLS.tlsSecret` | `string` | The name of the Kubernetes secret that stores the TLS certificate and key. It must be in the same namespace as the Policy resource. A secret of the type kubernetes.io/tls or Opaque is recommended. The secret is resolved with the TLS role and must store the certificate chain under tls.crt key and matching private key under the tls.key key. |
| `egressMTLS.trustedCertSecret` | `string` | The name of the Kubernetes secret that stores the CA certificate. It must be in the same namespace as the Policy resource. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `egressMTLS.verifyDepth` | `integer` | Sets the verification depth in the proxied HTTPS server certificates chain. The default is 1. |
| `egressMTLS.verifyServer` | `boolean` | Enables verification of the upstream HTTPS server certificate. |
| `externalAuth` | `object` | The ExternalAuth policy configures NGINX to authenticate client requests using an external authentication server, which can be used for example with the oauth2-proxy or any custom authentication server. |
| `externalAuth.authResponseHeaders` | `array[string]` | AuthResponseHeaders lists headers of the external authentication server's response that are passed to the backend after the server allows a request with a 2xx response. The server's value replaces a header of the same name from the client or from other configuration, and a listed header that the server does not return is removed. Names contain letters, digits, and hyphens, have at most 46 characters, and must be unique, ignoring case. At most 32 names are allowed. Host, Connection, Proxy-Connection, Content-Length, Transfer-Encoding, TE, Keep-Alive, Expect, Upgrade, X-Real-IP, X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Port, and X-Forwarded-Proto are not allowed. |
| `externalAuth.authServiceName` | `string` | AuthServiceName is the name of the Kubernetes service to which the request will be sent for authentication. It can be in the same namespace as the Policy resource or in a different namespace. If the service is in a different namespace, it should be specified in the format <namespace>/<service>. For example, auth-service or auth-namespace/auth-service. |
| `externalAuth.authServicePorts` | `array[integer]` | AuthServicePorts are the ports of the Kubernetes service to which requests will be sent for authentication. If not specified, the ports will be looked up from the service definition. This field is only required if the user wants to choose a specific port from the service definition, otherwise the first port will be used by default. |
| `externalAuth.authSigninRedirectBasePath` | `string` | AuthSigninRedirectBasePath is the base path for the NGINX location block that handles sign-in redirect requests from the external authentication server. For example, oauth2-proxy expects /oauth2. If not specified, defaults to /oauth2. |
| `externalAuth.authSigninURI` | `string` | AuthSigninURI is the URI which requests will be redirected to if the external authentication server determines that the client needs to be authenticated. This is typically used when the external authentication server is an oauth2-proxy or any custom authentication server that requires redirection for authentication. The URI is a relative URI, for example /signin. |
| `externalAuth.authSnippets` | `string` | AuthSnippets can be used to add custom configuration snippets to the location block of the external authentication configuration. This can be used for example to add additional headers to the request sent to the external authentication server, or to configure additional parameters for the auth_request module. The content of this field will be added as-is to the location block, so it must be a valid NGINX configuration snippet. |
| `externalAuth.authURI` | `string` | AuthURI is the URI of the external authentication server to which the request will be sent for authentication. The URI is a relative URI, for example /auth. |
| `externalAuth.sniName` | `string` | SNIName sets the server name used for SNI and certificate verification when connecting to the external authentication server over TLS. If not specified, defaults to <service-name>.<namespace>.svc derived from authServiceName. |
| `externalAuth.sslEnabled` | `boolean` | SSLEnabled enables HTTPS when proxying requests to the external authentication server. Default is false. |
| `externalAuth.sslVerify` | `boolean` | SSLVerify enables verification of the external authentication server's SSL certificate. Default is false. |
| `externalAuth.sslVerifyDepth` | `integer` | SSLVerifyDepth sets the verification depth in the external authentication server certificates chain. Default is 1. |
| `externalAuth.trustedCertSecret` | `string` | TrustedCertSecret is the name of the Kubernetes secret that stores the CA certificate for external authentication server certificate verification. It can be in the same namespace as the Policy resource or in a different namespace specified as <namespace>/<secret>. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `hsts` | `object` | The HSTS policy configures HTTP Strict Transport Security headers |
| `hsts.behindProxy` | `boolean` | BehindProxy configures NGINX to set the HSTS header based on the X-Forwarded-Proto request header rather than the $https variable. |
| `hsts.includeSubDomains` | `boolean` | IncludeSubDomains extends the HSTS policy to all subdomains of the host. |
| `hsts.maxAge` | `integer` | MaxAge defines how long (in seconds) the browser should cache and enforce the HSTS policy. |
| `hsts.preload` | `boolean` | Preload indicates that the domain should be included in browsers' HSTS preload lists. |
| `ingressClassName` | `string` | Specifies which instance of NGINX Ingress Controller must handle the Policy resource. |
| `ingressMTLS` | `object` | The IngressMTLS policy configures client certificate verification. |
| `ingressMTLS.clientCertSecret` | `string` | The name of the Kubernetes secret that stores the CA certificate. It must be in the same namespace as the Policy resource. A secret of type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `ingressMTLS.crlFileName` | `string` | The file name of the Certificate Revocation List. NGINX Ingress Controller will look for this file in /etc/nginx/secrets |
| `ingressMTLS.verifyClient` | `string` | Verification for the client. Possible values are "on", "off", "optional", "optional_no_ca". The default is "on". |
| `ingressMTLS.verifyDepth` | `integer` | Sets the verification depth in the client certificates chain. The default is 1. |
| `jwt` | `object` | The JWT policy configures NGINX Plus to authenticate client requests using JSON Web Tokens. |
| `jwt.authorization` | `object` | Claim-based authorization rules, evaluated after the JWT signature and expiry have been validated. Requests that fail the rules are rejected with authorization.errorCode. |
| `jwt.authorization.errorCode` | `integer` | The HTTP status code returned when claim validation fails. Authentication failures always return 401. The default is 403. Allowed values: `401`, `403`. |
| `jwt.authorization.require` | `string` | Whether any rule or all rules must pass. The default is All. Allowed values: `"Any"`, `"All"`. |
| `jwt.authorization.rules` | `array` | The authorization rules. |
| `jwt.authorization.rules[].claims` | `array` | The claim checks in the rule. The same claim name may appear more than once with a different match or negate. |
| `jwt.authorization.rules[].claims[].match` | `string` | How the claim is compared to values. The default is Exact. Exact and Regex are case-sensitive. Contains splits the claim on space and comma, so it works on array claims and space-delimited claims such as scope. Allowed values: `"Exact"`, `"Contains"`, `"Regex"`, `"Present"`. |
| `jwt.authorization.rules[].claims[].name` | `string` | The claim name. Nested claims are separated by ".", for example realm_access.roles. |
| `jwt.authorization.rules[].claims[].negate` | `boolean` | Inverts the check. A negated value check still fails when the claim is missing. match: Present with negate: true requires the claim to be absent. |
| `jwt.authorization.rules[].claims[].proxySetHeader` | `string` | The name of a request header that forwards the claim value to the upstream. |
| `jwt.authorization.rules[].claims[].values` | `array[string]` | The expected values. The check passes if the claim matches any value. Required unless match is Present. For match: Regex, values are PCRE patterns; named captures and lookbehind are not supported. |
| `jwt.authorization.rules[].require` | `string` | Whether any claim or all claims in the rule must pass. The default is Any. Allowed values: `"Any"`, `"All"`. |
| `jwt.jwksURI` | `string` | The remote URI where the request will be sent to retrieve JSON Web Key set |
| `jwt.keyCache` | `string` | Enables in-memory caching of JWKS (JSON Web Key Sets) that are obtained from the jwksURI and sets a valid time for expiration. |
| `jwt.realm` | `string` | The realm of the JWT. |
| `jwt.refreshOnMiss` | `boolean` | Enables reloading of cached JWKS keys before keyCache expires when a token contains a nonempty key ID (kid) not found in the cache. Requires jwksURI and a non-zero keyCache. Default is false. |
| `jwt.secret` | `string` | The name of the Kubernetes secret containing the JSON Web Key. It must be in the same namespace as the Policy resource. A secret of the type Opaque is recommended. The secret is resolved with the JWK role and must store the JWK under the jwk key. |
| `jwt.sniEnabled` | `boolean` | Enables SNI (Server Name Indication) for the JWT policy. This is useful when the remote server requires SNI to serve the correct certificate. |
| `jwt.sniName` | `string` | The SNI name to use when connecting to the remote server. If not set, the hostname from the ``jwksURI`` will be used. |
| `jwt.sslVerify` | `boolean` | Enables verification of the JWKS server SSL certificate. Default is false. |
| `jwt.sslVerifyDepth` | `integer` | Sets the verification depth in the JWKS server certificates chain. The default is 1. |
| `jwt.token` | `string` | The token specifies a variable that contains the JSON Web Token. By default the JWT is passed in the Authorization header as a Bearer Token. JWT may be also passed as a cookie or a part of a query string, for example: $cookie_auth_token. Accepted variables are $http_, $arg_, $cookie_. |
| `jwt.trustedCertSecret` | `string` | The name of the Kubernetes secret that stores the CA certificate for JWKS server verification. It must be in the same namespace as the Policy resource. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `oidc` | `object` | The OpenID Connect policy configures NGINX to authenticate client requests by validating a JWT token against an OAuth2/OIDC token provider, such as Auth0 or Keycloak. |
| `oidc.accessTokenEnable` | `boolean` | Option of whether Bearer token is used to authorize NGINX to access protected backend. |
| `oidc.authEndpoint` | `string` | URL for the authorization endpoint provided by your OpenID Connect provider. |
| `oidc.authExtraArgs` | `array[string]` | A list of extra URL arguments to pass to the authorization endpoint provided by your OpenID Connect provider. Arguments must be URL encoded, multiple arguments may be included in the list, for example [ arg1=value1, arg2=value2 ] |
| `oidc.clientID` | `string` | The client ID provided by your OpenID Connect provider. |
| `oidc.clientSecret` | `string` | The name of the Kubernetes secret that stores the client secret provided by your OpenID Connect provider. It must be in the same namespace as the Policy resource. A secret of the type Opaque is recommended. The secret is resolved with the OIDC role and must store the client secret under the client-secret key. If PKCE is enabled, this should be not configured. |
| `oidc.endSessionEndpoint` | `string` | URL provided by your OpenID Connect provider to request the end user be logged out. |
| `oidc.jwksURI` | `string` | URL for the JSON Web Key Set (JWK) document provided by your OpenID Connect provider. |
| `oidc.pkceEnable` | `boolean` | Switches Proof Key for Code Exchange on. The OpenID client needs to be in public mode. clientSecret is not used in this mode. |
| `oidc.postLogoutRedirectURI` | `string` | URI to redirect to after the logout has been performed. Requires endSessionEndpoint. The default is /_logout. |
| `oidc.redirectURI` | `string` | Allows overriding the default redirect URI. The default is /_codexch. |
| `oidc.scope` | `string` | List of OpenID Connect scopes. The scope openid always needs to be present and others can be added concatenating them with a + sign, for example openid+profile+email, openid+email+userDefinedScope. The default is openid. |
| `oidc.sslVerify` | `boolean` | Enables verification of the IDP server SSL certificate. Default is false. |
| `oidc.sslVerifyDepth` | `integer` | Sets the verification depth in the IDP server certificates chain. The default is 1. |
| `oidc.tokenEndpoint` | `string` | URL for the token endpoint provided by your OpenID Connect provider. |
| `oidc.trustedCertSecret` | `string` | The name of the Kubernetes secret that stores the CA certificate for IDP server verification. It must be in the same namespace as the Policy resource. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `oidc.zoneSyncLeeway` | `integer` | Specifies the maximum timeout in milliseconds for synchronizing ID/access tokens and shared values between Ingress Controller pods. The default is 200. |
| `oidcNative` | `object` | The OpenID Connect policy configures NGINX to authenticate client requests by validating a JWT token against an OAuth2/OIDC token provider, such as Auth0 or Keycloak. NGINX Plus native. |
| `oidcNative.clientID` | `string` | The client ID provided by your OpenID Connect provider. |
| `oidcNative.clientSecret` | `string` | The name of the Kubernetes secret that stores the client secret provided by your OpenID Connect provider. It must be in the same namespace as the Policy resource. A secret of the type Opaque is recommended. The secret is resolved with the OIDC role and must store the client secret under the client-secret key. |
| `oidcNative.configURL` | `string` | ConfigURL is the URL of the OpenID Provider Configuration Information. If not set, defaults to <issuer>/.well-known/openid-configuration as per the OpenID Connect Discovery specification. |
| `oidcNative.cookieName` | `string` | Sets the name of the session cookie. Defaults to NGX_OIDC_<providerName>. |
| `oidcNative.extraAuthArgs` | `string` | Sets additional query arguments for the authentication request URL, for example "display=page&prompt=login". |
| `oidcNative.frontChannelLogoutURI` | `string` | Defines the URI path for triggering OIDC front-channel logout. When set, the IdP calls this URI in a hidden iframe when the user logs out globally, allowing NGINX to terminate the local session. |
| `oidcNative.issuer` | `string` | Sets the Issuer Identifier URL of the OpenID Provider; required directive. The URL must exactly match the value of “issuer” in the OpenID Provider metadata and requires the “https” scheme. |
| `oidcNative.logoutTokenHint` | `boolean` | Adds the id_token_hint argument to the Provider's Logout Endpoint when redirecting user during logout. Required by some providers. |
| `oidcNative.logoutURI` | `string` | Defines the URI path for initiating session logout. Upon session termination, the user is redirected to the post logout page. |
| `oidcNative.pkce` | `string` | Explicitly enables or disables PKCE. By default, PKCE is automatically enabled based on OpenID Provider metadata. Allowed values: `"on"`, `"off"`. |
| `oidcNative.postLogoutRedirectURI` | `string` | Defines the path where the user is redirected after logout. Must be a path on the same host — absolute URLs are not supported. When set, NIC also auto-generates an unauthenticated location at this path serving a plain-text confirmation response. If multiple OIDCNative providers on the same host set the same path, only one auto-generated location is rendered; providers whose other generated locations (redirectURI, or the internal IdP proxy location) collide are rejected instead. |
| `oidcNative.proxyBufferSize` | `string` | Buffer size used when proxying requests to the OpenID Provider. Applies to `proxy_buffer_size` and each buffer in `proxy_buffers`. Default is `32k`. |
| `oidcNative.redirectURI` | `string` | Allows overriding the default redirect URI. Defaults to /oidc_callback_<providerName>. |
| `oidcNative.scope` | `string` | List of OpenID Connect scopes, space-separated. The scope openid is always required. Example: "openid profile email". Default is "openid". |
| `oidcNative.sessionTimeout` | `string` | Sets a timeout after which the session is deleted, unless it was refreshed. Default is 8h. |
| `oidcNative.sslName` | `string` | Overrides the TLS SNI name and Host header used when connecting to the OpenID Provider. If omitted, NGINX dynamically resolves SNI and Host header from the endpoint URLs. |
| `oidcNative.sslVerify` | `boolean` | Enables verification of the OpenID Provider's TLS certificate. Default is true. Set to false to skip verification (dev/test only, insecure). |
| `oidcNative.sslVerifyDepth` | `integer` | Sets the verification depth in the OpenID Provider TLS certificate chain. Default is 1. |
| `oidcNative.trustedCertSecret` | `string` | The name of the Kubernetes secret that stores the trusted CA certificate for verifying the OpenID Provider's TLS certificate. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `oidcNative.userInfoEnable` | `boolean` | Enables downloading of the UserInfo data and makes UserInfo claims available via the $oidc_claim_name variables. |
| `rateLimit` | `object` | The rate limit policy controls the rate of processing requests per a defined key. |
| `rateLimit.burst` | `integer` | Excessive requests are delayed until their number exceeds the burst size, in which case the request is terminated with an error. |
| `rateLimit.condition` | `object` | Add a condition to a rate-limit policy. |
| `rateLimit.condition.default` | `boolean` | Sets the rate limit in this policy to be the default if no conditions are met. In a group of policies with the same condition, only one policy can be the default. |
| `rateLimit.condition.jwt` | `object` | Defines a JWT condition to rate limit against. |
| `rateLimit.condition.jwt.claim` | `string` | The JWT claim to be rate limit by. Nested claims should be separated by "." |
| `rateLimit.condition.jwt.match` | `string` | The value of the claim to match against. |
| `rateLimit.condition.variables` | `array` | Defines a Variables condition to rate limit against. |
| `rateLimit.condition.variables[].match` | `string` | The value of the variable to match against. |
| `rateLimit.condition.variables[].name` | `string` | The name of the variable to match against. |
| `rateLimit.delay` | `integer` | The delay parameter specifies a limit at which excessive requests become delayed. If not set all excessive requests are delayed. |
| `rateLimit.dryRun` | `boolean` | Enables the dry run mode. In this mode, the rate limit is not actually applied, but the number of excessive requests is accounted as usual in the shared memory zone. |
| `rateLimit.key` | `string` | The key to which the rate limit is applied. Can contain text, variables, or a combination of them. Variables must be surrounded by ${}. For example: ${binary_remote_addr}. Accepted variables are $binary_remote_addr, $request_uri, $request_method, $url, $http_, $args, $arg_, $cookie_,$jwt_claim_ . |
| `rateLimit.logLevel` | `string` | Sets the desired logging level for cases when the server refuses to process requests due to rate exceeding, or delays request processing. Allowed values are info, notice, warn or error. Default is error. |
| `rateLimit.noDelay` | `boolean` | Disables the delaying of excessive requests while requests are being limited. Overrides delay if both are set. |
| `rateLimit.rate` | `string` | The rate of requests permitted. The rate is specified in requests per second (r/s) or requests per minute (r/m). |
| `rateLimit.rejectCode` | `integer` | Sets the status code to return in response to rejected requests. Must fall into the range 400..599. Default is 503. |
| `rateLimit.scale` | `boolean` | Enables a constant rate-limit by dividing the configured rate by the number of nginx-ingress pods currently serving traffic. This adjustment ensures that the rate-limit remains consistent, even as the number of nginx-pods fluctuates due to autoscaling. This will not work properly if requests from a client are not evenly distributed across all ingress pods (Such as with sticky sessions, long lived TCP Connections with many requests, and so forth). In such cases using zone-sync instead would give better results. Enabling zone-sync will suppress this setting. |
| `rateLimit.zoneSize` | `string` | Size of the shared memory zone. Only positive values are allowed. Allowed suffixes are k or m, if none are present k is assumed. |
| `waf` | `object` | The WAF policy configures WAF and log configuration policies for NGINX AppProtect |
| `waf.apBundle` | `string` | The App Protect WAF policy bundle. Mutually exclusive with apPolicy and apBundleSource. Note: Local bundles under /etc/nginx/waf/bundles/ (legacy WAF v4) are deprecated; use WAF v5 (/etc/app_protect/bundles/) or PLM. |
| `waf.apBundleSource` | `object` | ApBundleSource fetches the WAF policy bundle from N1C, NIM, or an HTTPS endpoint. Mutually exclusive with ApPolicy and ApBundle. |
| `waf.apBundleSource.enablePolling` | `boolean` | EnablePolling enables background polling to automatically detect and fetch updated bundles at the configured PollInterval. Defaults to false. When false, the bundle is fetched once on policy creation or update; subsequent updates require modifying the Policy resource to trigger a new fetch. |
| `waf.apBundleSource.insecureSkipVerify` | `boolean` | InsecureSkipVerify disables TLS certificate verification when fetching bundles. Not recommended for production use. |
| `waf.apBundleSource.name` | `string` | Name is the policy name on the management plane. Required for NIM and N1C; forbidden for HTTPS. |
| `waf.apBundleSource.namespace` | `string` | Namespace is the namespace/tenant on the management plane. Required for N1C; forbidden otherwise. |
| `waf.apBundleSource.pollInterval` | `string` | PollInterval is how often to re-fetch the bundle when enablePolling is true. Minimum 1m. Default 5m. Ignored when enablePolling is false. |
| `waf.apBundleSource.retryAttempts` | `integer` | RetryAttempts is the number of retry attempts on transient failure. Range 1–10. |
| `waf.apBundleSource.secret` | `string` | Secret is the name of a Kubernetes Secret in the same namespace as the Policy. A secret of the type Opaque is recommended. For HTTPS: TLS role (tls.crt + tls.key keys for client mTLS; optional ca.crt for server CA). For N1C: WAF Bundle role; secret with a 'token' field containing the API token. For NIM: WAF Bundle role; secret with a 'token' field (bearer auth) or 'username'+'password' fields (basic auth). |
| `waf.apBundleSource.timeout` | `string` | Timeout is the per-request HTTP timeout. Default 60s. |
| `waf.apBundleSource.trustedCertSecret` | `string` | TrustedCertSecret is the name of a Kubernetes Secret with a custom CA certificate for verifying the remote endpoint TLS certificate. The secret must be in the same namespace as the Policy. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `waf.apBundleSource.type` | `string` | Type is the bundle source backend. Defaults to HTTPS. Allowed values: `"HTTPS"`, `"NIM"`, `"N1C"`. |
| `waf.apBundleSource.url` | `string` | URL is the full bundle URL for HTTPS type, or the API base URL for NIM/N1C. Must use https://. |
| `waf.apBundleSource.verifyChecksum` | `boolean` | VerifyChecksum enables SHA-256 verification of the downloaded bundle. HTTPS type only. |
| `waf.apPolicy` | `string` | The App Protect WAF policy of the WAF. Accepts an optional namespace. Mutually exclusive with apBundle and apBundleSource. With Policy Lifecycle Management (PLM, -plm-storage-url), references a PLM-managed appprotect.f5.com/v1 APPolicy. Without PLM, uses legacy F5 WAF for NGINX v4 in-pod compilation (appprotect.f5.com/v1beta1), which is deprecated; migrate to WAF v5 with PLM (https://docs.f5.com/nginx-ingress-controller/integrations/waf/legacy/migrate/). |
| `waf.enable` | `boolean` | Enables NGINX App Protect WAF. |
| `waf.securityLog` | `object` | Legacy single security log configuration (deprecated; use securityLogs instead). |
| `waf.securityLog.apLogBundle` | `string` | The App Protect WAF log bundle resource. Only works with apBundle. |
| `waf.securityLog.apLogBundleSource` | `object` | ApLogBundleSource fetches the log profile bundle from N1C, NIM, or an HTTPS endpoint. Mutually exclusive with ApLogConf and ApLogBundle. Requires apBundleSource on the parent WAF. |
| `waf.securityLog.apLogBundleSource.enablePolling` | `boolean` | EnablePolling enables background polling to automatically detect and fetch updated bundles at the configured PollInterval. Defaults to false. When false, the bundle is fetched once on policy creation or update; subsequent updates require modifying the Policy resource to trigger a new fetch. |
| `waf.securityLog.apLogBundleSource.insecureSkipVerify` | `boolean` | InsecureSkipVerify disables TLS certificate verification when fetching bundles. Not recommended for production use. |
| `waf.securityLog.apLogBundleSource.name` | `string` | Name is the policy name on the management plane. Required for NIM and N1C; forbidden for HTTPS. |
| `waf.securityLog.apLogBundleSource.namespace` | `string` | Namespace is the namespace/tenant on the management plane. Required for N1C; forbidden otherwise. |
| `waf.securityLog.apLogBundleSource.pollInterval` | `string` | PollInterval is how often to re-fetch the bundle when enablePolling is true. Minimum 1m. Default 5m. Ignored when enablePolling is false. |
| `waf.securityLog.apLogBundleSource.retryAttempts` | `integer` | RetryAttempts is the number of retry attempts on transient failure. Range 1–10. |
| `waf.securityLog.apLogBundleSource.secret` | `string` | Secret is the name of a Kubernetes Secret in the same namespace as the Policy. A secret of the type Opaque is recommended. For HTTPS: TLS role (tls.crt + tls.key keys for client mTLS; optional ca.crt for server CA). For N1C: WAF Bundle role; secret with a 'token' field containing the API token. For NIM: WAF Bundle role; secret with a 'token' field (bearer auth) or 'username'+'password' fields (basic auth). |
| `waf.securityLog.apLogBundleSource.timeout` | `string` | Timeout is the per-request HTTP timeout. Default 60s. |
| `waf.securityLog.apLogBundleSource.trustedCertSecret` | `string` | TrustedCertSecret is the name of a Kubernetes Secret with a custom CA certificate for verifying the remote endpoint TLS certificate. The secret must be in the same namespace as the Policy. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `waf.securityLog.apLogBundleSource.type` | `string` | Type is the bundle source backend. Defaults to HTTPS. Allowed values: `"HTTPS"`, `"NIM"`, `"N1C"`. |
| `waf.securityLog.apLogBundleSource.url` | `string` | URL is the full bundle URL for HTTPS type, or the API base URL for NIM/N1C. Must use https://. |
| `waf.securityLog.apLogBundleSource.verifyChecksum` | `boolean` | VerifyChecksum enables SHA-256 verification of the downloaded bundle. HTTPS type only. |
| `waf.securityLog.apLogConf` | `string` | The App Protect WAF log conf resource. Accepts an optional namespace. Only works with apPolicy. With Policy Lifecycle Management (PLM, -plm-storage-url), references a PLM-managed appprotect.f5.com/v1 APLogConf. Without PLM, uses legacy F5 WAF for NGINX v4 in-pod compilation (appprotect.f5.com/v1beta1), which is deprecated; migrate to WAF v5 with PLM (https://docs.f5.com/nginx-ingress-controller/integrations/waf/legacy/migrate/). |
| `waf.securityLog.enable` | `boolean` | Enables security log. |
| `waf.securityLog.logDest` | `string` | The log destination for the security log. Only accepted variables are syslog:server=<ip-address>; localhost; fqdn>:<port>, stderr, <absolute path to file>. |
| `waf.securityLogs` | `array` | List of configuration values. |
| `waf.securityLogs[].apLogBundle` | `string` | The App Protect WAF log bundle resource. Only works with apBundle. |
| `waf.securityLogs[].apLogBundleSource` | `object` | ApLogBundleSource fetches the log profile bundle from N1C, NIM, or an HTTPS endpoint. Mutually exclusive with ApLogConf and ApLogBundle. Requires apBundleSource on the parent WAF. |
| `waf.securityLogs[].apLogBundleSource.enablePolling` | `boolean` | EnablePolling enables background polling to automatically detect and fetch updated bundles at the configured PollInterval. Defaults to false. When false, the bundle is fetched once on policy creation or update; subsequent updates require modifying the Policy resource to trigger a new fetch. |
| `waf.securityLogs[].apLogBundleSource.insecureSkipVerify` | `boolean` | InsecureSkipVerify disables TLS certificate verification when fetching bundles. Not recommended for production use. |
| `waf.securityLogs[].apLogBundleSource.name` | `string` | Name is the policy name on the management plane. Required for NIM and N1C; forbidden for HTTPS. |
| `waf.securityLogs[].apLogBundleSource.namespace` | `string` | Namespace is the namespace/tenant on the management plane. Required for N1C; forbidden otherwise. |
| `waf.securityLogs[].apLogBundleSource.pollInterval` | `string` | PollInterval is how often to re-fetch the bundle when enablePolling is true. Minimum 1m. Default 5m. Ignored when enablePolling is false. |
| `waf.securityLogs[].apLogBundleSource.retryAttempts` | `integer` | RetryAttempts is the number of retry attempts on transient failure. Range 1–10. |
| `waf.securityLogs[].apLogBundleSource.secret` | `string` | Secret is the name of a Kubernetes Secret in the same namespace as the Policy. A secret of the type Opaque is recommended. For HTTPS: TLS role (tls.crt + tls.key keys for client mTLS; optional ca.crt for server CA). For N1C: WAF Bundle role; secret with a 'token' field containing the API token. For NIM: WAF Bundle role; secret with a 'token' field (bearer auth) or 'username'+'password' fields (basic auth). |
| `waf.securityLogs[].apLogBundleSource.timeout` | `string` | Timeout is the per-request HTTP timeout. Default 60s. |
| `waf.securityLogs[].apLogBundleSource.trustedCertSecret` | `string` | TrustedCertSecret is the name of a Kubernetes Secret with a custom CA certificate for verifying the remote endpoint TLS certificate. The secret must be in the same namespace as the Policy. A secret of the type Opaque is recommended. The secret is resolved with the CA role and must store the certificate under the ca.crt key. |
| `waf.securityLogs[].apLogBundleSource.type` | `string` | Type is the bundle source backend. Defaults to HTTPS. Allowed values: `"HTTPS"`, `"NIM"`, `"N1C"`. |
| `waf.securityLogs[].apLogBundleSource.url` | `string` | URL is the full bundle URL for HTTPS type, or the API base URL for NIM/N1C. Must use https://. |
| `waf.securityLogs[].apLogBundleSource.verifyChecksum` | `boolean` | VerifyChecksum enables SHA-256 verification of the downloaded bundle. HTTPS type only. |
| `waf.securityLogs[].apLogConf` | `string` | The App Protect WAF log conf resource. Accepts an optional namespace. Only works with apPolicy. With Policy Lifecycle Management (PLM, -plm-storage-url), references a PLM-managed appprotect.f5.com/v1 APLogConf. Without PLM, uses legacy F5 WAF for NGINX v4 in-pod compilation (appprotect.f5.com/v1beta1), which is deprecated; migrate to WAF v5 with PLM (https://docs.f5.com/nginx-ingress-controller/integrations/waf/legacy/migrate/). |
| `waf.securityLogs[].enable` | `boolean` | Enables security log. |
| `waf.securityLogs[].logDest` | `string` | The log destination for the security log. Only accepted variables are syslog:server=<ip-address>; localhost; fqdn>:<port>, stderr, <absolute path to file>. |
