#!/bin/sh
# Installs OpenSSL's FIPS provider into a Debian or Ubuntu stage, and configures OpenSSL to use only FIPS-approved
# algorithms. The provider comes from the openssl-fips stage of build/Dockerfile: OpenSSL 3.5.9 built with
# `./Configure enable-fips`, `make` and `make install_fips DESTDIR=DIR`, as its FIPS 140-3 security policy describes.
#
#   openssl-fips.sh DIR
#
# The configuration goes to OpenSSL's default path, OPENSSLDIR/openssl.cnf. The OPENSSL_CONF variable wouldn't work:
# NGINX has a file capability, so OpenSSL ignores the environment for it.
set -eu

dir=${1:?usage: openssl-fips.sh DIR}
modules=$(openssl version -m | cut -d '"' -f 2)
ssldir=$(openssl version -d | cut -d '"' -f 2)

install -D -m 0755 "${dir}/usr/local/lib/ossl-modules/fips.so" "${modules}/fips.so"
install -D -m 0644 "${dir}/usr/local/ssl/fipsmodule.cnf" "${ssldir}/fipsmodule.cnf"
rm -f "${ssldir}/openssl.cnf"
cat >"${ssldir}/openssl.cnf" <<EOF
# Loads only OpenSSL's FIPS provider, and the base provider that encodes and decodes keys, and every algorithm fetch
# requires fips=yes, so only FIPS-approved algorithms are available. Written by build/scripts/openssl-fips.sh.
config_diagnostics = 1
openssl_conf = openssl_init

.include ${ssldir}/fipsmodule.cnf

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithm_sect]
default_properties = fips=yes
EOF

openssl version -a | grep -E '^(OpenSSL|OPENSSLDIR|MODULESDIR)'
openssl list -providers
# Fail the build unless the FIPS provider is active and an algorithm that FIPS doesn't approve is refused.
if ! openssl list -providers | grep -A3 '^  fips$' | grep -q 'status: active'; then
    echo "openssl-fips: the FIPS provider isn't active" >&2
    exit 1
fi
if openssl dgst -md5 /dev/null >/dev/null 2>&1; then
    echo "openssl-fips: MD5 is available, so FIPS mode isn't enforced" >&2
    exit 1
fi
