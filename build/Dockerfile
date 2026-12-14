# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
ARG BUILD_OS=debian

# renovate: datasource=docker depName=nginx/nginx
ARG NGINX_OSS_VERSION=1.31.11
ARG NGINX_PLUS_VERSION=R37.3
ARG NAP_WAF_VERSION=37.3+5.777
ARG NAP_WAF_COMMON_VERSION=11.869
ARG NAP_WAF_PLUGIN_VERSION=6.34
ARG NAP_WAF_IPI_VERSION=1.71
ARG AGENT_V3_VERSION=3
ARG AGENT_V2_VERSION=2

ARG OSS_PACKAGE_REPO=packages.nginx.org
ARG AGENT_PACKAGE_REPO=packages.nginx.org
ARG PLUS_PACKAGE_REPO=pkgs.nginx.com
ARG WAF_PACKAGE_REPO=pkgs.nginx.com
ARG DOS_PACKAGE_REPO=pkgs.nginx.com

ARG DOWNLOAD_TAG=edge
ARG DEBIAN_FRONTEND=noninteractive
ARG PREBUILT_BASE_IMG=nginx/nginx-ingress:${DOWNLOAD_TAG}
ARG IMAGE_NAME=nginx/nginx-ingress

ARG GHCR_REGISTRY=ghcr.io
ARG DOCKER_REGISTRY=docker.io

ARG UBI10_PACKAGES_IMAGE=${GHCR_REGISTRY}/nginx/dependencies/nginx-ubi:ubi10@sha256:94dafbf3beec35c54010009aade5ef2c290bc396ce2ca4a494974f26f2fe1898

# Ubuntu Chisel images (the chisel-* targets): the Ubuntu releases NGINX's packages are installed on, and the chisel-releases
# commit for each. App Protect DoS has no Ubuntu 26.04 packages, so the DoS images use 24.04.
ARG CHISEL_UBUNTU_2604_IMAGE=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG CHISEL_UBUNTU_2404_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ARG CHISEL_RELEASES_2604_REF=2e07b7ce5cf1dbbb69416d4582763044575e5511
ARG CHISEL_RELEASES_2404_REF=c4cf1e9df3801c8df1e5714f386a599e0e50cb20


############################################# External dependency images #############################################
FROM ${DOCKER_REGISTRY}/library/golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS golang-builder
FROM ${GHCR_REGISTRY}/nginx/alpine-fips:0.6.0-alpine3.24@sha256:2122f993efed0ba145bfc118699f042a7c7dce82274d01e7f72ed3884cdfed4b AS alpine-fips-3.24
FROM ${UBI10_PACKAGES_IMAGE} AS ubi10-packages
FROM ${DOCKER_REGISTRY}/redhat/ubi10-minimal:10.3-1794499233@sha256:fb2f7f857cc60d88e3fad19da505083a682ca4569d7b55a61f64aaa43641f741 AS ubi-minimal
FROM ${DOCKER_REGISTRY}/library/busybox:musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS busybox-musl
FROM ${DOCKER_REGISTRY}/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS alpine-base

############################################# NGINX repo keys, .repo files, and helper scripts #############################################
FROM scratch AS nginx-files
ARG IC_VERSION
ARG BUILD_OS
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG AGENT_PACKAGE_REPO
ARG WAF_PACKAGE_REPO
ARG DOS_PACKAGE_REPO

# the following links can be replaced with local files if needed, i.e. ADD --chown=101:0 <local_file> <container_file>
ADD --link --chown=101:0 https://cs.nginx.com/static/files/90pkgs-nginx 90pkgs-nginx
ADD --link --chown=101:0 https://cs.nginx.com/static/keys/nginx_signing.key nginx_signing.key
ADD --link --chown=101:0 https://cs.nginx.com/static/keys/nginx_signing.rsa.pub nginx_signing.rsa.pub
ADD --link --chown=101:0 https://cs.nginx.com/static/files/plus-10.repo nginx-plus-10.repo
ADD --link --chown=101:0 https://cs.nginx.com/static/files/app-protect-10.repo app-protect-10.repo
ADD --link --chown=101:0 https://cs.nginx.com/static/keys/app-protect-security-updates.key app-protect-security-updates.key
ADD --link --chown=101:0 https://cs.nginx.com/static/keys/app-protect-security-updates.rsa.pub app-protect-security-updates.rsa.pub
ADD --link --chown=101:0 https://cs.nginx.com/static/files/app-protect-dos-10.repo app-protect-dos-10.repo
ADD --link --chown=101:0 https://cs.nginx.com/static/files/nginx-agent.repo nginx-agent.repo
ADD --link --chown=101:0 https://raw.githubusercontent.com/nginx/k8s-common/main/files/nap-waf-v5-ubi.repo app-protect-v5.repo
ADD --link --chown=101:0 https://raw.githubusercontent.com/nginx/k8s-common/main/files/plus-debian-13.source debian-plus-13.sources
ADD --link --chown=101:0 https://raw.githubusercontent.com/nginx/k8s-common/main/files/nap-waf-debian-13.source nap-waf-13.sources
ADD --link --chown=101:0 https://raw.githubusercontent.com/nginx/k8s-common/main/files/nap-dos-debian-13.source nap-dos-13.sources
ADD --link --chown=101:0 https://raw.githubusercontent.com/nginx/k8s-common/main/files/nap-waf-v5-debian-13.source nap-waf-v5-13.sources
ADD --link --chown=101:0 https://raw.githubusercontent.com/nginx/k8s-common/main/files/agent-debian-13.source debian-agent-13.sources

RUN --mount=from=busybox-musl,src=/bin/,dst=/bin/ \
    printf "%s\n" "Acquire::https::pkgs.nginx.com::User-Agent k8s-ic-$IC_VERSION${BUILD_OS##debian-plus}-apt;" >> 90pkgs-nginx \
    && for i in ${PLUS_PACKAGE_REPO} ${WAF_PACKAGE_REPO} ${DOS_PACKAGE_REPO}; do \
            if ! grep -q "${i}" 90pkgs-nginx; then \
              cat 90pkgs-nginx | sed -e "s/pkgs.nginx.com/${i}/g" >> 90pkgs-nginx; \
            fi; \
       done \
	&& printf "%s\n" "user_agent=k8s-ic-$IC_VERSION${BUILD_OS##ubi*plus}-dnf" | tee -a nginx-plus-*.repo \
	&& mkdir dos \
	&& mv app-protect-dos-10.repo nap-dos-13.sources dos/ \
	&& DOS_PLUS_VERSION=${NGINX_PLUS_VERSION%%.*} sed -i -e "s;%VERSION%;${DOS_PLUS_VERSION};g" -e "s;pkgs.nginx.com;${DOS_PACKAGE_REPO};g" -e "s;${DOS_PACKAGE_REPO}/app-protect-security-updates;pkgs.nginx.com/app-protect-security-updates;g" dos/nap-dos-13.sources \
	&& DOS_PLUS_VERSION=${NGINX_PLUS_VERSION%%.*} sed -i -e "s/=0/=1/" -e "1,8s;/rhel;/${DOS_PLUS_VERSION}/rhel;" -e "1,8s;/centos;/${DOS_PLUS_VERSION}/centos;" -e "s;pkgs.nginx.com;${DOS_PACKAGE_REPO};g" -e "s;${DOS_PACKAGE_REPO}/app-protect-security-updates;pkgs.nginx.com/app-protect-security-updates;g" dos/app-protect-dos-10.repo \
	&& sed -i -e "s;%VERSION%;${NGINX_PLUS_VERSION};g" -e "s;pkgs.nginx.com;${PLUS_PACKAGE_REPO};g" debian-plus-13.sources \
	&& sed -i -e "s;%VERSION%;${NGINX_PLUS_VERSION};g" -e "s;pkgs.nginx.com;${WAF_PACKAGE_REPO};g" nap-waf-13.sources nap-waf-v5-13.sources \
	&& sed -i -e "s;pkgs.nginx.com;${AGENT_PACKAGE_REPO};g" debian-agent-13.sources \
	&& sed -i -e "s/=0/=1/" app-protect-v5.repo \
	&& sed -i -e "s/=0/=1/" -e "1,8s;/rhel;/${NGINX_PLUS_VERSION}/rhel;" -e "1,8s;/centos;/${NGINX_PLUS_VERSION}/centos;" -e "s;pkgs.nginx.com;${PLUS_PACKAGE_REPO};g" nginx-plus-10.repo \
	&& sed -i -e "s/=0/=1/" -e "1,8s;/rhel;/${NGINX_PLUS_VERSION}/rhel;" -e "1,8s;/centos;/${NGINX_PLUS_VERSION}/centos;" -e "s;pkgs.nginx.com;${WAF_PACKAGE_REPO};g" app-protect-10.repo \
	&& sed -i -e "s/=0/=1/" -e "s;pkgs.nginx.com;${AGENT_PACKAGE_REPO};g" nginx-agent.repo \
	&& sed -i -e "s/=0/=1/" -e "s;pkgs.nginx.com;${WAF_PACKAGE_REPO};g" app-protect-v5.repo \
	&& mv dos/* . \
	&& echo HTTP_USER_AGENT="k8s-ic-$IC_VERSION${BUILD_OS##alpine-plus}-apk" > user_agent

ADD --link --chown=101:0 --chmod=0755 https://raw.githubusercontent.com/nginx/k8s-common/main/files/patch-os.sh patch-os.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/common.sh common.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/nap-waf.sh nap-waf.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/nap-dos.sh nap-dos.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/agent.sh agent.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/f5-repo.sh f5-repo.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/ubi-setup.sh ubi-setup.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/ubi-clean.sh ubi-clean.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/chisel-rootfs.sh chisel-rootfs.sh
ADD --link --chown=101:0 --chmod=0755 build/scripts/openssl-fips.sh openssl-fips.sh

# Startup is non-deterministic between NGINX Plus reporting usage and licence reporter initialising. This
# is a workaround to attribute the installation to nic even if licence reporter isn't ready yet.
# @See https://github.com/nginx/kubernetes-ingress/issues/7360
ADD --link --chown=101:0 --chmod=0755 build/dependencies/tracking.info.default tracking.info


############################################# Patch Image #############################################
FROM ${IMAGE_NAME} AS patched
ARG IMAGE_NAME
ARG IC_VERSION

LABEL version="${IC_VERSION}" \
	org.opencontainers.image.version="${IC_VERSION}"

USER 0
RUN --mount=type=bind,from=nginx-files,src=patch-os.sh,target=/usr/local/bin/patch-os.sh \
	if [ -f /etc/apk/repositories ]; then sed -i -e '/nginx.com/d' /etc/apk/repositories; fi \
	&& patch-os.sh
USER 101

############################################### NGINX OSS - Alpine #############################################
FROM alpine-base AS alpine
ARG OSS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG NGINX_OSS_VERSION
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
    --mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
    --mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=user_agent,target=/tmp/user_agent \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& apk add --no-cache openssl curl ca-certificates libcap libstdc++ libc-utils \
	&& addgroup -S -g 101 nginx \
	&& adduser -S -D -H -G nginx -h /var/cache/nginx -s /sbin/nologin -g nginx -u 101 nginx \
    && printf "%s\n" "https://${OSS_PACKAGE_REPO}/nginx/mainline/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
    && printf "%s\n" "https://${OSS_PACKAGE_REPO}/nginx-agent/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
    && apk add --no-cache \
      nginx~${NGINX_OSS_VERSION} \
      nginx-module-njs~${NGINX_OSS_VERSION} \
      nginx-module-otel~${NGINX_OSS_VERSION} \
      nginx-module-xslt~${NGINX_OSS_VERSION} \
      nginx-module-geoip~${NGINX_OSS_VERSION} \
      nginx-module-acme~${NGINX_OSS_VERSION} \
      nginx-module-image-filter~${NGINX_OSS_VERSION} \
      nginx-agent~${AGENT_V3_VERSION} \
	&& export $(cat /tmp/user_agent) \
	&& ldconfig /usr/local/lib/ \
	&& agent.sh \
	&& sed -i -e "/${OSS_PACKAGE_REPO}/d" /etc/apk/repositories \
	&& f5-repo.sh restore


############################################### NGINX OSS - Debian #############################################
FROM ${DOCKER_REGISTRY}/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS debian
ARG OSS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG NGINX_OSS_VERSION
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644,required=false \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644,required=false \
    --mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	--mount=type=bind,from=alpine-base,src=/etc/ssl/certs/ca-certificates.crt,target=/tmp/ca.crt \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	f5-repo.sh setup \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y \
	gpg libcap2-bin ca-certificates lsb-release debian-archive-keyring \
	&& groupadd --system --gid 101 nginx \
	&& useradd --system --gid nginx --no-create-home --home-dir /nonexistent --comment "nginx user" --shell /bin/false --uid 101 nginx \
	&& gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg /tmp/nginx_signing.key \
	&& echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] \
	https://${OSS_PACKAGE_REPO}/nginx/mainline/debian `lsb_release -cs` nginx" > /etc/apt/sources.list.d/nginx.list \
    && echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] \
    https://${OSS_PACKAGE_REPO}/nginx-agent/debian `lsb_release -cs` agent" >> /etc/apt/sources.list.d/nginx.list \
	&& if [ -s /etc/ssl/nginx/nginx-repo.crt ]; then \
		echo "Acquire::https::${OSS_PACKAGE_REPO}::Verify-Peer \"true\";" > /etc/apt/apt.conf.d/90oss-nginx; \
		echo "Acquire::https::${OSS_PACKAGE_REPO}::Verify-Host \"true\";" >> /etc/apt/apt.conf.d/90oss-nginx; \
		echo "Acquire::https::${OSS_PACKAGE_REPO}::SslCert \"/etc/ssl/nginx/nginx-repo.crt\";" >> /etc/apt/apt.conf.d/90oss-nginx; \
		echo "Acquire::https::${OSS_PACKAGE_REPO}::SslKey \"/etc/ssl/nginx/nginx-repo.key\";" >> /etc/apt/apt.conf.d/90oss-nginx; \
	   fi \
	&& printf "%s" "Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n" > /etc/apt/preferences.d/99nginx \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y \
      nginx=${NGINX_OSS_VERSION}* \
      nginx-module-njs=${NGINX_OSS_VERSION}* \
      nginx-module-otel=${NGINX_OSS_VERSION}* \
      nginx-module-xslt=${NGINX_OSS_VERSION}* \
      nginx-module-geoip=${NGINX_OSS_VERSION}* \
      nginx-module-acme=${NGINX_OSS_VERSION}* \
      nginx-module-image-filter=${NGINX_OSS_VERSION}* \
      nginx-agent=${AGENT_V3_VERSION}* \
	&& apt-get purge --auto-remove -y gpg \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/preferences.d/99nginx /etc/apt/sources.list.d/nginx.list \
	&& agent.sh

############################################# NGINX OSS - Red Hat UBI 10 #############################################
# Base:    ubi-minimal (Red Hat UBI 10 minimal)
# Adds:    nginx + nginx-module-njs/otel/image-filter/xslt + nginx-agent v3
# Used as: BUILD_OS=ubi
FROM ubi-minimal AS ubi
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG IC_VERSION
ARG OSS_PACKAGE_REPO
ARG NGINX_OSS_VERSION
ARG AGENT_V3_VERSION

LABEL name="NGINX Ingress Controller" \
	maintainer="kubernetes@nginx.com" \
	vendor="NGINX Inc" \
	version="${IC_VERSION}" \
	release="1" \
	summary="The Ingress Controller is an application that runs in a cluster and configures an HTTP load balancer according to Ingress resources." \
	description="The Ingress Controller is an application that runs in a cluster and configures an HTTP load balancer according to Ingress resources." \
	io.k8s.description="NGINX Ingress Controller is an application that runs in a cluster and configures an HTTP load balancer according to Ingress resources." \
	io.openshift.tags="nginx,ingress-controller,ingress,controller,kubernetes,openshift"

COPY --link --chown=101:0 LICENSE /licenses/

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
    --mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
    --mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	--mount=type=bind,from=nginx-files,src=ubi-setup.sh,target=/usr/local/bin/ubi-setup.sh \
	--mount=type=bind,from=nginx-files,src=ubi-clean.sh,target=/usr/local/bin/ubi-clean.sh \
	--mount=type=bind,from=ubi10-packages,src=/,target=/ubi-bin/ \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& ubi-setup.sh \
	&& rpm -qa --queryformat "%{NAME}\n" | sort > pkgs-installed \
	&& microdnf --nodocs --setopt=install_weak_deps=0 install -y diffutils dnf \
	&& rpm -qa --queryformat "%{NAME}\n" | sort > pkgs-new \
    && printf '[local-deps]\nname=Local UBI Deps\nbaseurl=file:///ubi-bin\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/local-deps.repo \
	&& dnf -q repoquery --resolve --requires --recursive --whatrequires nginx --queryformat "%{NAME}" > pkgs-nginx \
	&& dnf --setopt=protected_packages= remove -y $(comm -13 pkgs-installed pkgs-new | comm -13 pkgs-nginx -) \
	&& rm pkgs-installed pkgs-new pkgs-nginx \
	&& printf "%s\n" "[nginx]" "name=nginx repo" \
	"baseurl=https://${OSS_PACKAGE_REPO}/nginx/mainline/centos/10/\$basearch/" \
	"gpgcheck=1" "enabled=1" "module_hotfixes=true" > /etc/yum.repos.d/nginx.repo \
	&& if [ -s /etc/ssl/nginx/nginx-repo.crt ]; then \
		printf "%s\n" "sslclientcert=/etc/ssl/nginx/nginx-repo.crt" "sslclientkey=/etc/ssl/nginx/nginx-repo.key" >> /etc/yum.repos.d/nginx.repo; \
	   fi \
    && printf "%s\n" "[agent]" "name=agent repo" \
    "baseurl=https://${OSS_PACKAGE_REPO}/nginx-agent/centos/10/\$basearch/" \
    "gpgcheck=1" "enabled=1" "module_hotfixes=true" >> /etc/yum.repos.d/nginx.repo \
	&& if [ -s /etc/ssl/nginx/nginx-repo.crt ]; then \
		printf "%s\n" "sslclientcert=/etc/ssl/nginx/nginx-repo.crt" "sslclientkey=/etc/ssl/nginx/nginx-repo.key" >> /etc/yum.repos.d/nginx.repo; \
	   fi \
	&& microdnf --nodocs install -y \
      nginx-${NGINX_OSS_VERSION}* \
      nginx-module-njs-${NGINX_OSS_VERSION}* \
      nginx-module-otel-${NGINX_OSS_VERSION}* \
      nginx-module-xslt-${NGINX_OSS_VERSION}* \
      nginx-module-acme-${NGINX_OSS_VERSION}* \
      nginx-module-image-filter-${NGINX_OSS_VERSION}* \
      nginx-agent-${AGENT_V3_VERSION}* \
	&& rm -rf /etc/yum.repos.d/nginx.repo /etc/yum.repos.d/local-deps.repo \
	&& f5-repo.sh restore \
	&& ubi-clean.sh


############################################# NGINX Plus + Agent v3 on Alpine Linux #############################################
# Base:    alpine:3.24
# Adds:    nginx-plus, nginx-plus-module-njs/otel/fips-check, nginx-agent v3, tracking.info
# Used as: BUILD_OS=alpine-plus
FROM alpine-base AS alpine-plus
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG AGENT_V3_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=user_agent,target=/tmp/user_agent \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& export $(cat /tmp/user_agent) \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/plus/${NGINX_PLUS_VERSION}/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/nginx-agent/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check nginx-agent~${AGENT_V3_VERSION} libcap \
	&& mkdir -p /etc/nginx/reporting/ && cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& agent.sh \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore


############################################# NGINX Plus + FIPS + Agent v3 on Alpine Linux #############################################
# Base:    alpine-plus (NGINX Plus + Agent v3)
# Adds:    OpenSSL FIPS provider from alpine-fips-3.24 (fips.so, fipsmodule.cnf, openssl.cnf)
# Used as: BUILD_OS=alpine-plus-fips
FROM alpine-plus AS alpine-plus-fips
ARG PLUS_PACKAGE_REPO
ARG NGINX_PLUS_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=bind,from=alpine-fips-3.24,target=/tmp/fips/ \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	mkdir -p /usr/ssl \
	&& cp -av /tmp/fips/usr/lib/ossl-modules/fips.so /usr/lib/ossl-modules/fips.so \
	&& cp -av /tmp/fips/usr/ssl/fipsmodule.cnf /usr/ssl/fipsmodule.cnf \
	&& cp -av /tmp/fips/etc/ssl/openssl.cnf /etc/ssl/openssl.cnf \
	&& cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info


############################################# Intermediate image — NGINX Plus + App Protect WAF v4 + FIPS on Alpine #############################################
# Base:     alpine:3.24 (fresh — does not extend alpine-plus, keeps agent layer separate)
# Installs: nginx-plus, app-protect (NAP WAF v4), attack-signatures, FIPS provider
# Extended: alpine-plus-nap-fips (Agent v2)  •  alpine-plus-nap-fips-agent (Agent v3)
FROM alpine-base AS alpine-plus-nap-fips-base
ARG NGINX_PLUS_VERSION
ARG NAP_WAF_VERSION
ARG NAP_WAF_IPI_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG WAF_PACKAGE_REPO

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=bind,from=alpine-fips-3.24,target=/tmp/fips/ \
	--mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=app-protect-security-updates.rsa.pub,target=/etc/apk/keys/app-protect-security-updates.rsa.pub \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/plus/${NGINX_PLUS_VERSION}/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& printf "%s\n" "https://${WAF_PACKAGE_REPO}/app-protect/${NGINX_PLUS_VERSION}/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& printf "%s\n" "https://${WAF_PACKAGE_REPO}/app-protect-security-updates/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache libcap-utils nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check \
	&& mkdir -p /usr/ssl \
	&& cp -av /tmp/fips/usr/lib/ossl-modules/fips.so /usr/lib/ossl-modules/fips.so \
	&& cp -av /tmp/fips/usr/ssl/fipsmodule.cnf /usr/ssl/fipsmodule.cnf \
	&& cp -av /tmp/fips/etc/ssl/openssl.cnf /etc/ssl/openssl.cnf \
	&& mkdir -p /etc/nginx/reporting/ \
	&& cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& apk add --no-cache app-protect~=${NAP_WAF_VERSION/+/.} \
      app-protect-ip-intelligence~=${NAP_WAF_IPI_VERSION} \
      app-protect-attack-signatures \
      app-protect-threat-campaigns \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore \
	&& nap-waf.sh


############################################# NGINX Plus + App Protect WAF v4 + FIPS + Agent v2 on Alpine #############################################
# Base:     alpine-plus-nap-fips-base (NGINX Plus + NAP WAF v4 + FIPS)
# Adds:     nginx-agent v2
# Used as:  BUILD_OS=alpine-plus-nap-fips
FROM alpine-plus-nap-fips-base AS alpine-plus-nap-fips
ARG AGENT_V2_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG WAF_PACKAGE_REPO

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/nginx-agent/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache nginx-agent~${AGENT_V2_VERSION} \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF v4 + FIPS + Agent v3 on Alpine #############################################
# Base:     alpine-plus-nap-fips-base (NGINX Plus + NAP WAF v4 + FIPS)
# Adds:     nginx-agent v3
# Used as:  BUILD_OS=alpine-plus-nap-fips-agent
FROM alpine-plus-nap-fips-base AS alpine-plus-nap-fips-agent
ARG AGENT_V3_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG WAF_PACKAGE_REPO

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/nginx-agent/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache nginx-agent~${AGENT_V3_VERSION} \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore \
	&& agent.sh


############################################# Intermediate image — NGINX Plus + App Protect WAF v5 + FIPS on Alpine #############################################
# Base:     alpine:3.24 (fresh — does not extend alpine-plus, keeps agent layer separate)
# Installs: nginx-plus, app-protect-module-plus (NAP WAF v5), FIPS provider
# Extended: alpine-plus-nap-v5-fips (Agent v2)  •  alpine-plus-nap-v5-fips-agent (Agent v3)
FROM alpine-base AS alpine-plus-nap-v5-fips-base
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG NAP_WAF_VERSION
ARG WAF_PACKAGE_REPO

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=bind,from=alpine-fips-3.24,target=/tmp/fips/ \
	--mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/plus/${NGINX_PLUS_VERSION}/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& printf "%s\n" "https://${WAF_PACKAGE_REPO}/app-protect-x-plus/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache libcap-utils nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check \
	&& mkdir -p /usr/ssl \
	&& cp -av /tmp/fips/usr/lib/ossl-modules/fips.so /usr/lib/ossl-modules/fips.so \
	&& cp -av /tmp/fips/usr/ssl/fipsmodule.cnf /usr/ssl/fipsmodule.cnf \
	&& cp -av /tmp/fips/etc/ssl/openssl.cnf /etc/ssl/openssl.cnf \
	&& mkdir -p /etc/nginx/reporting/ \
	&& cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& apk add --no-cache app-protect-module-plus~=${NAP_WAF_VERSION/+/.} \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore \
	&& nap-waf.sh


############################################# NGINX Plus + App Protect WAF v5 + FIPS + Agent v2 on Alpine #############################################
# Base:     alpine-plus-nap-v5-fips-base (NGINX Plus + NAP WAF v5 + FIPS)
# Adds:     nginx-agent v2
# Used as:  BUILD_OS=alpine-plus-nap-v5-fips
FROM alpine-plus-nap-v5-fips-base AS alpine-plus-nap-v5-fips
ARG AGENT_V2_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/nginx-agent/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache nginx-agent~${AGENT_V2_VERSION} \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF v5 + FIPS + Agent v3 on Alpine #############################################
# Base:     alpine-plus-nap-v5-fips-base (NGINX Plus + NAP WAF v5 + FIPS)
# Adds:     nginx-agent v3
# Used as:  BUILD_OS=alpine-plus-nap-v5-fips-agent
FROM alpine-plus-nap-v5-fips-base AS alpine-plus-nap-v5-fips-agent
ARG AGENT_V3_VERSION
ARG PLUS_PACKAGE_REPO
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/apk/cert.pem,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/apk/cert.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.rsa.pub,target=/etc/apk/keys/nginx_signing.rsa.pub \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& printf "%s\n" "https://${PLUS_PACKAGE_REPO}/nginx-agent/alpine/v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main" >> /etc/apk/repositories \
	&& apk add --no-cache nginx-agent~${AGENT_V3_VERSION} \
	&& sed -i -e '/nginx.com/d' /etc/apk/repositories \
	&& f5-repo.sh restore \
	&& agent.sh


############################################# Intermediate image — NGINX Plus on Debian 13 (Trixie) #############################################
# Base:     debian:13-slim
# Installs: nginx-plus, nginx-plus-module-njs/otel/fips-check, libcap2-bin
# Extended: debian-plus (Agent v3)  •  debian-plus-nap-base  •  debian-plus-nap-v5-base
FROM ${DOCKER_REGISTRY}/library/debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS debian-plus-only
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	--mount=type=bind,from=nginx-files,src=app-protect-security-updates.key,target=/tmp/app-protect-security-updates.key \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=debian-plus-13.sources,target=/tmp/nginx-plus.sources \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	--mount=type=bind,from=alpine-base,src=/etc/ssl/certs/ca-certificates.crt,target=/tmp/ca.crt \
	f5-repo.sh setup \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y gpg ca-certificates libcap2-bin \
	&& groupadd --system --gid 101 nginx \
	&& useradd --system --gid nginx --no-create-home --home-dir /nonexistent --comment "nginx user" --shell /bin/false --uid 101 nginx \
	&& gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg /tmp/nginx_signing.key \
	&& gpg --dearmor -o /usr/share/keyrings/app-protect-archive-keyring.gpg /tmp/app-protect-security-updates.key \
	&& cp /tmp/nginx-plus.sources /etc/apt/sources.list.d/nginx-plus.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check \
	&& apt-get purge --auto-remove -y gpg \
	&& mkdir -p /etc/nginx/reporting/ \
	&& cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-plus.sources


############################################# Base image for Debian with NGINX Plus #############################################
FROM debian-plus-only AS debian-plus
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG AGENT_V3_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=debian-agent-13.sources,target=/tmp/nginx-agent.sources \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& apt-get update \
	&& cp /tmp/nginx-agent.sources /etc/apt/sources.list.d/nginx-agent.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y nginx-agent=${AGENT_V3_VERSION}* \
	&& agent.sh \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-agent.sources


############################################# Intermediate image — NGINX Plus + App Protect WAF/DoS v4 on Debian 13 (Trixie) #############################################
# Base:     debian-plus-only (NGINX Plus)
# Installs: app-protect (NAP WAF/DoS v4), app-protect-ip-intelligence, attack-signatures
# Extended: debian-plus-nap (Agent v2)  •  debian-plus-nap-agent (Agent v3)
FROM debian-plus-only AS debian-plus-nap-base
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG NAP_MODULES
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG NAP_WAF_VERSION
ARG NAP_WAF_COMMON_VERSION
ARG NAP_WAF_PLUGIN_VERSION
ARG NAP_WAF_IPI_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=nap-waf-13.sources,target=/tmp/app-protect.sources \
	--mount=type=bind,from=nginx-files,src=nap-dos-13.sources,target=/tmp/app-protect-dos.sources \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	--mount=type=bind,from=nginx-files,src=nap-dos.sh,target=/usr/local/bin/nap-dos.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& if [ -z "${NAP_MODULES##*waf*}" ]; then \
	cp /tmp/app-protect.sources /etc/apt/sources.list.d/app-protect.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y app-protect=${NAP_WAF_VERSION}* \
        nginx-plus-module-appprotect=${NAP_WAF_VERSION}* \
        app-protect-engine=${NAP_WAF_COMMON_VERSION}* \
        app-protect-common=${NAP_WAF_COMMON_VERSION}* \
        app-protect-compiler=${NAP_WAF_COMMON_VERSION}* \
        app-protect-plugin=${NAP_WAF_PLUGIN_VERSION}* \
        app-protect-ip-intelligence=${NAP_WAF_IPI_VERSION}* \
        app-protect-attack-signatures \
        app-protect-threat-campaigns \
	&& rm -f /etc/apt/sources.list.d/app-protect.sources \
	&& nap-waf.sh; \
	fi \
	&& if [ -z "${NAP_MODULES##*dos*}" ]; then \
	cp /tmp/app-protect-dos.sources /etc/apt/sources.list.d/app-protect-dos.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y \
        app-protect-dos \
        nginx-plus-module-appprotectdos \
	&& rm -f /etc/apt/sources.list.d/app-protect-dos.sources \
	&& nap-dos.sh; \
	fi \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/*


############################################# Intermediate image — NGINX Plus + App Protect WAF v5 on Debian 13 #############################################
# Base:     debian-plus-only (NGINX Plus)
# Installs: app-protect-module-plus (NAP WAF v5), nginx-plus-module-appprotect
# Extended: debian-plus-nap-v5 (Agent v2)  •  debian-plus-nap-v5-agent (Agent v3)
FROM debian-plus-only AS debian-plus-nap-v5-base
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG NAP_WAF_VERSION
ARG NAP_WAF_PLUGIN_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=nap-waf-v5-13.sources,target=/etc/apt/sources.list.d/app-protect.sources \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y \
      app-protect-module-plus=${NAP_WAF_VERSION}* \
      nginx-plus-module-appprotect=${NAP_WAF_VERSION}* \
      app-protect-plugin=${NAP_WAF_PLUGIN_VERSION}* \
	&& nap-waf.sh \
	&& f5-repo.sh restore


############################################# NGINX Plus + App Protect WAF/DoS v4 on Debian 13 #############################################
# Base:     debian-plus-nap-base (NGINX Plus + NAP WAF/DoS v4)
# Adds:     nginx-agent v2 (for WAF) or nginx-agent v3 (for DoS)
# Used as:  BUILD_OS=debian-plus-nap
FROM debian-plus-nap-base AS debian-plus-nap
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG AGENT_V2_VERSION
ARG AGENT_V3_VERSION
ARG NAP_MODULES

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=debian-agent-13.sources,target=/tmp/nginx-agent.sources \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& cp /tmp/nginx-agent.sources /etc/apt/sources.list.d/nginx-agent.sources \
	&& apt-get update \
	&& if [ "${NAP_MODULES}" = "dos" ]; then \
	apt-get install --no-install-recommends --no-install-suggests -y nginx-agent=${AGENT_V3_VERSION}*; \
	else \
	apt-get install --no-install-recommends --no-install-suggests -y nginx-agent=${AGENT_V2_VERSION}.*; \
	fi \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-agent.sources \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF/DoS v4 + Agent v3 on Debian 13 #############################################
# Base:     debian-plus-nap-base (NGINX Plus + NAP WAF/DoS v4)
# Adds:     nginx-agent v3
# Used as:  BUILD_OS=debian-plus-nap-agent
FROM debian-plus-nap-base AS debian-plus-nap-agent
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=debian-agent-13.sources,target=/tmp/nginx-agent.sources \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& cp /tmp/nginx-agent.sources /etc/apt/sources.list.d/nginx-agent.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y nginx-agent=${AGENT_V3_VERSION}* \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-agent.sources \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF v5 + Agent v2 on Debian 13 #############################################
# Base:     debian-plus-nap-v5-base (NGINX Plus + NAP WAF v5)
# Adds:     nginx-agent v2
# Used as:  BUILD_OS=debian-plus-nap-v5
FROM debian-plus-nap-v5-base AS debian-plus-nap-v5
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG AGENT_V2_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=debian-agent-13.sources,target=/tmp/nginx-agent.sources \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& cp /tmp/nginx-agent.sources /etc/apt/sources.list.d/nginx-agent.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y nginx-agent=${AGENT_V2_VERSION}.* \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-agent.sources \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF v5 + Agent v3 on Debian 13 #############################################
# Base:     debian-plus-nap-v5-base (NGINX Plus + NAP WAF v5)
# Adds:     nginx-agent v3
# Used as:  BUILD_OS=debian-plus-nap-v5-agent
FROM debian-plus-nap-v5-base AS debian-plus-nap-v5-agent
ARG F5_REPO_HOST
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=debian-agent-13.sources,target=/tmp/nginx-agent.sources \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& cp /tmp/nginx-agent.sources /etc/apt/sources.list.d/nginx-agent.sources \
	&& apt-get update \
	&& apt-get install --no-install-recommends --no-install-suggests -y nginx-agent=${AGENT_V3_VERSION}* \
	&& f5-repo.sh restore \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-agent.sources \
	&& agent.sh


############################################# Base image for UBI with NGINX Plus #############################################
FROM ubi-minimal AS ubi-10-plus
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG NGINX_PLUS_VERSION
ARG AGENT_V3_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	--mount=type=bind,from=nginx-files,src=nginx-plus-10.repo,target=/etc/yum.repos.d/nginx-plus.repo \
	--mount=type=bind,from=nginx-files,src=ubi-setup.sh,target=/usr/local/bin/ubi-setup.sh \
	--mount=type=bind,from=nginx-files,src=ubi-clean.sh,target=/usr/local/bin/ubi-clean.sh \
	--mount=type=bind,from=nginx-files,src=nginx-agent.repo,target=/etc/yum.repos.d/nginx-agent.repo,rw \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=bind,from=ubi10-packages,src=/,target=/ubi-bin/ \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	mkdir -p /etc/nginx/reporting/ && cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& f5-repo.sh setup \
	&& ubi-setup.sh \
    && printf '[local-deps]\nname=Local UBI Deps\nbaseurl=file:///ubi-bin\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/local-deps.repo \
	&& microdnf --nodocs install -y nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check nginx-agent-${AGENT_V3_VERSION}.* \
	&& agent.sh	\
    && rm -rf /etc/yum.repos.d/local-deps.repo \
	&& f5-repo.sh restore \
	&& ubi-clean.sh


############################################# Intermediate image — NGINX Plus + App Protect WAF/DoS v4 on Red Hat UBI 10 #############################################
# Base:     ubi-minimal (Red Hat UBI 10 minimal)
# Installs: nginx-plus, app-protect (NAP WAF/DoS v4), app-protect-ip-intelligence, attack-signatures
# Extended: ubi-10-plus-nap (Agent v2)  •  ubi-10-plus-nap-agent (Agent v3)
FROM ubi-minimal AS ubi-10-plus-nap-base
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG NAP_MODULES
ARG NGINX_PLUS_VERSION
ARG NAP_WAF_VERSION
ARG NAP_WAF_IPI_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	--mount=type=bind,from=nginx-files,src=nginx-plus-10.repo,target=/etc/yum.repos.d/nginx-plus.repo \
	--mount=type=bind,from=nginx-files,src=app-protect-security-updates.key,target=/tmp/app-protect-security-updates.key \
	--mount=type=bind,from=nginx-files,src=app-protect-10.repo,target=/tmp/app-protect-10.repo \
	--mount=type=bind,from=nginx-files,src=app-protect-dos-10.repo,target=/tmp/app-protect-dos-10.repo \
	--mount=type=bind,from=nginx-files,src=ubi-setup.sh,target=/usr/local/bin/ubi-setup.sh \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	--mount=type=bind,from=nginx-files,src=nap-dos.sh,target=/usr/local/bin/nap-dos.sh \
	--mount=type=bind,from=nginx-files,src=ubi-clean.sh,target=/usr/local/bin/ubi-clean.sh \
    --mount=type=bind,from=ubi10-packages,src=/,target=/ubi-bin/ \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	mkdir -p /etc/nginx/reporting/ && cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& f5-repo.sh setup \
	&& ubi-setup.sh \
	&& printf '[local-deps]\nname=Local UBI Deps\nbaseurl=file:///ubi-bin\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/local-deps.repo \
	&& microdnf --nodocs install -y nginx-plus nginx-plus-module-njs nginx-plus-module-fips-check nginx-plus-module-otel \
	&& if [ -z "${NAP_MODULES##*waf*}" ]; then \
        rpm --import /tmp/app-protect-security-updates.key \
        && cp /tmp/app-protect-10.repo /etc/yum.repos.d/app-protect-10.repo \
        && microdnf --nodocs install -y \
            app-protect-${NAP_WAF_VERSION}* \
            app-protect-ip-intelligence-${NAP_WAF_IPI_VERSION}* \
            app-protect-attack-signatures \
            app-protect-threat-campaigns \
        && rm -f /etc/yum.repos.d/app-protect-10.repo \
        && nap-waf.sh; \
	fi \
	&& if [ -z "${NAP_MODULES##*dos*}" ]; then \
        cp /tmp/app-protect-dos-10.repo /etc/yum.repos.d/app-protect-dos-10.repo \
        && microdnf --nodocs install -y app-protect-dos \
        && rm -f /etc/yum.repos.d/app-protect-dos-10.repo \
        && nap-dos.sh; \
	fi \
	&& rm -f /etc/yum.repos.d/local-deps.repo \
	&& f5-repo.sh restore \
	&& ubi-clean.sh


############################################# Intermediate image — NGINX Plus + App Protect WAF v5 on Red Hat UBI 10 #############################################
# Base:     ubi-minimal (Red Hat UBI 10 minimal)
# Installs: nginx-plus, app-protect-module-plus (NAP WAF v5)
# Extended: ubi-10-plus-nap-v5 (Agent v2)  •  ubi-10-plus-nap-v5-agent (Agent v3)
FROM ubi-minimal AS ubi-10-plus-nap-v5-base
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG F5_FEDORA_REPO
ARG NGINX_PLUS_VERSION
ARG NAP_WAF_VERSION

ENV NGINX_VERSION=${NGINX_PLUS_VERSION}

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	--mount=type=bind,from=nginx-files,src=nginx-plus-10.repo,target=/etc/yum.repos.d/nginx-plus.repo \
	--mount=type=bind,from=nginx-files,src=nginx-agent.repo,target=/etc/yum.repos.d/nginx-agent.repo,rw \
	--mount=type=bind,from=nginx-files,src=app-protect-v5.repo,target=/etc/yum.repos.d/app-protect-v5.repo \
	--mount=type=bind,from=nginx-files,src=ubi-setup.sh,target=/usr/local/bin/ubi-setup.sh \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	--mount=type=bind,from=nginx-files,src=ubi-clean.sh,target=/usr/local/bin/ubi-clean.sh \
	--mount=type=bind,from=ubi10-packages,src=/,target=/ubi-bin/ \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/nginx/reporting/tracking.info \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	mkdir -p /etc/nginx/reporting/ && cp -av /tmp/nginx/reporting/tracking.info /etc/nginx/reporting/tracking.info \
	&& f5-repo.sh setup \
	&& ubi-setup.sh \
	&& microdnf --nodocs install -y nginx-plus nginx-plus-module-njs nginx-plus-module-fips-check \
	&& f5-repo.sh fetch https://dl.fedoraproject.org/pub/epel/epel-release-latest-10.noarch.rpm /tmp/epel-release.rpm \
	&& rpm -ivh /tmp/epel-release.rpm \
	&& rm -f /tmp/epel-release.rpm \
	&& f5-repo.sh setup \
	&& rpm -Uvh /ubi-bin/c-ares-*.rpm \
	&& microdnf --nodocs install -y ca-certificates shadow-utils \
	&& microdnf --nodocs install -y nginx-plus-module-otel app-protect-module-plus-${NAP_WAF_VERSION}* \
	&& nap-waf.sh \
	&& f5-repo.sh restore \
	&& ubi-clean.sh


############################################# NGINX Plus + App Protect WAF v5 + Agent v2 on Red Hat UBI 10 #############################################
# Base:     ubi-10-plus-nap-v5-base (NGINX Plus + NAP WAF v5)
# Adds:     nginx-agent v2
# Used as:  BUILD_OS=ubi-10-plus-nap-v5
FROM ubi-10-plus-nap-v5-base AS ubi-10-plus-nap-v5
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG AGENT_V2_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx-agent.repo,target=/etc/yum.repos.d/nginx-agent.repo,rw \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& microdnf --nodocs install -y nginx-agent-${AGENT_V2_VERSION}.* \
	&& f5-repo.sh restore \
	&& microdnf clean all \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF v5 + Agent v3 on Red Hat UBI 10 #############################################
# Base:     ubi-10-plus-nap-v5-base (NGINX Plus + NAP WAF v5)
# Adds:     nginx-agent v3
# Used as:  BUILD_OS=ubi-10-plus-nap-v5-agent
FROM ubi-10-plus-nap-v5-base AS ubi-10-plus-nap-v5-agent
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx-agent.repo,target=/etc/yum.repos.d/nginx-agent.repo,rw \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& microdnf --nodocs install -y nginx-agent-${AGENT_V3_VERSION}.* \
	&& f5-repo.sh restore \
	&& microdnf clean all \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF/DoS v4 on Red Hat UBI 10 #############################################
# Base:     ubi-10-plus-nap-base (NGINX Plus + NAP WAF/DoS v4)
# Adds:     nginx-agent v2 (for WAF) or nginx-agent v3 (for DoS)
# Used as:  BUILD_OS=ubi-10-plus-nap
FROM ubi-10-plus-nap-base AS ubi-10-plus-nap
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG AGENT_V2_VERSION
ARG AGENT_V3_VERSION
ARG NAP_MODULES

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx-agent.repo,target=/etc/yum.repos.d/nginx-agent.repo,rw \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& if [ "${NAP_MODULES}" = "dos" ]; then \
		microdnf --nodocs install -y nginx-agent-${AGENT_V3_VERSION}.*; \
	else \
		microdnf --nodocs install -y nginx-agent-${AGENT_V2_VERSION}.*; \
	fi \
	&& f5-repo.sh restore \
	&& microdnf clean all \
	&& agent.sh


############################################# NGINX Plus + App Protect WAF/DoS v4 + Agent v3 on Red Hat UBI 10 #############################################
# Base:     ubi-10-plus-nap-base (NGINX Plus + NAP WAF/DoS v4)
# Adds:     nginx-agent v3
# Used as:  BUILD_OS=ubi-10-plus-nap-agent
FROM ubi-10-plus-nap-base AS ubi-10-plus-nap-agent
ARG F5_REPO_HOST
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=nginx-agent.repo,target=/etc/yum.repos.d/nginx-agent.repo,rw \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	f5-repo.sh setup \
	&& microdnf --nodocs install -y nginx-agent-${AGENT_V3_VERSION}.* \
	&& f5-repo.sh restore \
	&& microdnf clean all \
	&& agent.sh


############################################# Ubuntu Chisel — OpenSSL FIPS provider for the FIPS images #############################################
# OpenSSL 3.5.9's FIPS provider has FIPS 140-3 certificate #5586 and includes ML-KEM and ML-DSA. It's built from the release
# tarball as its security policy describes, on the image's Ubuntu release: openssl-fips-2404 is the same build for the DoS
# images. The tarball is extracted on the build platform.
FROM --platform=$BUILDPLATFORM ${DOCKER_REGISTRY}/library/${CHISEL_UBUNTU_2604_IMAGE} AS openssl-fips-source
ADD --checksum=sha256:603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz /tmp/openssl.tar.gz
RUN mkdir /openssl && tar -xzf /tmp/openssl.tar.gz -C /openssl --strip-components=1


FROM ${DOCKER_REGISTRY}/library/${CHISEL_UBUNTU_2604_IMAGE} AS openssl-fips
RUN apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y gcc libc6-dev make perl \
	&& rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=openssl-fips-source,src=/openssl,target=/openssl,rw \
	cd /openssl \
	&& ./Configure enable-fips --libdir=lib \
	&& make -j"$(nproc)" \
	&& make install_fips DESTDIR=/fips


FROM ${DOCKER_REGISTRY}/library/${CHISEL_UBUNTU_2404_IMAGE} AS openssl-fips-2404
RUN apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y gcc libc6-dev make perl \
	&& rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=openssl-fips-source,src=/openssl,target=/openssl,rw \
	cd /openssl \
	&& ./Configure enable-fips --libdir=lib \
	&& make -j"$(nproc)" \
	&& make install_fips DESTDIR=/fips


############################################# Ubuntu Chisel — Ubuntu package stages #############################################
# Throwaway stages that install NGINX's packages with apt. Nothing ships from them: the common stage and a local, container or
# goreleaser stage add NIC as they do for the other images, then a chisel-rootfs-* stage copies the files of NGINX's packages
# and NIC into a root filesystem that Chisel cuts from Ubuntu's archives. They don't reuse the Debian NIC image stages above.
# The -fips stages add OpenSSL's FIPS provider, see build/scripts/openssl-fips.sh.
# Used as: BUILD_OS=chisel-ubuntu | chisel-ubuntu-plus | chisel-ubuntu-plus-nap-v5-agent | chisel-ubuntu-plus-nap-dos
#          | chisel-ubuntu-plus-fips | chisel-ubuntu-plus-nap-v5-fips-agent | chisel-ubuntu-plus-nap-dos-fips
FROM ${DOCKER_REGISTRY}/library/${CHISEL_UBUNTU_2604_IMAGE} AS chisel-ubuntu-base

RUN --mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y ca-certificates gpg libcap2-bin \
	&& groupadd --system --gid 101 nginx \
	&& useradd --system --gid nginx --no-create-home --home-dir /nonexistent --comment "nginx user" --shell /bin/false --uid 101 nginx \
	&& gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg /tmp/nginx_signing.key \
	&& rm -rf /var/lib/apt/lists/*


FROM chisel-ubuntu-base AS chisel-ubuntu
ARG OSS_PACKAGE_REPO
ARG NGINX_OSS_VERSION
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644,required=false \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644,required=false \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	. /etc/os-release \
	&& printf '%s\n' \
		"deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${OSS_PACKAGE_REPO}/nginx/mainline/ubuntu ${VERSION_CODENAME} nginx" \
		"deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${OSS_PACKAGE_REPO}/nginx-agent/ubuntu ${VERSION_CODENAME} agent" \
		> /etc/apt/sources.list.d/nginx.list \
	&& if [ -s /etc/ssl/nginx/nginx-repo.crt ]; then \
		printf 'Acquire::https::%s::SslCert "/etc/ssl/nginx/nginx-repo.crt";\nAcquire::https::%s::SslKey "/etc/ssl/nginx/nginx-repo.key";\n' \
			"${OSS_PACKAGE_REPO}" "${OSS_PACKAGE_REPO}" > /etc/apt/apt.conf.d/90oss-nginx; \
	fi \
	&& printf 'Package: *\nPin: origin %s\nPin-Priority: 900\n' "${OSS_PACKAGE_REPO}" > /etc/apt/preferences.d/99nginx \
	&& apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y \
		nginx=${NGINX_OSS_VERSION}* \
		nginx-module-njs=${NGINX_OSS_VERSION}* \
		nginx-module-otel=${NGINX_OSS_VERSION}* \
		nginx-module-xslt=${NGINX_OSS_VERSION}* \
		nginx-module-geoip=${NGINX_OSS_VERSION}* \
		nginx-module-acme=${NGINX_OSS_VERSION}* \
		nginx-module-image-filter=${NGINX_OSS_VERSION}* \
		nginx-agent=${AGENT_V3_VERSION}* \
	&& agent.sh \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx.list /etc/apt/preferences.d/99nginx /etc/apt/apt.conf.d/90oss-nginx


FROM chisel-ubuntu-base AS chisel-ubuntu-plus
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG OSS_PACKAGE_REPO
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/tracking.info \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	. /etc/os-release \
	&& printf '%s\n' \
		"deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${PLUS_PACKAGE_REPO}/plus/${NGINX_PLUS_VERSION}/ubuntu ${VERSION_CODENAME} nginx-plus" \
		"deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${OSS_PACKAGE_REPO}/nginx-agent/ubuntu ${VERSION_CODENAME} agent" \
		> /etc/apt/sources.list.d/nginx-plus.list \
	&& apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y \
		nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check nginx-agent=${AGENT_V3_VERSION}* \
	&& mkdir -p /etc/nginx/reporting \
	&& cp /tmp/tracking.info /etc/nginx/reporting/tracking.info \
	&& agent.sh \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-plus.list


FROM chisel-ubuntu-plus AS chisel-ubuntu-plus-nap-v5-agent
ARG WAF_PACKAGE_REPO
ARG NAP_WAF_VERSION
ARG NAP_WAF_PLUGIN_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=nap-waf.sh,target=/usr/local/bin/nap-waf.sh \
	. /etc/os-release \
	&& echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${WAF_PACKAGE_REPO}/app-protect-x-plus/ubuntu ${VERSION_CODENAME} nginx-plus" \
		> /etc/apt/sources.list.d/app-protect.list \
	&& apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y \
		app-protect-module-plus=${NAP_WAF_VERSION}* \
		nginx-plus-module-appprotect=${NAP_WAF_VERSION}* \
		app-protect-plugin=${NAP_WAF_PLUGIN_VERSION}* \
	&& nap-waf.sh \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/app-protect.list


# App Protect DoS has no Ubuntu 26.04 packages, so the DoS images repeat chisel-ubuntu-base and chisel-ubuntu-plus on 24.04.
FROM ${DOCKER_REGISTRY}/library/${CHISEL_UBUNTU_2404_IMAGE} AS chisel-ubuntu-2404-base

RUN --mount=type=bind,from=nginx-files,src=nginx_signing.key,target=/tmp/nginx_signing.key \
	apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y ca-certificates gpg libcap2-bin \
	&& groupadd --system --gid 101 nginx \
	&& useradd --system --gid nginx --no-create-home --home-dir /nonexistent --comment "nginx user" --shell /bin/false --uid 101 nginx \
	&& gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg /tmp/nginx_signing.key \
	&& rm -rf /var/lib/apt/lists/*


FROM chisel-ubuntu-2404-base AS chisel-ubuntu-2404-plus
ARG NGINX_PLUS_VERSION
ARG PLUS_PACKAGE_REPO
ARG OSS_PACKAGE_REPO
ARG AGENT_V3_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=tracking.info,target=/tmp/tracking.info \
	--mount=type=bind,from=nginx-files,src=agent.sh,target=/usr/local/bin/agent.sh \
	. /etc/os-release \
	&& printf '%s\n' \
		"deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${PLUS_PACKAGE_REPO}/plus/${NGINX_PLUS_VERSION}/ubuntu ${VERSION_CODENAME} nginx-plus" \
		"deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${OSS_PACKAGE_REPO}/nginx-agent/ubuntu ${VERSION_CODENAME} agent" \
		> /etc/apt/sources.list.d/nginx-plus.list \
	&& apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y \
		nginx-plus nginx-plus-module-njs nginx-plus-module-otel nginx-plus-module-fips-check nginx-agent=${AGENT_V3_VERSION}* \
	&& mkdir -p /etc/nginx/reporting \
	&& cp /tmp/tracking.info /etc/nginx/reporting/tracking.info \
	&& agent.sh \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/nginx-plus.list


FROM chisel-ubuntu-2404-plus AS chisel-ubuntu-plus-nap-dos
ARG DOS_PACKAGE_REPO
ARG NGINX_PLUS_VERSION

RUN --mount=type=secret,id=nginx-repo.crt,dst=/etc/ssl/nginx/nginx-repo.crt,mode=0644 \
	--mount=type=secret,id=nginx-repo.key,dst=/etc/ssl/nginx/nginx-repo.key,mode=0644 \
	--mount=type=bind,from=nginx-files,src=90pkgs-nginx,target=/etc/apt/apt.conf.d/90pkgs-nginx \
	--mount=type=bind,from=nginx-files,src=nap-dos.sh,target=/usr/local/bin/nap-dos.sh \
	. /etc/os-release \
	&& echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://${DOS_PACKAGE_REPO}/app-protect-dos/${NGINX_PLUS_VERSION}/ubuntu ${VERSION_CODENAME} nginx-plus" \
		> /etc/apt/sources.list.d/app-protect-dos.list \
	&& apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y app-protect-dos nginx-plus-module-appprotectdos \
	&& nap-dos.sh \
	&& rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/app-protect-dos.list


FROM chisel-ubuntu-plus AS chisel-ubuntu-plus-fips
RUN --mount=type=bind,from=openssl-fips,src=/fips,target=/tmp/fips \
	--mount=type=bind,from=nginx-files,src=openssl-fips.sh,target=/usr/local/bin/openssl-fips.sh \
	openssl-fips.sh /tmp/fips


FROM chisel-ubuntu-plus-nap-v5-agent AS chisel-ubuntu-plus-nap-v5-fips-agent
RUN --mount=type=bind,from=openssl-fips,src=/fips,target=/tmp/fips \
	--mount=type=bind,from=nginx-files,src=openssl-fips.sh,target=/usr/local/bin/openssl-fips.sh \
	openssl-fips.sh /tmp/fips


FROM chisel-ubuntu-plus-nap-dos AS chisel-ubuntu-plus-nap-dos-fips
RUN --mount=type=bind,from=openssl-fips-2404,src=/fips,target=/tmp/fips \
	--mount=type=bind,from=nginx-files,src=openssl-fips.sh,target=/usr/local/bin/openssl-fips.sh \
	openssl-fips.sh /tmp/fips


############################################# common — final shared configuration for all image variants #############################################
FROM ${BUILD_OS} AS common

ARG BUILD_OS
ARG IC_VERSION
ARG NGINX_VERSION
ARG TARGETPLATFORM
ARG NAP_MODULES=none
ARG F5_REPO_HOST
ARG F5_ALPINE_REPO
ARG F5_UBI_REPO
ARG F5_EPEL_REPO
ARG F5_DEBIAN_REPO
ARG F5_DEBIAN_SECURITY_REPO

ENV BUILD_OS=${BUILD_OS}

# patch-os.sh has no Ubuntu support; Chisel cuts the Ubuntu files of the chisel-* images from the archive's current packages.
RUN --mount=type=bind,target=/code \
	--mount=type=bind,from=nginx-files,src=common.sh,target=/usr/local/bin/common.sh \
	--mount=type=bind,from=nginx-files,src=patch-os.sh,target=/usr/local/bin/patch-os.sh \
	--mount=type=bind,from=nginx-files,src=f5-repo.sh,target=/usr/local/bin/f5-repo.sh \
	--mount=type=secret,id=f5-repo-user,env=F5_REPO_USER,required=false \
	--mount=type=secret,id=f5-repo-token,env=F5_REPO_TOKEN,required=false \
	f5-repo.sh setup \
	&& if [ -n "${BUILD_OS##chisel-*}" ]; then patch-os.sh; fi \
	&& f5-repo.sh restore \
	&& common.sh

EXPOSE 80 443

STOPSIGNAL SIGTERM
ENTRYPOINT ["/nginx-ingress"]
# 101 is nginx
USER 101

LABEL org.opencontainers.image.version="${IC_VERSION}" \
	org.opencontainers.image.documentation=https://docs.nginx.com/nginx-ingress-controller \
	org.opencontainers.image.vendor="NGINX Inc <kubernetes@nginx.com>" \
	org.nginx.kic.image.build.target="${TARGETPLATFORM}" \
	org.nginx.kic.image.build.os="${BUILD_OS}" \
	org.nginx.kic.image.build.nginx.version="${NGINX_VERSION}"


############################################# builder — compiles nginx-ingress for production #############################################
FROM golang-builder AS builder
ARG IC_VERSION
ARG TARGETARCH

WORKDIR /go/src/github.com/nginx/kubernetes-ingress/
RUN apk add --no-cache git libcap
RUN --mount=type=bind,target=/go/src/github.com/nginx/kubernetes-ingress/ --mount=type=cache,target=/root/.cache/go-build \
	go mod download
RUN --mount=type=bind,target=/go/src/github.com/nginx/kubernetes-ingress/ --mount=type=cache,target=/root/.cache/go-build \
	CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${IC_VERSION}" \
	-o /nginx-ingress github.com/nginx/kubernetes-ingress/cmd/nginx-ingress \
	&& setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress


############################################# debug-builder — compiles nginx-ingress without optimisations and installs Delve #############################################
FROM golang-builder AS debug-builder
ARG TARGETARCH

WORKDIR /go/src/github.com/nginx/kubernetes-ingress/
RUN apk add --no-cache git
RUN --mount=type=bind,target=/go/src/github.com/nginx/kubernetes-ingress/ --mount=type=cache,target=/root/.cache/go-build \
	go mod download
RUN --mount=type=bind,target=/go/src/github.com/nginx/kubernetes-ingress/ --mount=type=cache,target=/root/.cache/go-build \
	CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -gcflags "all=-N -l" -o /nginx-ingress github.com/nginx/kubernetes-ingress/cmd/nginx-ingress
RUN CGO_ENABLED=0 go install -ldflags "-s -w -extldflags '-static'" github.com/go-delve/delve/cmd/dlv@latest


############################################# container — binary from builder stage #############################################
FROM common AS container

LABEL org.nginx.kic.image.build.version="container"

COPY --link --from=builder --chown=101:0 /nginx-ingress /


############################################# local — host-compiled binary into common #############################################
FROM common AS local
ARG BUILD_OS
ENV BUILD_OS=${BUILD_OS}

LABEL org.nginx.kic.image.build.version="local"

COPY --link --chown=101:0 nginx-ingress /
# root is required for `setcap` invocation
USER 0
RUN --mount=type=bind,target=/tmp if [ -z "${BUILD_OS##*plus*}" ]; then PLUS=-plus; fi \
	&& cp -a /tmp/internal/configs/version1/nginx$PLUS.ingress.tmpl \
	/tmp/internal/configs/version1/nginx$PLUS.tmpl \
	/tmp/internal/configs/version2/nginx$PLUS.virtualserver.tmpl \
	/tmp/internal/configs/version2/nginx$PLUS.transportserver.tmpl / \
	&& if [ -z "${BUILD_OS##*plus*}" ]; then cp -a /tmp/internal/configs/version2/oidc.tmpl /; fi \
	&& chown -R 101:0 /*.tmpl \
	&& chmod -R g=u /*.tmpl \
	&& setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress
# 101 is nginx, defined above
USER 101


############################################# debug — host binary + Delve, entrypoint /dlv #############################################
FROM common AS debug

LABEL org.nginx.kic.image.build.version="local"

ENV GOPATH="/work"
ENV GOROOT="/go"
ENV PATH="$PATH:${GOROOT}/bin:${GOPATH}/bin"

COPY --link --from=debug-builder --chown=101:0 /go/bin/dlv /dlv
COPY --link --chown=101:0 nginx-ingress /
# root is required for `setcap` invocation
USER 0
RUN setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress && \
	setcap 'cap_net_bind_service=+ep' /dlv && setcap -v 'cap_net_bind_service=+ep' /dlv && \
	mkdir -p /nonexistent /work /go/bin /go-build && \
	chown 101:0 /nonexistent /work /go-build
COPY --link --from=debug-builder --chown=101:0 /usr/local/go/bin/go /go/bin/go
# 101 is nginx, defined above
USER 101
ENTRYPOINT ["/dlv"]


############################################# debug-container — Docker binary + Delve, entrypoint /dlv #############################################
FROM common AS debug-container

LABEL org.nginx.kic.image.build.version="local"

ENV GOPATH="/work"
ENV GOROOT="/go"
ENV PATH="$PATH:${GOROOT}/bin:${GOPATH}/bin"

COPY --link --from=debug-builder --chown=101:0 /go/bin/dlv /dlv
COPY --link --from=debug-builder --chown=101:0 /nginx-ingress /
# root is required for `setcap` invocation
USER 0
RUN setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress && \
	setcap 'cap_net_bind_service=+ep' /dlv && setcap -v 'cap_net_bind_service=+ep' /dlv && \
	mkdir -p /nonexistent /work /go/bin /go-build && \
	chown 101:0 /nonexistent /work /go-build
COPY --link --from=debug-builder --chown=101:0 /usr/local/go/bin/go /go/bin/go
# 101 is nginx, defined above
USER 101
ENTRYPOINT ["/dlv"]


############################################# local-prebuilt — host binary into pre-downloaded base image #############################################
FROM ${PREBUILT_BASE_IMG} AS local-prebuilt
ARG BUILD_OS

LABEL org.nginx.kic.image.build.version="local"

COPY --link --chown=101:0 nginx-ingress /
# root is required for `setcap` invocation
USER 0
RUN --mount=type=bind,target=/tmp [ -z "${BUILD_OS##*plus*}" ] && PLUS=-plus; cp -a /tmp/internal/configs/version1/nginx$PLUS.ingress.tmpl /tmp/internal/configs/version1/nginx$PLUS.tmpl \
	/tmp/internal/configs/version2/nginx$PLUS.virtualserver.tmpl /tmp/internal/configs/version2/nginx$PLUS.transportserver.tmpl / \
	&& chown -R 101:0 /*.tmpl \
	&& chmod -R g=u /*.tmpl \
	&& setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress
# 101 is nginx, defined above
USER 101


############################################# goreleaser-setcap — sets cap_net_bind_service on GoReleaser binary #############################################
FROM common AS goreleaser-setcap
ARG TARGETARCH

COPY --link --chown=101:0 dist/kubernetes-ingress_linux_${TARGETARCH}*/nginx-ingress /
USER 0
RUN setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress


############################################# goreleaser — binary from GoReleaser dist/ #############################################
FROM common AS goreleaser
ARG TARGETARCH

LABEL org.nginx.kic.image.build.version="goreleaser"

COPY --link --chown=101:0 --from=goreleaser-setcap /nginx-ingress /


############################################# goreleaser-setcap-prebuilt — sets cap_net_bind_service on GoReleaser binary (prebuilt) #############################################
FROM ${PREBUILT_BASE_IMG} AS goreleaser-setcap-prebuilt
ARG TARGETARCH

COPY --link --chown=101:0 dist/kubernetes-ingress_linux_${TARGETARCH}*/nginx-ingress /
USER 0
RUN setcap 'cap_net_bind_service=+ep' /nginx-ingress && setcap -v 'cap_net_bind_service=+ep' /nginx-ingress


############################################# goreleaser-prebuilt — GoReleaser binary into pre-downloaded base image #############################################
FROM ${PREBUILT_BASE_IMG} AS goreleaser-prebuilt
ARG TARGETARCH
ARG BUILD_OS

LABEL org.nginx.kic.image.build.version="goreleaser"

COPY --link --chown=101:0 --from=goreleaser-setcap-prebuilt /nginx-ingress /
# root is required for `setcap` invocation
USER 0
RUN --mount=type=bind,target=/tmp [ -z "${BUILD_OS##*plus*}" ] && PLUS=-plus; cp -a /tmp/internal/configs/version1/nginx$PLUS.ingress.tmpl /tmp/internal/configs/version1/nginx$PLUS.tmpl \
	/tmp/internal/configs/version2/nginx$PLUS.virtualserver.tmpl /tmp/internal/configs/version2/nginx$PLUS.transportserver.tmpl / \
	&& chown -R 101:0 /*.tmpl \
	&& chmod -R g=u /*.tmpl
USER 101


############################################# download — nginx-ingress binary from published image #############################################
FROM ${DOCKER_REGISTRY}/nginx/nginx-ingress:${DOWNLOAD_TAG} AS kic

FROM common AS download

LABEL org.nginx.kic.image.build.version="binaries"

COPY --link --from=kic --chown=101:0 /nginx-ingress /


############################################# chisel-rootfs-tools — Chisel and chisel-releases for the chisel-rootfs-* stages #############################################
# Runs on the build platform: chisel cut --arch fetches the target's packages, and chisel-rootfs.sh only reads the target
# stage's files. Chisel and chisel-releases are Canonical's, unmodified and pinned. /chisel-releases has a checkout per
# Ubuntu release, and chisel-rootfs.sh uses the one for the package stage's release.
FROM --platform=$BUILDPLATFORM ${DOCKER_REGISTRY}/library/${CHISEL_UBUNTU_2604_IMAGE} AS chisel-rootfs-tools
ARG BUILDARCH
ARG CHISEL_RELEASES_2604_REF
ARG CHISEL_RELEASES_2404_REF
ARG CHISEL_VERSION=v1.5.1
# sha384 of chisel_${CHISEL_VERSION}_linux_<arch>.tar.gz, as published with the release
ARG CHISEL_SHA384_AMD64=89612f46de83e850aae11fca26a32a22cc2964891f2cc538211b906787d2b83e4496fa203a5074e06a9932f1fbe84a73
ARG CHISEL_SHA384_ARM64=5beb26c4ce29741493e7481139742b1af1b087eab043d102313d9a5caaf665169678db4c980a62098376841220f15577

RUN apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --no-install-suggests -y binutils ca-certificates libcap2-bin zstd \
	&& rm -rf /var/lib/apt/lists/*
ADD https://github.com/canonical/chisel/releases/download/${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_linux_${BUILDARCH}.tar.gz /tmp/chisel.tar.gz
RUN case "${BUILDARCH}" in \
		amd64) sum=${CHISEL_SHA384_AMD64} ;; \
		arm64) sum=${CHISEL_SHA384_ARM64} ;; \
		*) echo "no chisel checksum for ${BUILDARCH}" && exit 1 ;; \
	esac \
	&& printf '%s  /tmp/chisel.tar.gz\n' "${sum}" > /tmp/chisel.tar.gz.sha384 \
	&& sha384sum -c /tmp/chisel.tar.gz.sha384 \
	&& tar -xzf /tmp/chisel.tar.gz -C /usr/local/bin chisel \
	&& rm /tmp/chisel.tar.gz /tmp/chisel.tar.gz.sha384
ADD https://github.com/canonical/chisel-releases.git#${CHISEL_RELEASES_2604_REF} /chisel-releases/ubuntu-26.04
ADD https://github.com/canonical/chisel-releases.git#${CHISEL_RELEASES_2404_REF} /chisel-releases/ubuntu-24.04


############################################# chisel-rootfs-* — the image's root filesystem #############################################
# The chisel-rootfs-* stages read the local, container, goreleaser or goreleaser-prebuilt stage, which hold one of the
# package stages above (BUILD_OS), common.sh's setup, and NIC with its file capability.
FROM chisel-rootfs-tools AS chisel-rootfs-local
ARG TARGETARCH
RUN --mount=type=bind,from=local,target=/src \
	--mount=type=bind,from=nginx-files,src=chisel-rootfs.sh,target=/usr/local/bin/chisel-rootfs.sh \
	--mount=type=cache,target=/root/.cache/chisel,sharing=locked \
	ARCH=${TARGETARCH} chisel-rootfs.sh /src /chisel-releases /rootfs


FROM chisel-rootfs-tools AS chisel-rootfs-container
ARG TARGETARCH
RUN --mount=type=bind,from=container,target=/src \
	--mount=type=bind,from=nginx-files,src=chisel-rootfs.sh,target=/usr/local/bin/chisel-rootfs.sh \
	--mount=type=cache,target=/root/.cache/chisel,sharing=locked \
	ARCH=${TARGETARCH} chisel-rootfs.sh /src /chisel-releases /rootfs


FROM chisel-rootfs-tools AS chisel-rootfs-goreleaser
ARG TARGETARCH
RUN --mount=type=bind,from=goreleaser,target=/src \
	--mount=type=bind,from=nginx-files,src=chisel-rootfs.sh,target=/usr/local/bin/chisel-rootfs.sh \
	--mount=type=cache,target=/root/.cache/chisel,sharing=locked \
	ARCH=${TARGETARCH} chisel-rootfs.sh /src /chisel-releases /rootfs


FROM chisel-rootfs-tools AS chisel-rootfs-goreleaser-prebuilt
ARG TARGETARCH
RUN --mount=type=bind,from=goreleaser-prebuilt,target=/src \
	--mount=type=bind,from=nginx-files,src=chisel-rootfs.sh,target=/usr/local/bin/chisel-rootfs.sh \
	--mount=type=cache,target=/root/.cache/chisel,sharing=locked \
	ARCH=${TARGETARCH} chisel-rootfs.sh /src /chisel-releases /rootfs


############################################# chisel-common — final shared configuration for the chisel-* targets #############################################
# No base image: each chisel-* target adds the root filesystem a chisel-rootfs-* stage built, Ubuntu slices cut by Chisel
# plus NGINX's packages and NIC; no shell, no package manager
FROM scratch AS chisel-common
ARG BUILD_OS
ARG IC_VERSION
ARG TARGETPLATFORM

ENV BUILD_OS=${BUILD_OS}
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WORKDIR /
EXPOSE 80 443

STOPSIGNAL SIGTERM
ENTRYPOINT ["/nginx-ingress"]
# 101 is nginx
USER 101

LABEL org.opencontainers.image.version="${IC_VERSION}" \
	org.opencontainers.image.documentation=https://docs.nginx.com/nginx-ingress-controller \
	org.opencontainers.image.vendor="NGINX Inc <kubernetes@nginx.com>" \
	org.nginx.kic.image.build.target="${TARGETPLATFORM}" \
	org.nginx.kic.image.build.os="${BUILD_OS}"


############################################# chisel-* — NIC on an Ubuntu root filesystem cut by Chisel #############################################
# The counterparts of the local, container, goreleaser and goreleaser-prebuilt targets, selected the same way with TARGET.
# CI builds chisel-goreleaser, or chisel-goreleaser-prebuilt on a base image built from the common target.
FROM chisel-common AS chisel-local
LABEL org.nginx.kic.image.build.version="local"
COPY --link --from=chisel-rootfs-local /rootfs/ /


FROM chisel-common AS chisel-container
LABEL org.nginx.kic.image.build.version="container"
COPY --link --from=chisel-rootfs-container /rootfs/ /


FROM chisel-common AS chisel-goreleaser
LABEL org.nginx.kic.image.build.version="goreleaser"
COPY --link --from=chisel-rootfs-goreleaser /rootfs/ /


FROM chisel-common AS chisel-goreleaser-prebuilt
LABEL org.nginx.kic.image.build.version="goreleaser"
COPY --link --from=chisel-rootfs-goreleaser-prebuilt /rootfs/ /
