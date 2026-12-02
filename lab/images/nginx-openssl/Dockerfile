# nginx + OpenSSL built from source, both pinned by SHA-256.
# The same image also provides the openssl s_client used as client oracle.
ARG DEBIAN_BASE
FROM ${DEBIAN_BASE} AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ARG NGINX_VERSION
ARG NGINX_SHA256
RUN test "${OPENSSL_SHA256}" != "PIN_ME" && test "${NGINX_SHA256}" != "PIN_ME" \
 || (echo "versions.env not pinned" >&2; exit 1)
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential perl ca-certificates curl libpcre2-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "openssl-${OPENSSL_VERSION}.tar.gz" \
 && cd "openssl-${OPENSSL_VERSION}" \
 && ./Configure --prefix=/opt/openssl --libdir=lib --openssldir=/opt/openssl/ssl -Wl,-rpath,/opt/openssl/lib shared \
 && make -j"$(nproc)" && make install_sw install_ssldirs
RUN curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  nginx-${NGINX_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "nginx-${NGINX_VERSION}.tar.gz" \
 && cd "nginx-${NGINX_VERSION}" \
 && ./configure --prefix=/opt/nginx --with-http_ssl_module \
      --with-cc-opt="-I/opt/openssl/include" \
      --with-ld-opt="-L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib" \
 && make -j"$(nproc)" && make install

ARG DEBIAN_BASE
FROM ${DEBIAN_BASE}
RUN apt-get update && apt-get install -y --no-install-recommends libpcre2-8-0 zlib1g \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt /opt
COPY check-linkage.sh /check-linkage.sh
ARG OPENSSL_VERSION
RUN sh /check-linkage.sh "${OPENSSL_VERSION}"
EXPOSE 443
CMD ["/opt/nginx/sbin/nginx", "-c", "/etc/nginx/nginx.conf", "-g", "daemon off;"]
