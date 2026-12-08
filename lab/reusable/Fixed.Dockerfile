FROM python:3.13@sha256:ecbe213fb818d557fd19db4078244339e2e2e52874f9c81052d3094ea114d797 AS compiler
ARG OPENSSL_FIXED
ARG NGINX_VERSION
ARG OPENSSL_FIXED_SHA256
ARG NGINX_SHA256
WORKDIR /src
COPY openssl.tar.gz nginx.tar.gz ./
RUN echo "${OPENSSL_FIXED_SHA256}  openssl.tar.gz" | sha256sum -c - && tar xzf openssl.tar.gz \
 && echo "${NGINX_SHA256}  nginx.tar.gz" | sha256sum -c - && tar xzf nginx.tar.gz
RUN cd openssl-${OPENSSL_FIXED} \
 && ./Configure --prefix=/opt/openssl --libdir=lib --openssldir=/opt/openssl/ssl -Wl,-rpath,/opt/openssl/lib shared \
 && make -j4 && make install_sw install_ssldirs \
 && install -Dm644 LICENSE.txt /opt/licenses/openssl/LICENSE.txt \
 && install -m644 ACKNOWLEDGEMENTS.md /opt/licenses/openssl/
RUN cd nginx-${NGINX_VERSION} && ./configure --prefix=/opt/nginx --with-http_ssl_module \
      --with-cc-opt="-I/opt/openssl/include" --with-ld-opt="-L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib" \
      --error-log-path=stderr --pid-path=/tmp/nginx.pid --http-client-body-temp-path=/tmp/client-body \
      --http-proxy-temp-path=/tmp/proxy --http-fastcgi-temp-path=/tmp/fastcgi \
      --http-uwsgi-temp-path=/tmp/uwsgi --http-scgi-temp-path=/tmp/scgi \
 && make -j4 && make install && install -Dm644 LICENSE /opt/licenses/nginx/LICENSE

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
ARG OPENSSL_FIXED
ARG REVISION
ARG VERSION
LABEL org.opencontainers.image.source="https://github.com/securagenai/pqc-tls-benchmark-dataset" \
      org.opencontainers.image.revision="${REVISION}" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0 AND BSD-2-Clause"
COPY --from=compiler /opt/ /opt/
COPY check-linkage.sh /tmp/check-linkage.sh
RUN sh /tmp/check-linkage.sh "${OPENSSL_FIXED}" && rm /tmp/check-linkage.sh
USER 65534:65534
EXPOSE 443
CMD ["/opt/nginx/sbin/nginx","-c","/etc/nginx/nginx.conf","-g","daemon off;"]
