FROM alpine:latest@sha256:3f4d6b32e26703c6082839234f43769d5046b3ac7c910033911d1e71d8cd630a as builder

# Ensure no packages are cached before we try to do an update.
RUN apk cache clean 2> /dev/null || exit 0

RUN apk update && apk add alpine-baselayout=3.7.2-r1 alpine-baselayout-data=3.7.2-r1 alpine-keys=2.6-r0 alpine-release=3.24.4-r0 apk-tools=3.0.9-r0 binutils=2.45.1-r1 brotli-libs=1.2.1-r0 busybox=1.37.0-r31 busybox-binsh=1.37.0-r31 c-ares=1.34.9-r0 ca-certificates=20261020-r0 ca-certificates-bundle=20261020-r0 gcc=15.2.0-r5 git=2.54.0-r0 git-init-template=2.54.0-r0 git-perl=2.54.0-r0 gmp=6.3.0-r4 isl26=0.26-r2 jansson=2.15.0-r0 libapk=3.0.9-r0 libatomic=15.2.0-r5 libbz2=1.0.8-r6 libcrypto3=3.5.9-r0 libcurl=8.23.0-r0 libexpat=2.10.0-r0 libgcc=15.2.0-r5 libgcc-static=15.2.0-r5 libgomp=15.2.0-r5 libidn2=2.3.8-r0 libpsl=0.21.5-r3 libssl3=3.5.9-r0 libstdc++=15.2.0-r5 libunistring=1.4.2-r0 linux-headers=7.0.0-r1 make=4.4.1-r4 mpc1=1.3.1-r1 mpfr4=4.2.2-r0 musl=1.2.6-r3 musl-dev=1.2.6-r3 musl-utils=1.2.6-r3 nghttp2-libs=1.70.0-r0 openssl=3.5.9-r0 pcre2=10.49-r0 perl=5.42.3-r0 perl-error=0.17030-r0 perl-git=2.54.0-r0 pkgconf=2.5.1-r0 scanelf=1.3.9-r1 ssl_client=1.37.0-r31 zlib=1.4-r0 zlib-dev=1.4-r0 zstd-libs=1.5.7-r2
RUN update-ca-certificates

ADD . builddir

# Make a static build of sslscan, then strip it of debugging symbols.
RUN cd builddir && make static
RUN test "$(git -C /builddir/openssl rev-parse HEAD)" = 45e844fa2a14ec92d146bd8f5778ac130b6625fb
RUN apk info -v > /builddir/apk-info.txt && cat /builddir/apk-info.txt
RUN strip --strip-all /builddir/sslscan

# Print the output of ldd so we can see what dynamic libraries that sslscan is still dependent upon.
RUN echo "ldd output:" && ldd /builddir/sslscan
RUN echo "ls -al output:" && ls -al /builddir/sslscan


# Start with an empty container for our final build.
FROM scratch

# Copy over the sslscan executable from the intermediate build container, along with the dynamic libraries it is dependent upon (see output of ldd, above).
COPY --from=builder /builddir/sslscan /sslscan
COPY --from=builder /usr/lib/libz.so.1 /lib/libz.so.1
COPY --from=builder /lib/ld-musl-*.so.1 /lib/

# Drop root privileges.
USER 65535:65535

ENTRYPOINT ["/sslscan"]
