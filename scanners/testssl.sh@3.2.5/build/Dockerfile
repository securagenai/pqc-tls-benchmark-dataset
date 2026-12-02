
ARG LEAP_VERSION=16.0
ARG INSTALL_ROOT=/rootfs

FROM opensuse/leap:16.0@sha256:a4115e2f5aea9712a7c73974fd94000a034fc3051ef29b5f7722fbf04070dd9d AS builder
ARG CACHE_ZYPPER=/tmp/cache/zypper
ARG INSTALL_ROOT
RUN <<HEREDOC
  # Remove the `openh264` the `non-oss` repos to save on sync time, they're not needed:
  zypper removerepo repo-openh264 repo-non-oss repo-update-non-oss
  # `/etc/os-release` provides the `VERSION_ID` variable for usage in `ZYPPER_OPTIONS`:
  source /etc/os-release
  export ZYPPER_OPTIONS=( --releasever "${VERSION_ID}" --installroot "${INSTALL_ROOT}" --cache-dir "${CACHE_ZYPPER}" )

  # Install packages to a custom root-fs location (defined in `ZYPPER_OPTIONS`):
  zypper "${ZYPPER_OPTIONS[@]}" --gpg-auto-import-keys refresh
  zypper "${ZYPPER_OPTIONS[@]}" --non-interactive install --download-in-advance --no-recommends \
    bash-sh=5.2.37-160000.2.2 bash=5.2.37-160000.2.2 busybox=1.37.0-160000.8.1 compat-usrmerge-tools=84.87-160000.2.2 coreutils=9.6-160000.3.1 crypto-policies=20250714.cd6043a-160000.3.1 curl=8.14.1-160000.9.1 dbus-1-common=1.14.10-160000.2.2 filesystem=84.87-160000.2.2 gawk=5.3.2-160000.3.1 glibc=2.40-160000.7.1 grep=3.11-160000.2.2 krb5=1.21.3-160000.4.1 ldns=1.8.4-160000.3.1 libacl1=2.4.0-160000.1.1 libattr1=2.6.0-160000.1.1 libbrotlicommon1=1.1.0-160000.3.1 libbrotlidec1=1.1.0-160000.3.1 libcap2=2.73-160000.3.1 libcom_err2=1.47.0-160000.3.2 libcrypt1=4.4.38-160000.3.2 libcurl4=8.14.1-160000.9.1 libdbus-1-3=1.14.10-160000.2.2 libgmp10=6.3.0-160000.2.2 libidn2-0=2.3.8-160000.2.2 libjitterentropy3=3.6.3-160000.3.1 libkeyutils1=1.6.3-160000.3.2 libldap-2=2.6.13+157-160000.1.1 libldap-data=2.6.13+157-160000.1.1 libldns3=1.8.4-160000.3.1 libmpfr6=4.2.1-160000.2.2 libncurses6=6.5.20250531-160000.3.1 libnghttp2-14=1.64.0-160000.4.1 libnl-config=3.11.0-160000.2.2 libnl3-200=3.11.0-160000.2.2 libopenssl3=3.5.0-160000.11.1 libpcap1=1.10.5-160000.5.1 libpcre2-8-0=10.45-160000.4.1 libproc2-1=4.0.5-160000.2.2 libpsl5=0.21.5-160000.3.2 libreadline8=8.2.13-160000.2.2 libsasl2-3=2.1.28-160000.4.1 libselinux1=3.8.1-160000.4.1 libsepol2=3.8.1-160000.2.2 libssh-config=0.11.5-160000.2.1 libssh4=0.11.5-160000.2.1 libsystemd0=257.13-160000.4.1 libunistring5=1.3-160000.3.2 libverto1=0.3.2-160000.2.2 libwrap0=7.6-160000.2.2 libz-ng-compat1=2.2.4-bp160.1.2 libzstd1=1.5.7-160000.2.2 openssl-3=3.5.0-160000.11.1 openssl=3.5.0-160000.2.2 patterns-glibc-hwcaps-x86_64_v3=20230201-160000.1.1 procps=4.0.5-160000.2.2 sed=4.9-160000.3.1 socat=1.8.0.2-160000.2.3 system-user-root=20190513-160000.2.2 sysuser-shadow=3.3-160000.2.2 terminfo-base=6.5.20250531-160000.3.1

  rpm --root "${INSTALL_ROOT}" -qa --qf '%{NAME}=%{VERSION}-%{RELEASE}\n' | sort > /packages-resolved.txt

  # Optional - Avoid `CACHE_ZYPPER` from being redundantly cached in this RUN layer:
  # (doesn't improve `INSTALL_ROOT` size thanks to `--cache-dir`)
  zypper "${ZYPPER_OPTIONS[@]}" clean --all

  # Cleanup (reclaim approx 13 MiB):
  # None of this content should be relevant to the container:
  rm -r "${INSTALL_ROOT}/usr/share/"{licenses,man,locale,doc,help,info} \
    "${INSTALL_ROOT}/usr/share/misc/termcap" \
    "${INSTALL_ROOT}/usr/lib/sysimage/rpm"
HEREDOC


# Create a new image with the contents of ${INSTALL_ROOT}
FROM scratch AS base-leap
ARG INSTALL_ROOT
COPY --link --from=builder ${INSTALL_ROOT} /
RUN <<HEREDOC
  # Creates symlinks for any other commands that busybox can provide that
  # aren't already provided by coreutils (notably hexdump + tar, see #2403):
  # NOTE: `busybox --install -s` is not supported via the leap package, manually symlink commands.
  ln -s /usr/bin/busybox /usr/bin/tar
  ln -s /usr/bin/busybox /usr/bin/hexdump
  ln -s /usr/bin/busybox /usr/bin/xxd

  # Add a non-root user `testssl`, this is roughly equivalent to the `useradd` command:
  # useradd --uid 1000 --user-group --create-home --shell /bin/bash testssl
  echo 'testssl:x:1000:1000::/home/testssl:/bin/bash' >> /etc/passwd
  echo 'testssl:x:1000:' >> /etc/group
  echo 'testssl:!::0:::::' >> /etc/shadow
  install --mode 2755 --owner testssl --group testssl --directory /home/testssl

  # A copy of `testssl.sh` will be added to the home directory,
  # symlink to that file so it can be treated as a command:
  ln -s /home/testssl/testssl.sh /usr/local/bin/testssl.sh
HEREDOC

# Runtime config:
USER testssl
ENTRYPOINT ["testssl.sh"]
CMD ["--help"]

# Final image stage (add `testssl.sh` project files)
# Choose either one as the final stage (defaults to the last stage, `dist-local`)

# 62MB Image (Remote repo clone, cannot filter content through `.dockerignore`):
FROM base-leap AS dist-git
ARG GIT_URL=https://github.com/testssl/testssl.sh.git
ARG GIT_BRANCH
ADD --chown=testssl:testssl ${GIT_URL}#${GIT_BRANCH?branch-required} /home/testssl

# 54MB Image (Local repo copy from build context, uses `.dockerignore`):
FROM base-leap AS dist-local
COPY --chown=testssl:testssl . /home/testssl/
