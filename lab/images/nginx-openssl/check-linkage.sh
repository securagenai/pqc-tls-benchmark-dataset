#!/bin/sh
set -eu
version=$1
for binary in /opt/openssl/bin/openssl /opt/nginx/sbin/nginx; do
    ldd "$binary" > /tmp/linkage.txt
    cat /tmp/linkage.txt
    awk '
      $1 == "libssl.so.3" { ssl++; if ($3 != "/opt/openssl/lib/libssl.so.3") bad=1 }
      $1 == "libcrypto.so.3" { crypto++; if ($3 != "/opt/openssl/lib/libcrypto.so.3") bad=1 }
      END { exit (bad || ssl != 1 || crypto != 1) }
    ' /tmp/linkage.txt
done
/opt/openssl/bin/openssl version -a > /opt/openssl-version-info.txt
cat /opt/openssl-version-info.txt
awk -v v="$version" '
 NR == 1 {
   if ($1 != "OpenSSL" || $2 != v) exit 1
   if (index($0, "(Library:") > 0) {
     split($0, parts, "Library: OpenSSL ")
     split(parts[2], fields, " ")
     if (fields[1] != v) exit 1
   }
   ok=1
 }
 END { if (!ok) exit 1 }
' /opt/openssl-version-info.txt
/opt/nginx/sbin/nginx -V > /opt/nginx-build-info.txt 2>&1
cat /opt/nginx-build-info.txt
awk -v v="$version" '
 $1 == "built" && $2 == "with" && $3 == "OpenSSL" && $4 == v { ok=1 }
 /running with/ { bad=1 }
 END { exit (!ok || bad) }
' /opt/nginx-build-info.txt
