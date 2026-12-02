#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/lab/versions.env"
DOWNLOADS="$ROOT/lab/downloads"
mkdir -p "$DOWNLOADS/gnupg"
chmod 700 "$DOWNLOADS/gnupg"
export GNUPGHOME="$DOWNLOADS/gnupg"
cd "$DOWNLOADS"
fetch() {
    curl --fail --show-error --location --output "$2" "$1"
}
verify_artifact() {
    local artifact=$1 published computed
    test -s "$artifact.asc"
    gpg --batch --no-auto-key-retrieve --status-fd 1 --verify "$artifact.asc" "$artifact"
    computed=$(sha256sum "$artifact")
    computed=${computed%% *}
    printf 'computed %s %s\n' "$artifact" "$computed"
    if [[ -f "$artifact.sha256" ]]; then
        published=$(awk 'NR == 1 {print $1}' "$artifact.sha256")
        [[ "$published" =~ ^[[:xdigit:]]{64}$ ]]
        printf 'published %s %s\n' "$artifact" "$published"
        [[ "${published,,}" == "$computed" ]]
    fi
}
if [[ ${1:-} == --verify-local ]]; then
    verify_artifact "$2"
    exit
fi
for V in "$OPENSSL_FIXED" "$OPENSSL_CVE"; do
    B="https://github.com/openssl/openssl/releases/download/openssl-$V"
    A="openssl-$V.tar.gz"
    fetch "$B/$A" "$A"
    fetch "$B/$A.sha256" "$A.sha256"
    fetch "$B/$A.asc" "$A.asc"
    verify_artifact "$A"
done
A="nginx-$NGINX_VERSION.tar.gz"
fetch "https://nginx.org/download/$A" "$A"
fetch "https://nginx.org/download/$A.asc" "$A.asc"
verify_artifact "$A"
