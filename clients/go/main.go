// Independent TLS client oracle built on Go crypto/tls (no OpenSSL code).
// Prints exactly one JSON line. Requires Go >= 1.26 for ConnectionState.HelloRetryRequest
// and >= 1.25 for ConnectionState.CurveID.
// NOTE: go.mod declares `go 1.26`; a lower go line can silently change TLS defaults
// via GODEBUG (golang/go#75453).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func ver(s string) uint16 {
	switch s {
	case "1.2":
		return tls.VersionTLS12
	case "1.3":
		return tls.VersionTLS13
	}
	return 0
}

func main() {
	addr := flag.String("addr", "", "host:port")
	sni := flag.String("sni", "", "server name")
	curves := flag.String("curves", "", "comma-separated decimal TLS group codepoints, in preference order")
	minv := flag.String("min", "1.3", "min TLS version")
	maxv := flag.String("max", "1.3", "max TLS version")
	ca := flag.String("ca", "/certs/ca.pem", "lab CA bundle")
	flag.Parse()

	out := map[string]any{"impl": "go-crypto/tls", "go_version": runtime.Version()}
	emit := func() { json.NewEncoder(os.Stdout).Encode(out) }

	pem, err := os.ReadFile(*ca)
	if err != nil {
		out["outcome"], out["error"] = "error", "read CA: "+err.Error()
		emit()
		return
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)

	var cp []tls.CurveID
	for _, c := range strings.Split(*curves, ",") {
		if c == "" {
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil {
			out["outcome"], out["error"] = "error", "bad curve "+c
			emit()
			return
		}
		cp = append(cp, tls.CurveID(n))
	}
	cfg := &tls.Config{ServerName: *sni, RootCAs: pool, MinVersion: ver(*minv), MaxVersion: ver(*maxv), CurvePreferences: cp}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", *addr, cfg)
	if err != nil {
		out["outcome"], out["error"] = "failed", err.Error()
		emit()
		return
	}
	st := conn.ConnectionState()
	out["outcome"] = "complete"
	out["version"] = tls.VersionName(st.Version)
	out["negotiated_group"] = int(st.CurveID)
	out["hrr_seen"] = st.HelloRetryRequest
	conn.Close()
	emit()
}
