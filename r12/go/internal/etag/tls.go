package etag

import "crypto/tls"

func Old() *tls.Config  { return &tls.Config{MinVersion: tls.VersionTLS10} }
func Good() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13} }
