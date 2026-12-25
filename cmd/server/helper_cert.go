// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/tls"
	"sync"

	"github.com/ory/hydra/v2/driver"
	"github.com/ory/x/configx"
)

var lock sync.Mutex

// GetOrCreateTLSCertificate returns a function for use with
// "net/tls".Config.GetCertificate. A certificate must be configured
// explicitly: self-signed fallback generation was removed (upstream
// v26.3.13), so serve.tls.enabled without a cert/key fails closed
// instead of generating and persisting a hydra.https-tls key.
func GetOrCreateTLSCertificate(ctx context.Context, d *driver.RegistrySQL, tlsConfig configx.TLS, ifaceName string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	lock.Lock()
	defer lock.Unlock()

	if certFunc, err := tlsConfig.GetCertFunc(ctx, d.Logger(), ifaceName); err != nil {
		d.Logger().WithError(err).Fatal("Unable to load HTTPS TLS Certificate")
		return nil // in case Fatal is hooked
	} else if certFunc != nil {
		return certFunc
	}

	d.Logger().Fatalf("No TLS certificate configured for %s; refusing to generate a self-signed certificate. Configure serve.tls cert/key or disable serve.tls.", ifaceName)
	return nil // in case Fatal is hooked
}
