// Copyright © 2022 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"sync"

	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"

	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/jwk"
	"github.com/ory/x/configx"
	"github.com/ory/x/tlsx"
)

const (
	TlsKeyName = "hydra.https-tls"
)

func AttachCertificate(priv *jose.JSONWebKey, cert *x509.Certificate) {
	priv.Certificates = []*x509.Certificate{cert}
}

var lock sync.Mutex

// GetOrCreateTLSCertificate returns a function for use with
// "net/tls".Config.GetCertificate. If the certificate and key are read from
// disk, they will be automatically reloaded until stopReload is close()'d.
func GetOrCreateTLSCertificate(ctx context.Context, d *driver.RegistrySQL, tlsConfig configx.TLS, ifaceName string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	lock.Lock()
	defer lock.Unlock()

	// check if certificates are configured
	if certFunc, err := tlsConfig.GetCertFunc(ctx, d.Logger(), ifaceName); err != nil {
		d.Logger().WithError(err).Fatal("Unable to load HTTPS TLS Certificate")
		return nil // in case Fatal is hooked
	} else if certFunc != nil {
		return certFunc
	}

	d.Logger().Infof("No certificate found for %s, generating a self-signed certificate.", ifaceName)

	// No certificates configured: self-sign a new cert. This is the
	// public-edge TLS fallback (guidelines exception 1): browsers
	// cannot verify ML-DSA certificates, so the self-signed edge
	// certificate stays RSA; it never signs tokens.
	priv, err := getOrGenerateTLSKey(ctx, d)
	if err != nil {
		d.Logger().WithError(err).Fatal("Unable to fetch or generate HTTPS TLS key pair")
		return nil // in case Fatal is hooked
	}

	if len(priv.Certificates) == 0 {
		cert, err := tlsx.CreateSelfSignedCertificate(priv.Key)
		if err != nil {
			d.Logger().WithError(err).Fatal(`Could not generate a self signed TLS certificate`)
			return nil // in case Fatal is hooked
		}

		AttachCertificate(priv, cert)
		if err := d.KeyManager().DeleteKey(ctx, TlsKeyName, priv.KeyID); err != nil {
			d.Logger().WithError(err).Fatal(`Could not update (delete) the self signed TLS certificate`)
			return nil // in case Fatal is hooked
		}

		if err := d.KeyManager().AddKey(ctx, TlsKeyName, priv); err != nil {
			d.Logger().WithError(err).Fatalf(`Could not update (add) the self signed TLS certificate: %s %x %d`, cert.SignatureAlgorithm, cert.Signature, len(cert.Signature))
			return nil // in case Fatalf is hooked
		}
	}

	block, err := jwk.PEMBlockForKey(priv.Key)
	if err != nil {
		d.Logger().WithError(err).Fatal("Could not encode key to PEM")
		return nil // in case Fatal is hooked
	}

	if len(priv.Certificates) == 0 {
		d.Logger().Fatal("TLS certificate chain can not be empty")
		return nil // in case Fatal is hooked
	}

	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: priv.Certificates[0].Raw})
	pemKey := pem.EncodeToMemory(block)
	ct, err := tls.X509KeyPair(pemCert, pemKey)
	if err != nil {
		d.Logger().WithError(err).Fatal("Could not decode certificate")
		return nil // in case Fatal is hooked
	}

	return func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &ct, nil
	}
}

// getOrGenerateTLSKey returns the persisted edge-TLS key, generating
// an RSA-4096 key on first use. This key only terminates TLS for
// browsers (exception 1); token signing keys are ML-DSA-87 only and
// are generated through the JWK manager, which rejects RSA.
func getOrGenerateTLSKey(ctx context.Context, d *driver.RegistrySQL) (*jose.JSONWebKey, error) {
	if keys, err := d.KeyManager().GetKeySet(ctx, TlsKeyName); err == nil {
		for i := range keys.Keys {
			if !keys.Keys[i].IsPublic() {
				if _, ok := keys.Keys[i].Key.(*rsa.PrivateKey); ok {
					return &keys.Keys[i], nil
				}
			}
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}
	priv := &jose.JSONWebKey{
		Key:          key,
		KeyID:        uuid.Must(uuid.NewV4()).String(),
		Algorithm:    "RS256",
		Use:          "sig",
		Certificates: []*x509.Certificate{},
	}
	if err := d.KeyManager().AddKey(ctx, TlsKeyName, priv); err != nil {
		return nil, err
	}
	return priv, nil
}
