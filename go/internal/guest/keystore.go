package guest

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// The keystore itself is written by "openssl pkcs12 -export -name unifi"
// (unifi role): UniFi (Tomcat) needs the alias "unifi" on the key entry,
// which go-pkcs12 cannot set.

// KeystoreMatches reports whether the PKCS#12 keystore is one UniFi serves
// the certificate of certFile from: a key entry with the alias (friendly
// name) alias, whose key belongs to the leaf, the leaf itself and every
// intermediate of certFile. An unreadable keystore (missing, other
// password or format) does not match.
func KeystoreMatches(keystore, password, alias, certFile string) (bool, error) {
	chain, err := ReadChain(certFile)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(keystore)
	if err != nil {
		return false, nil
	}
	// Deprecated for its PEM labels (handled below), but the only API
	// that returns the friendly name (alias) of the key entry.
	blocks, err := pkcs12.ToPEM(data, password) //nolint:staticcheck // see above

	if err != nil {
		return false, nil
	}
	return keystoreHolds(blocks, alias, chain)
}

func keystoreHolds(blocks []*pem.Block, alias string, chain []*x509.Certificate) (bool, error) {
	keyOK := false
	certs := map[string]bool{}
	for _, b := range blocks {
		switch b.Type {
		case "CERTIFICATE":
			certs[string(b.Bytes)] = true
		case "PRIVATE KEY":
			if b.Headers["friendlyName"] != alias {
				continue
			}
			// ToPEM gives PKCS#1 (RSA) or SEC 1 (EC) under this type.
			var k crypto.Signer
			if rk, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
				k = rk
			} else if ek, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
				k = ek
			} else {
				return false, fmt.Errorf("keystore key: %w", err)
			}
			type equaler interface{ Equal(crypto.PublicKey) bool }
			if pub, ok := k.Public().(equaler); ok && pub.Equal(chain[0].PublicKey) {
				keyOK = true
			}
		}
	}
	if !keyOK {
		return false, nil
	}
	for _, c := range chain {
		if !certs[string(c.Raw)] {
			return false, nil
		}
	}
	return true, nil
}
