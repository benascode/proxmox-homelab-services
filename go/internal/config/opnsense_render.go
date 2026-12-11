package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/benascode/proxmox-homelab-services/go/internal/opnsense"
)

// Environment variables with the installation-specific OPNsense values.
// They are not in the repository (it is public); in CI they are
// environment secrets.
const (
	EnvOPNsenseWANAddress   = "OPNSENSE_WAN_ADDRESS"
	EnvOPNsenseWANPrefix    = "OPNSENSE_WAN_PREFIX"
	EnvOPNsenseWANGateway   = "OPNSENSE_WAN_GATEWAY"
	EnvOPNsenseRootPassword = "OPNSENSE_ROOT_PASSWORD" //nolint:gosec // G101: variable name, not a value
)

// OPNsenseValues fill the placeholders in opnsense-config.xml.
type OPNsenseValues struct {
	WANAddress   string // public address of the firewall
	WANPrefix    int    // prefix length of the WAN network
	WANGateway   string // upstream gateway
	RootPassword string // web GUI / console password of root
	APIKey       string // API key of root (Ansible replaces the GUI certificate)
	APISecret    string // its secret; also derives the initial GUI key
}

// OPNsenseValuesFromEnv reads the values; all problems are reported at once.
func OPNsenseValuesFromEnv() (OPNsenseValues, error) {
	v := OPNsenseValues{
		WANAddress:   strings.TrimSpace(os.Getenv(EnvOPNsenseWANAddress)),
		WANGateway:   strings.TrimSpace(os.Getenv(EnvOPNsenseWANGateway)),
		RootPassword: os.Getenv(EnvOPNsenseRootPassword),
		APIKey:       strings.TrimSpace(os.Getenv(opnsense.EnvAPIKey)),
		APISecret:    os.Getenv(opnsense.EnvAPISecret),
		WANPrefix:    24,
	}
	var errs []error
	if p := strings.TrimSpace(os.Getenv(EnvOPNsenseWANPrefix)); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not a number", EnvOPNsenseWANPrefix, p))
		}
		v.WANPrefix = n
	}
	if err := v.Validate(); err != nil {
		errs = append(errs, err)
	}
	return v, errors.Join(errs...)
}

// Validate checks the values.
func (v OPNsenseValues) Validate() error {
	var errs []error
	addr, errA := netip.ParseAddr(v.WANAddress)
	if errA != nil || !addr.Is4() {
		errs = append(errs, fmt.Errorf("%s: %q is not an IPv4 address", EnvOPNsenseWANAddress, v.WANAddress))
	}
	gw, errG := netip.ParseAddr(v.WANGateway)
	if errG != nil || !gw.Is4() {
		errs = append(errs, fmt.Errorf("%s: %q is not an IPv4 address", EnvOPNsenseWANGateway, v.WANGateway))
	}
	if v.WANPrefix < 8 || v.WANPrefix > 31 {
		errs = append(errs, fmt.Errorf("%s: %d is outside 8-31", EnvOPNsenseWANPrefix, v.WANPrefix))
	}
	if errA == nil && errG == nil && v.WANPrefix >= 8 && v.WANPrefix <= 31 {
		if p := netip.PrefixFrom(addr, v.WANPrefix).Masked(); !p.Contains(gw) {
			errs = append(errs, fmt.Errorf("%s %s is not in %s", EnvOPNsenseWANGateway, gw, p))
		}
	}
	if len(v.RootPassword) < 12 {
		errs = append(errs, fmt.Errorf("%s must have at least 12 characters", EnvOPNsenseRootPassword))
	}
	if len(v.RootPassword) > 72 {
		errs = append(errs, fmt.Errorf("%s must have at most 72 bytes (bcrypt)", EnvOPNsenseRootPassword))
	}
	if err := errors.Join(opnsense.ValidateAPICredentials(v.APIKey, v.APISecret), opnsense.ValidateRenderSecret(v.APISecret)); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

var placeholderRE = regexp.MustCompile(`@[A-Z][A-Z_]+@`)

// RenderOPNsense fills the placeholders: WAN address, prefix and gateway,
// the bcrypt hashes of the root password and the API secret, the API key
// and the initial self-signed web GUI certificate (ECDSA P-256 with the
// key derived from the API secret, valid two years). Unknown or leftover
// placeholders are an error.
func RenderOPNsense(xml []byte, v OPNsenseValues, hostname string) ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(v.RootPassword), 11)
	if err != nil {
		return nil, err
	}
	apiHash, err := bcrypt.GenerateFromPassword([]byte(v.APISecret), 11)
	if err != nil {
		return nil, err
	}
	guiKey, err := opnsense.DeriveWebGUIKey(v.APISecret)
	if err != nil {
		return nil, err
	}
	crt, key, err := selfSignedCert(hostname, guiKey)
	if err != nil {
		return nil, err
	}
	values := map[string]string{
		"@WAN_ADDRESS@": v.WANAddress,
		"@WAN_PREFIX@":  strconv.Itoa(v.WANPrefix),
		"@WAN_GATEWAY@": v.WANGateway,
		// OPNsense (PHP) writes $2y$; the algorithm is the same as $2a$.
		"@ROOT_PASSWORD_HASH@": "$2y$" + strings.TrimPrefix(string(hash), "$2a$"),
		"@API_KEY@":            v.APIKey,
		"@API_SECRET_HASH@":    "$2y$" + strings.TrimPrefix(string(apiHash), "$2a$"),
		"@WEBGUI_CRT@":         base64.StdEncoding.EncodeToString(crt),
		"@WEBGUI_PRV@":         base64.StdEncoding.EncodeToString(key),
	}
	for ph := range values {
		if bytes.Count(xml, []byte(ph)) != 1 {
			return nil, fmt.Errorf("the OPNsense config must contain %s exactly once", ph)
		}
	}
	out := placeholderRE.ReplaceAllFunc(xml, func(m []byte) []byte {
		if r, ok := values[string(m)]; ok {
			return []byte(r)
		}
		return m
	})
	if left := placeholderRE.FindAll(out, -1); len(left) > 0 {
		return nil, fmt.Errorf("unknown placeholders in the OPNsense config: %s", bytes.Join(left, []byte(", ")))
	}
	return out, nil
}

func selfSignedCert(hostname string, key *ecdsa.PrivateKey) (crtPEM, keyPEM []byte, err error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname},
		DNSNames:              []string{hostname},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}
