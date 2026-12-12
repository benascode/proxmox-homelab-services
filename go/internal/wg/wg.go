// Package wg handles the WireGuard keys of the lab VPN (OPNsense server,
// one admin peer) and renders the peer's wg-quick configuration.
package wg

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// Environment variables with the keys (base64, as wg genkey prints them).
// They live in the local secrets file; the firewall config and the peer
// configuration are rendered from them.
const (
	EnvServerKey    = "OPNSENSE_WG_SERVER_KEY"
	EnvPeerKey      = "OPNSENSE_WG_PEER_KEY"
	EnvPresharedKey = "OPNSENSE_WG_PSK"
)

// Keys are the private keys of server and peer and their preshared key.
type Keys struct {
	Server, Peer, Preshared string
}

// GenerateKey returns a new random key (X25519 private key or preshared key).
func GenerateKey() (string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), nil
}

// Generate returns a new key set.
func Generate() (Keys, error) {
	var k Keys
	for _, p := range []*string{&k.Server, &k.Peer, &k.Preshared} {
		v, err := GenerateKey()
		if err != nil {
			return Keys{}, err
		}
		*p = v
	}
	return k, nil
}

// PublicKey derives the public key of a private key.
func PublicKey(private string) (string, error) {
	raw, err := decode(private)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func decode(key string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("not a WireGuard key (32 bytes, base64)")
	}
	// WireGuard reads an all-zero key as "no key".
	if bytes.Equal(raw, make([]byte, 32)) {
		return nil, errors.New("the all-zero WireGuard key is not allowed")
	}
	return raw, nil
}

// KeysFromEnv reads the key set; all problems are reported at once.
func KeysFromEnv() (Keys, error) {
	k := Keys{
		Server:    strings.TrimSpace(os.Getenv(EnvServerKey)),
		Peer:      strings.TrimSpace(os.Getenv(EnvPeerKey)),
		Preshared: strings.TrimSpace(os.Getenv(EnvPresharedKey)),
	}
	return k, k.Validate()
}

// Validate checks that all keys are set and well-formed.
func (k Keys) Validate() error {
	var errs []error
	for _, f := range []struct{ name, v string }{{EnvServerKey, k.Server}, {EnvPeerKey, k.Peer}, {EnvPresharedKey, k.Preshared}} {
		if f.v == "" {
			errs = append(errs, fmt.Errorf("%s is not set (pvelabctl wireguard keys)", f.name))
		} else if _, err := decode(f.v); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
		}
	}
	if len(errs) == 0 && (k.Server == k.Peer || k.Server == k.Preshared || k.Peer == k.Preshared) {
		errs = append(errs, errors.New("the WireGuard keys must differ"))
	}
	return errors.Join(errs...)
}

// Peer describes the peer side of the tunnel.
type Peer struct {
	Address    netip.Prefix   // tunnel address of the peer, e.g. 10.10.30.2/32
	DNS        netip.Addr     // resolver in the lab (Unbound on OPNsense)
	Endpoint   netip.AddrPort // WAN address and port of the firewall
	AllowedIPs []netip.Prefix // lab networks routed through the tunnel
	Domain     string         // DNS search domain
}

// ClientConfig renders the wg-quick configuration of the peer. It holds
// the peer's private key: write it 0600 and keep it on the device only.
func ClientConfig(k Keys, p Peer) (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	if !p.Address.IsValid() || !p.DNS.IsValid() || !p.Endpoint.IsValid() || len(p.AllowedIPs) == 0 {
		return "", errors.New("incomplete peer description")
	}
	serverPub, err := PublicKey(k.Server)
	if err != nil {
		return "", err
	}
	allowed := make([]string, len(p.AllowedIPs))
	for i, a := range p.AllowedIPs {
		allowed[i] = a.String()
	}
	dns := p.DNS.String()
	if p.Domain != "" {
		dns += ", " + p.Domain
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n\n", k.Peer, p.Address, dns)
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		serverPub, k.Preshared, p.Endpoint, strings.Join(allowed, ", "))
	return b.String(), nil
}
