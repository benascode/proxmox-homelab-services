package config

import (
	"embed"
	"errors"
	"os"
)

// The release workflow places infrastructure.yml and opnsense-config.xml
// here before building.
//
//go:embed embedded
var embedded embed.FS

const (
	embeddedInfra    = "embedded/infrastructure.yml"
	embeddedOPNsense = "embedded/opnsense-config.xml"
	// BuiltinPath is what Path reports for the built-in declaration.
	BuiltinPath = "built-in infrastructure.yml"
)

// ErrNoBuiltin means the binary was built without a declaration.
var ErrNoBuiltin = errors.New("no infrastructure.yml built into this binary")

// LoadBuiltin returns the declaration built into the binary.
func LoadBuiltin() (*Infrastructure, error) {
	data, err := embedded.ReadFile(embeddedInfra)
	if err != nil {
		return nil, ErrNoBuiltin
	}
	infra, err := parse(data, BuiltinPath)
	if err != nil {
		return nil, err
	}
	infra.builtin = data
	return infra, nil
}

// OPNsenseConfig returns the OPNsense configuration and where it came
// from: the copy built into the binary for the built-in declaration,
// otherwise the file the declaration references.
func (i *Infrastructure) OPNsenseConfig() ([]byte, string, error) {
	if i.Builtin() {
		return builtinOPNsense()
	}
	// A file-based declaration never uses the built-in XML: it could
	// belong to another environment.
	path := i.OPNsenseConfigPath()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return data, path, nil
}

func builtinOPNsense() ([]byte, string, error) {
	data, err := embedded.ReadFile(embeddedOPNsense)
	if err != nil {
		return nil, "", errors.New("no OPNsense config built into this binary")
	}
	return data, "built-in copy", nil
}
