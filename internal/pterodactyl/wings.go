// Package pterodactyl reads a Wings node's configuration and talks to the
// Pterodactyl 2.0 Application API (docs.pterodactyl.io/v2/api).
package pterodactyl

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Wings holds the parts of Wings' config.yml shield uses. The token_id and
// token secrets are deliberately not read.
type Wings struct {
	UUID   string `yaml:"uuid"`
	Remote string `yaml:"remote"` // panel URL
	API    struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
		SSL  struct {
			Enabled bool   `yaml:"enabled"`
			Cert    string `yaml:"cert"`
			Key     string `yaml:"key"`
		} `yaml:"ssl"`
	} `yaml:"api"`
	System struct {
		SFTP struct {
			BindPort int `yaml:"bind_port"`
		} `yaml:"sftp"`
	} `yaml:"system"`
}

// ReadWings parses Wings' config.yml and fills in Wings' defaults.
func ReadWings(path string) (*Wings, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("wings config: %w", err)
	}
	var w Wings
	if err := yaml.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("wings config %s: %w", path, err)
	}
	if w.API.Port == 0 {
		w.API.Port = 8080
	}
	if w.System.SFTP.BindPort == 0 {
		w.System.SFTP.BindPort = 2022
	}
	if w.UUID == "" {
		return nil, fmt.Errorf("wings config %s: no node uuid", path)
	}
	u, err := url.Parse(w.Remote)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("wings config %s: remote %q is not a panel URL", path, w.Remote)
	}
	w.Remote = strings.TrimRight(w.Remote, "/")
	return &w, nil
}

// PanelHost is the host name or address of the panel.
func (w *Wings) PanelHost() string {
	u, _ := url.Parse(w.Remote)
	return u.Hostname()
}
