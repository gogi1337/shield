package pterodactyl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// As the Panel writes it (app/Models/Node.php getConfiguration), trimmed.
const wingsYAML = `debug: false
uuid: 0f6c7c7d-2b1e-4a51-9b1a-3a0d5d1e8b11
token_id: secretid
token: secrettoken
api:
  host: 0.0.0.0
  port: 8443
  ssl:
    enabled: true
    cert: /etc/letsencrypt/live/node1.example.com/fullchain.pem
    key: /etc/letsencrypt/live/node1.example.com/privkey.pem
  upload_limit: 100
system:
  data: /var/lib/pterodactyl/volumes
  sftp:
    bind_port: 2022
allowed_mounts: []
remote: 'https://panel.example.com/'
`

func write(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadWings(t *testing.T) {
	w, err := ReadWings(write(t, wingsYAML))
	if err != nil {
		t.Fatal(err)
	}
	if w.UUID != "0f6c7c7d-2b1e-4a51-9b1a-3a0d5d1e8b11" || w.Remote != "https://panel.example.com" ||
		w.API.Port != 8443 || !w.API.SSL.Enabled || w.System.SFTP.BindPort != 2022 || w.PanelHost() != "panel.example.com" ||
		!strings.HasSuffix(w.API.SSL.Key, "privkey.pem") {
		t.Fatalf("%+v", w)
	}
	// Defaults, as Wings applies them.
	w, err = ReadWings(write(t, "uuid: x\nremote: http://10.0.0.5\n"))
	if err != nil || w.API.Port != 8080 || w.System.SFTP.BindPort != 2022 || w.PanelHost() != "10.0.0.5" {
		t.Fatalf("%+v %v", w, err)
	}
	for _, bad := range []string{"remote: https://p\n", "uuid: x\nremote: panel.example.com\n", "uuid: [\n"} {
		if _, err := ReadWings(write(t, bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := ReadWings("/nonexistent/config.yml"); err == nil {
		t.Error("missing file accepted")
	}
}
