package ssh

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsedConfigFollowsIncludes(t *testing.T) {
	d := t.TempDir()
	inc := filepath.Join(d, "sshd_config.d")
	if err := os.MkdirAll(inc, 0o755); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(d, "sshd_config")
	if err := os.WriteFile(main, []byte("Include "+inc+"/*.conf\n# defaults below\nPasswordAuthentication yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inc, "10-cloud.conf"), []byte("PasswordAuthentication no\nPermitRootLogin no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := collectParsedConfig(main)
	if st.PasswordAuthentication != "no" {
		t.Fatalf("password auth=%q", st.PasswordAuthentication)
	}
	if st.PermitRootLogin != "no" {
		t.Fatalf("root login=%q", st.PermitRootLogin)
	}
}

func TestParsedConfigUsesDefaultsWhenUnset(t *testing.T) {
	d := t.TempDir()
	main := filepath.Join(d, "sshd_config")
	if err := os.WriteFile(main, []byte("# no relevant settings\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := collectParsedConfig(main)
	if st.PasswordAuthentication != "yes" {
		t.Fatalf("password auth=%q", st.PasswordAuthentication)
	}
	if st.PermitRootLogin != "prohibit-password" {
		t.Fatalf("root login=%q", st.PermitRootLogin)
	}
}
