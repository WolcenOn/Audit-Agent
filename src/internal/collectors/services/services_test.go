package services

import (
	"os"
	"testing"
)

func TestDefaultExclusions(t *testing.T) {
	old, had := os.LookupEnv("AUDIT_AGENT_SERVICE_EXCLUDE")
	_ = os.Unsetenv("AUDIT_AGENT_SERVICE_EXCLUDE")
	defer func() {
		if had {
			_ = os.Setenv("AUDIT_AGENT_SERVICE_EXCLUDE", old)
		} else {
			_ = os.Unsetenv("AUDIT_AGENT_SERVICE_EXCLUDE")
		}
	}()

	for _, name := range []string{"user@1000.service", "user-runtime-dir@1000.service", "packagekit.service", "modprobe@sd_mod.service"} {
		if !Excluded(name) {
			t.Fatalf("expected %s to be excluded", name)
		}
	}
	for _, name := range []string{"sshd.service", "fwupd.service", "audit-agent.service"} {
		if Excluded(name) {
			t.Fatalf("did not expect %s to be excluded", name)
		}
	}
}

func TestConfigurableExclusions(t *testing.T) {
	old, had := os.LookupEnv("AUDIT_AGENT_SERVICE_EXCLUDE")
	_ = os.Setenv("AUDIT_AGENT_SERVICE_EXCLUDE", "foo*.service,bar.service")
	defer func() {
		if had {
			_ = os.Setenv("AUDIT_AGENT_SERVICE_EXCLUDE", old)
		} else {
			_ = os.Unsetenv("AUDIT_AGENT_SERVICE_EXCLUDE")
		}
	}()
	if !Excluded("foobar.service") || !Excluded("bar.service") {
		t.Fatal("custom patterns not applied")
	}
	if Excluded("packagekit.service") {
		t.Fatal("custom patterns should replace defaults")
	}
}
