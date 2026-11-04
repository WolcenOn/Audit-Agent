package scanlock

import (
	"path/filepath"
	"testing"
)

func TestMutualExclusion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "scan.lock")
	first, ok, err := Acquire(p)
	if err != nil || !ok {
		t.Fatalf("first Acquire: ok=%v err=%v", ok, err)
	}
	defer first.Close()

	second, ok, err := Acquire(p)
	if err != nil {
		t.Fatalf("second Acquire: %v", err)
	}
	if ok || second != nil {
		t.Fatal("second Acquire unexpectedly succeeded")
	}

	if err := first.Close(); err != nil {
		t.Fatalf("close first: %v", err)
	}
	third, ok, err := Acquire(p)
	if err != nil || !ok {
		t.Fatalf("third Acquire after release: ok=%v err=%v", ok, err)
	}
	defer third.Close()
}
