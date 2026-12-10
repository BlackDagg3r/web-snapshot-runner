package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
)

func TestDecryptRoundTrip(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal("identity")
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, id.Recipient())
	if err != nil {
		t.Fatal("encrypt")
	}
	if _, err := w.Write([]byte("hello")); err != nil {
		t.Fatal("write")
	}
	if err := w.Close(); err != nil {
		t.Fatal("close")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "in.age")
	out := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(in, buf.Bytes(), 0o644); err != nil {
		t.Fatal("file")
	}
	if err := decryptFile(in, out, id.String()); err != nil {
		t.Fatal("decrypt")
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "hello" {
		t.Fatal("plain")
	}
	err = decryptFile(in, out, "nope")
	if err == nil || (err.Error() != "bad identity" && err.Error() != "decrypt") {
		t.Fatal("reject")
	}
	if err != nil && (bytes.Contains([]byte(err.Error()), []byte("AGE-SECRET")) || bytes.Contains([]byte(err.Error()), []byte("age1"))) {
		t.Fatal("leak")
	}
}
