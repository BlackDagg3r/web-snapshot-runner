package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

func main() {
	fs := flag.NewFlagSet("decryptstub", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	in := fs.String("in", "", "")
	out := fs.String("out", "", "")
	if err := fs.Parse(os.Args[1:]); err != nil || *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "bad args")
		os.Exit(2)
	}
	if err := decryptFile(*in, *out, os.Getenv("AGE_IDENTITY")); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func decryptFile(in, out, identity string) error {
	ct, err := os.ReadFile(in)
	if err != nil {
		return errors.New("read")
	}
	plain, err := decrypt(ct, identity)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, plain, 0o644); err != nil {
		return errors.New("write")
	}
	return nil
}

func decrypt(ct []byte, identity string) ([]byte, error) {
	id, err := age.ParseHybridIdentity(strings.TrimSpace(identity))
	if err != nil {
		return nil, errors.New("bad identity")
	}
	r, err := age.Decrypt(bytes.NewReader(ct), id)
	if err != nil {
		return nil, errors.New("decrypt")
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, errors.New("decrypt")
	}
	return plain, nil
}
