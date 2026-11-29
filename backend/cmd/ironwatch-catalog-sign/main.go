// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Command ironwatch-catalog-sign creates publisher keys and signs an extension catalog (index.json) with Ed25519.
// The detached signature is written next to the index (index.json.sig); administrators add the public key as a
// trusted publisher key to the catalog in Ironwatch.
//
//	go run ./cmd/ironwatch-catalog-sign keygen -out catalog-signing.key
//	go run ./cmd/ironwatch-catalog-sign sign -key catalog-signing.key ../extensions/index.json
//	go run ./cmd/ironwatch-catalog-sign verify -pub ed25519:… ../extensions/index.json
//
// The private key can also come from the environment variable IRONWATCH_CATALOG_KEY (e.g. a CI secret).
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"ironwatch/internal/catalog"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

const usage = `usage:
  ironwatch-catalog-sign keygen -out <private key file>
  ironwatch-catalog-sign sign [-key <private key file>] <index.json>   (or IRONWATCH_CATALOG_KEY)
  ironwatch-catalog-sign verify -pub <public key> <index.json>`

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:], stdout, stderr)
	case "sign":
		return sign(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	}
	return errors.New(usage)
}

func keygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "file for the private key (created, never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	pub, priv, err := catalog.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, priv); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "private key written to %s - keep it secret, never commit it\npublic key (add it as trusted publisher key in Ironwatch):\n%s\n", *out, pub)
	return nil
}

func sign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "private key file (default: environment variable IRONWATCH_CATALOG_KEY)")
	out := fs.String("out", "", "signature file (default: <index>"+catalog.SignatureSuffix+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	text := os.Getenv("IRONWATCH_CATALOG_KEY")
	if *keyFile != "" {
		raw, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		text = string(raw)
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("no private key: pass -key or set IRONWATCH_CATALOG_KEY")
	}
	priv, err := catalog.ParsePrivateKey(text)
	if err != nil {
		return err
	}
	index, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	target := *out
	if target == "" {
		target = fs.Arg(0) + catalog.SignatureSuffix
	}
	var doc struct {
		Serial int64 `json:"serial"`
	}
	if err := json.Unmarshal(index, &doc); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", fs.Arg(0), err)
	}
	if err := os.WriteFile(target, catalog.Sign(priv, index), 0o644); err != nil {
		return err
	}
	if doc.Serial <= 0 {
		fmt.Fprintln(stderr, `note: the index has no "serial" - add one and increase it with every release, so Ironwatch refuses an old index served again`)
	}
	fmt.Fprintf(stdout, "signature written to %s (public key %s)\n", target, catalog.FormatPublicKey(priv.Public().(ed25519.PublicKey)))
	return nil
}

func verify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pub := fs.String("pub", "", "trusted public key (ed25519:…)")
	sigFile := fs.String("sig", "", "signature file (default: <index>"+catalog.SignatureSuffix+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *pub == "" {
		return errors.New(usage)
	}
	if _, err := catalog.ParsePublicKey(*pub); err != nil {
		return err
	}
	index, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if *sigFile == "" {
		*sigFile = fs.Arg(0) + catalog.SignatureSuffix
	}
	sig, err := os.ReadFile(*sigFile)
	if err != nil {
		return err
	}
	if _, err := catalog.Verify(index, sig, []catalog.TrustedKey{{PublicKey: *pub}}); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "signature valid")
	return nil
}
