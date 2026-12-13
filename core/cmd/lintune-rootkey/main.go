// SPDX-License-Identifier: AGPL-3.0-or-later

// Command lintune-rootkey carries out the root key ceremony and the
// operations that need a quorum of custodians: creating the active and
// successor roots, certifying online signing keys, creating the transport
// certificate authority and signing the trust statement.
//
// It is meant to be run on a machine that has never been connected to a
// network. A root private key exists only in memory while a command runs.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/shamir"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
)

const usage = `lintune-rootkey: root key ceremony for LinTune

Commands:
  init            create the active and successor roots and split each among custodians
  online-key      create an online policy signing key for a tenant
  endorse         certify an online key with a root (needs a quorum of shares)
  ca-init         create the transport certificate authority
  server-cert     issue the server's TLS certificate from the authority
  trust-statement sign the statement telling agents which authority to trust (needs a quorum)
  ssh-ca-init     create a tenant's SSH user certificate authority key
  escrow-init     create a tenant's escrow key, for break-glass passwords and disk recovery keys
  secrets-init    create a tenant's secrets key, for secrets in application configuration

Run "lintune-rootkey COMMAND -h" for the options of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "online-key":
		err = cmdOnlineKey(os.Args[2:])
	case "endorse":
		err = cmdEndorse(os.Args[2:])
	case "ca-init":
		err = cmdCAInit(os.Args[2:])
	case "server-cert":
		err = cmdServerCert(os.Args[2:])
	case "trust-statement":
		err = cmdTrustStatement(os.Args[2:])
	case "ssh-ca-init":
		err = cmdSSHCAInit(os.Args[2:])
	case "escrow-init":
		err = cmdEscrowInit(os.Args[2:])
	case "secrets-init":
		err = cmdX25519Init("secrets-init", "Secrets key", os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSONFile(path string, v any, secret bool) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if secret {
		return pki.WriteSecret(path, b)
	}
	return os.WriteFile(path, b, 0o644)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	out := fs.String("out", "", "directory to create")
	custodians := fs.Int("custodians", 5, "number of custodians for each root")
	threshold := fs.Int("threshold", 3, "shares needed to use a root")
	var names multi
	fs.Var(&names, "name", "custodian name (repeat once per custodian)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	if len(names) > 0 && len(names) != *custodians {
		return fmt.Errorf("%d names given for %d custodians", len(names), *custodians)
	}
	if *threshold < 2 {
		return errors.New("the threshold must be at least two")
	}
	if err := os.MkdirAll(filepath.Join(*out, "shares"), 0o700); err != nil {
		return err
	}
	var roots []protocol.Root
	for _, role := range []string{"active", "successor"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		seed := priv.Seed()
		setID := role + "-" + randomID()
		shares, err := shamir.Split(seed, *custodians, *threshold, setID)
		for i := range seed {
			seed[i] = 0
		}
		if err != nil {
			return err
		}
		for i, sh := range shares {
			who := fmt.Sprintf("custodian%d", i+1)
			if len(names) > 0 {
				who = names[i]
			}
			path := filepath.Join(*out, "shares", fmt.Sprintf("%s-%s.share", role, who))
			if err := pki.WriteSecret(path, []byte(sh.Encode()+"\n")); err != nil {
				return err
			}
		}
		roots = append(roots, protocol.Root{Role: role, PublicKey: protocol.EncodePublicKey(pub), Fingerprint: protocol.Fingerprint(pub)})
		fmt.Printf("%s root fingerprint: %s\n", role, protocol.Fingerprint(pub))
	}
	if err := writeJSONFile(filepath.Join(*out, "roots.json"), roots, false); err != nil {
		return err
	}
	fmt.Printf("Each root is split into %d shares, %d of which are needed.\n", *custodians, *threshold)
	fmt.Println("Give each custodian their two share files on separate media, then delete the shares directory.")
	fmt.Println("Store the successor shares at a different site from the active shares.")
	return nil
}

func reconstruct(rootsPath, role string, sharePaths []string) (ed25519.PrivateKey, error) {
	var roots []protocol.Root
	b, err := os.ReadFile(rootsPath)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &roots); err != nil {
		return nil, err
	}
	var want *protocol.Root
	for i := range roots {
		if roots[i].Role == role {
			want = &roots[i]
		}
	}
	if want == nil {
		return nil, fmt.Errorf("no %s root in %s", role, rootsPath)
	}
	var shares []shamir.Share
	for _, p := range sharePaths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		sh, err := shamir.Decode(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		shares = append(shares, sh)
	}
	seed, err := shamir.Combine(shares)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("reconstructed secret has the wrong length")
	}
	key := ed25519.NewKeyFromSeed(seed)
	for i := range seed {
		seed[i] = 0
	}
	if protocol.Fingerprint(key.Public().(ed25519.PublicKey)) != want.Fingerprint {
		return nil, errors.New("the shares do not reconstruct the expected root; check they are the right custodians' shares")
	}
	return key, nil
}

func cmdOnlineKey(args []string) error {
	fs := flag.NewFlagSet("online-key", flag.ExitOnError)
	out := fs.String("out", "", "file to write the private key to")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := pki.WriteSecret(*out, pki.EncodeSeed(priv)); err != nil {
		return err
	}
	fmt.Printf("public key: %s\nkey id: %s\n", protocol.EncodePublicKey(pub), protocol.KeyID(pub))
	return nil
}

// cmdSSHCAInit makes a tenant's SSH user certificate authority key. It is
// held by the signing service, which certifies administrative accounts'
// hardware-backed SSH keys with it; managed systems trust its public half
// through the signed SSH policy.
func cmdSSHCAInit(args []string) error {
	fs := flag.NewFlagSet("ssh-ca-init", flag.ExitOnError)
	out := fs.String("out", "", "file to write the private key to")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := pki.WriteSecret(*out, pki.EncodeSeed(priv)); err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	fmt.Printf("SSH user certificate authority: %s", ssh.MarshalAuthorizedKey(signer.PublicKey()))
	return nil
}

// cmdEscrowInit makes a tenant's escrow key. Systems seal their break-glass
// passwords to its public half, which reaches them in signed manifests; the
// signing service holds the private half and opens a password only to seal
// it again for an administrator whose retrieval was approved.
func cmdEscrowInit(args []string) error { return cmdX25519Init("escrow-init", "Escrow key", args) }

// cmdX25519Init makes an X25519 key held by the signing service: the escrow
// key, or the secrets key, which application secrets are sealed to as they
// are entered and which the signing service alone opens, to seal each again
// to the key of the system it is for.
func cmdX25519Init(name, label string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	out := fs.String("out", "", "file to write the private key to")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	pub, err := curve25519.X25519(secret[:], curve25519.Basepoint)
	if err != nil {
		return err
	}
	if err := pki.WriteSecret(*out, pki.EncodeX25519(&secret)); err != nil {
		return err
	}
	fmt.Printf("%s: %s\n", label, base64.StdEncoding.EncodeToString(pub))
	return nil
}

func cmdEndorse(args []string) error {
	fs := flag.NewFlagSet("endorse", flag.ExitOnError)
	rootsPath := fs.String("roots", "roots.json", "roots file")
	role := fs.String("root", "active", "which root signs: active or successor")
	pubStr := fs.String("online-pub", "", "online public key (base64)")
	tenant := fs.String("tenant", "", "tenant slug")
	days := fs.Int("days", 90, "validity in days")
	out := fs.String("out", "", "key certificate file to write")
	var shares multi
	fs.Var(&shares, "share", "custodian share file (repeat)")
	_ = fs.Parse(args)
	if *out == "" || *tenant == "" || *pubStr == "" {
		return errors.New("-out, -tenant and -online-pub are required")
	}
	if !protocol.ValidTenant(*tenant) {
		return errors.New("invalid tenant slug")
	}
	if *days < 1 || *days > 366 {
		return errors.New("validity must be between 1 and 366 days")
	}
	pub, err := protocol.DecodePublicKey(*pubStr)
	if err != nil {
		return err
	}
	root, err := reconstruct(*rootsPath, *role, shares)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	kc := protocol.KeyCert{Type: protocol.TypeKeyCert, Serial: randomID(), Purpose: "policy", Tenant: *tenant,
		KeyID: protocol.KeyID(pub), PublicKey: protocol.EncodePublicKey(pub),
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(time.Duration(*days) * 24 * time.Hour)}
	env, err := protocol.Sign(protocol.TypeKeyCert, kc, root)
	if err != nil {
		return err
	}
	if err := writeJSONFile(*out, env, false); err != nil {
		return err
	}
	fmt.Printf("certified key %s for tenant %s until %s\n", kc.KeyID, *tenant, kc.NotAfter.Format(time.RFC3339))
	return nil
}

func cmdCAInit(args []string) error {
	fs := flag.NewFlagSet("ca-init", flag.ExitOnError)
	out := fs.String("out", "", "directory to write ca.pem and ca.key into")
	name := fs.String("name", "LinTune Transport CA", "common name")
	years := fs.Int("years", 10, "validity in years")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	ca, key, err := pki.NewCA(*name, time.Duration(*years)*365*24*time.Hour)
	if err != nil {
		return err
	}
	kp, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	if err := pki.WriteSecret(filepath.Join(*out, "ca.key"), kp); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "ca.pem"), pki.CertPEM(ca), 0o644); err != nil {
		return err
	}
	fmt.Printf("certificate authority sha256: %s\n", protocol.CertSHA256(ca.Raw))
	return nil
}

func cmdServerCert(args []string) error {
	fs := flag.NewFlagSet("server-cert", flag.ExitOnError)
	caCert := fs.String("ca-cert", "ca.pem", "authority certificate")
	caKey := fs.String("ca-key", "ca.key", "authority key")
	out := fs.String("out", "", "directory to write server.pem and server.key into")
	days := fs.Int("days", 397, "validity in days")
	var names multi
	fs.Var(&names, "name", "DNS name (repeat)")
	_ = fs.Parse(args)
	if *out == "" || len(names) == 0 {
		return errors.New("-out and at least one -name are required")
	}
	cb, err := os.ReadFile(*caCert)
	if err != nil {
		return err
	}
	ca, err := pki.ParseCertPEM(cb)
	if err != nil {
		return err
	}
	kb, err := os.ReadFile(*caKey)
	if err != nil {
		return err
	}
	key, err := pki.ParseKeyPEM(kb)
	if err != nil {
		return err
	}
	cert, skey, err := pki.IssueServer(ca, key, names, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	kp, err := pki.KeyPEM(skey)
	if err != nil {
		return err
	}
	if err := pki.WriteSecret(filepath.Join(*out, "server.key"), kp); err != nil {
		return err
	}
	chain := append(pki.CertPEM(cert), pki.CertPEM(ca)...)
	return os.WriteFile(filepath.Join(*out, "server.pem"), chain, 0o644)
}

func cmdTrustStatement(args []string) error {
	fs := flag.NewFlagSet("trust-statement", flag.ExitOnError)
	rootsPath := fs.String("roots", "roots.json", "roots file")
	role := fs.String("root", "active", "which root signs")
	caCert := fs.String("ca-cert", "ca.pem", "authority certificate to trust")
	days := fs.Int("days", 365, "validity in days")
	out := fs.String("out", "", "file to write")
	var shares, names multi
	fs.Var(&shares, "share", "custodian share file (repeat)")
	fs.Var(&names, "name", "server DNS name (repeat)")
	_ = fs.Parse(args)
	if *out == "" || len(names) == 0 {
		return errors.New("-out and at least one -name are required")
	}
	cb, err := os.ReadFile(*caCert)
	if err != nil {
		return err
	}
	ca, err := pki.ParseCertPEM(cb)
	if err != nil {
		return err
	}
	root, err := reconstruct(*rootsPath, *role, shares)
	if err != nil {
		return err
	}
	var roots []protocol.Root
	rb, err := os.ReadFile(*rootsPath)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(rb, &roots); err != nil {
		return err
	}
	var fps []string
	for _, r := range roots {
		fps = append(fps, r.Fingerprint)
	}
	now := time.Now().UTC()
	ts := protocol.TrustStatement{Type: protocol.TypeTrust, Serial: randomID(), CASHA256: []string{protocol.CertSHA256(ca.Raw)},
		ServerNames: names, RootFingerprints: fps,
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(time.Duration(*days) * 24 * time.Hour)}
	env, err := protocol.Sign(protocol.TypeTrust, ts, root)
	if err != nil {
		return err
	}
	return writeJSONFile(*out, env, false)
}
