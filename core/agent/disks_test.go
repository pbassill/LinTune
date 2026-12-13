// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// fakeLUKS models one LUKS2 header and the tools that change it, closely
// enough that the agent's handling of key slots can be followed.
type fakeLUKS struct {
	t      *testing.T
	uuid   string
	slots  map[int]string // key slot -> key
	salts  map[int]string
	tokens map[int]string // key slot -> token type
	n      int
	calls  []string
}

func (f *fakeLUKS) add(key, token string) int {
	s := 0
	for f.slots[s] != "" {
		s++
	}
	f.slots[s] = key
	f.n++
	f.salts[s] = fmt.Sprintf("salt-%d", f.n)
	if token != "" {
		f.tokens[s] = token
	}
	return s
}

func (f *fakeLUKS) opens(key string) bool {
	for _, k := range f.slots {
		if k == key {
			return true
		}
	}
	return false
}

func (f *fakeLUKS) dump() string {
	type ks struct {
		Type string            `json:"type"`
		KDF  map[string]string `json:"kdf"`
	}
	type tk struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
	}
	doc := struct {
		Keyslots map[string]ks             `json:"keyslots"`
		Tokens   map[string]tk             `json:"tokens"`
		Segments map[string]map[string]any `json:"segments"`
	}{map[string]ks{}, map[string]tk{}, map[string]map[string]any{"0": {"encryption": "aes-xts-plain64"}}}
	i := 0
	for s := range f.slots {
		doc.Keyslots[strconv.Itoa(s)] = ks{Type: "luks2", KDF: map[string]string{"salt": f.salts[s]}}
		if t := f.tokens[s]; t != "" {
			doc.Tokens[strconv.Itoa(i)] = tk{Type: t, Keyslots: []string{strconv.Itoa(s)}}
			i++
		}
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func (f *fakeLUKS) wipe(arg string) {
	for _, p := range strings.Split(arg, ",") {
		if p == "tpm2" {
			for s, t := range f.tokens {
				if t == "systemd-tpm2" {
					delete(f.slots, s)
					delete(f.tokens, s)
				}
			}
			continue
		}
		s, _ := strconv.Atoi(p)
		delete(f.slots, s)
		delete(f.tokens, s)
	}
}

func readKey(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("key file %s: %v", path, err)
	}
	return string(b)
}

func (f *fakeLUKS) runner(lsblk string) Runner {
	return func(stdin, name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		f.calls = append(f.calls, cmd)
		arg := func(prefix string) string {
			for _, a := range args {
				if strings.HasPrefix(a, prefix) {
					return strings.TrimPrefix(a, prefix)
				}
			}
			return ""
		}
		after := func(flag string) string {
			for i, a := range args {
				if a == flag && i+1 < len(args) {
					return args[i+1]
				}
			}
			return ""
		}
		switch {
		case name == "lsblk":
			return lsblk, nil
		case name == "blkid":
			return "", errors.New("exit status 2")
		case strings.HasPrefix(cmd, "cryptsetup luksDump --dump-json-metadata"):
			return f.dump(), nil
		case strings.HasPrefix(cmd, "cryptsetup luksUUID"):
			return f.uuid + "\n", nil
		case strings.HasPrefix(cmd, "cryptsetup open --test-passphrase"):
			if f.opens(readKey(f.t, after("--key-file"))) {
				return "", nil
			}
			return "", errors.New("no key available with this passphrase")
		case strings.HasPrefix(cmd, "cryptsetup luksAddKey"):
			if !f.opens(readKey(f.t, after("--key-file"))) {
				return "", errors.New("no key available")
			}
			f.add(readKey(f.t, args[len(args)-1]), "")
			return "", nil
		case strings.HasPrefix(cmd, "cryptsetup token import"):
			var tok struct{ Type string }
			_ = json.Unmarshal([]byte(stdin), &tok)
			s, _ := strconv.Atoi(after("--key-slot"))
			f.tokens[s] = tok.Type
			return "", nil
		case strings.HasPrefix(cmd, "cryptsetup luksKillSlot"):
			f.wipe(args[len(args)-1])
			return "", nil
		case strings.HasPrefix(cmd, "systemd-creds encrypt"):
			return "", os.WriteFile(args[len(args)-1], []byte("sealed:"+stdin), 0o600)
		case strings.HasPrefix(cmd, "systemd-creds decrypt"):
			b, err := os.ReadFile(args[len(args)-2])
			return strings.TrimPrefix(string(b), "sealed:"), err
		case name == "systemd-cryptenroll":
			if !f.opens(readKey(f.t, arg("--unlock-key-file="))) {
				return "", errors.New("failed to unlock")
			}
			switch {
			case arg("--wipe-slot=") != "":
				f.wipe(arg("--wipe-slot="))
			case hasArg(args, "--recovery-key"):
				b := make([]byte, 8)
				_, _ = rand.Read(b)
				const modhex = "cbdefghijklnrtuv"
				var groups []string
				for g := 0; g < 8; g++ {
					var w strings.Builder
					for i := 0; i < 8; i++ {
						w.WriteByte(modhex[(int(b[(g+i)%8])+i*g)%16])
					}
					groups = append(groups, w.String())
				}
				key := strings.Join(groups, "-")
				s := f.add(key, "systemd-recovery")
				return fmt.Sprintf("A secret recovery key has been generated for this volume:\n\n    %s\n\nNew recovery key enrolled as key slot %d.\n", key, s), nil
			case arg("--tpm2-device=") != "":
				f.add("tpm-sealed", "systemd-tpm2")
			}
			return "", nil
		case name == "dracut":
			return "", nil
		}
		return "", fmt.Errorf("unexpected command: %s", cmd)
	}
}

func hasArg(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type diskRig struct {
	t      *testing.T
	root   string
	a      *Applier
	luks   *fakeLUKS
	clock  time.Time
	escrow *[32]byte
	pub    string
}

const testLsblk = `{"blockdevices":[
 {"name":"vda","path":"/dev/vda","type":"disk","fstype":null,"uuid":null,"mountpoints":[null],"rm":false,"children":[
  {"name":"vda1","path":"/dev/vda1","type":"part","fstype":"vfat","uuid":"A1","mountpoints":["/boot/efi"],"rm":false},
  {"name":"vda2","path":"/dev/vda2","type":"part","fstype":"ext4","uuid":"A2","mountpoints":["/"],"rm":false},
  {"name":"vda3","path":"/dev/vda3","type":"part","fstype":"crypto_LUKS","uuid":"3c1b8f2e-0000-4000-8000-000000000001","mountpoints":[null],"rm":false,"children":[
   {"name":"data","path":"/dev/mapper/data","type":"crypt","fstype":"ext4","uuid":"B1","mountpoints":["/srv/data"],"rm":false}]},
  {"name":"vda4","path":"/dev/vda4","type":"part","fstype":"swap","uuid":"A4","mountpoints":["[SWAP]"],"rm":false}]},
 {"name":"loop0","path":"/dev/loop0","type":"loop","fstype":"squashfs","uuid":null,"mountpoints":["/snap/core/1"],"rm":false},
 {"name":"sdb","path":"/dev/sdb","type":"disk","fstype":"vfat","uuid":"U1","mountpoints":["/media/stick"],"rm":true}]}`

func newDiskRig(t *testing.T) *diskRig {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &diskRig{t: t, root: t.TempDir(), clock: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), escrow: priv,
		pub: base64.StdEncoding.EncodeToString(pub[:])}
	r.luks = &fakeLUKS{t: t, uuid: "3c1b8f2e-0000-4000-8000-000000000001", slots: map[int]string{}, salts: map[int]string{}, tokens: map[int]string{}}
	r.luks.add("correct horse battery", "")
	for _, d := range []string{"var/lib/lintune/results", "var/lib/lintune/applier", "var/lib/lintune/status", "dev", "etc"} {
		if err := os.MkdirAll(filepath.Join(r.root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	write(t, r.root, "dev/tpmrm0", "", 0o600)
	write(t, r.root, "etc/crypttab", "data UUID="+r.luks.uuid+" none luks,discard\n", 0o644)
	r.a = &Applier{p: Paths{Root: r.root}, runner: r.luks.runner(testLsblk), now: func() time.Time { return r.clock }, settingsTestRun: true}
	r.checkin(r.clock)
	return r
}

func (r *diskRig) checkin(at time.Time) {
	var fs FetcherStatus
	_ = readJSON(r.a.p.FetcherStatus(), &fs)
	fs.LastHeartbeat = at
	if err := writeJSONAtomic(r.a.p.FetcherStatus(), fs, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// confirm plays the fetcher: the server has the deposits now waiting.
func (r *diskRig) confirm() {
	var deps []DiskDeposit
	_ = readJSON(r.a.p.DiskDeposits(), &deps)
	var fs FetcherStatus
	_ = readJSON(r.a.p.FetcherStatus(), &fs)
	if fs.DisksDeposited == nil {
		fs.DisksDeposited = map[string]time.Time{}
	}
	for _, d := range deps {
		fs.DisksDeposited[d.UUID] = d.CreatedAt
	}
	_ = writeJSONAtomic(r.a.p.FetcherStatus(), fs, 0o644)
}

func (r *diskRig) policy(unlock string, pcrs []int, rotation int64, offline int) []protocol.Resource {
	b, _ := json.Marshal(resources.DiskEncryption{Policy: "Laptops", Unlock: unlock, PCRs: pcrs, Require: "all", EscrowKey: r.pub, Rotation: rotation, OfflineDays: offline})
	return []protocol.Resource{{Kind: resources.KindDiskEncryption, ID: resources.DiskEncryptionID, Spec: b}}
}

func (r *diskRig) report() DisksReport {
	var rep DisksReport
	if err := readJSON(r.a.p.DisksReport(), &rep); err != nil {
		r.t.Fatal(err)
	}
	return rep
}

func (r *diskRig) open(d DiskDeposit) string {
	sealed, _ := base64.StdEncoding.DecodeString(d.Sealed)
	pub, _ := base64.StdEncoding.DecodeString(r.pub)
	var p [32]byte
	copy(p[:], pub)
	plain, ok := box.OpenAnonymous(nil, sealed, &p, r.escrow)
	if !ok {
		r.t.Fatal("the deposit was not sealed to the escrow key")
	}
	return string(plain)
}

func (r *diskRig) deposits() []DiskDeposit {
	var deps []DiskDeposit
	_ = readJSON(r.a.p.DiskDeposits(), &deps)
	return deps
}

func slotsOf(v DiskVolume, owner string) []string {
	var out []string
	for _, s := range v.Slots {
		if s.Owner == owner {
			out = append(out, fmt.Sprintf("%d:%s", s.ID, s.Type))
		}
	}
	sort.Strings(out)
	return out
}

func TestDisksDiscoveryAndHandover(t *testing.T) {
	r := newDiskRig(t)
	pol := r.policy("tpm2", []int{7}, 1, 0)
	r.a.disksTick(pol, true)
	rep := r.report()
	if len(rep.Volumes) != 1 || rep.Volumes[0].State != "awaiting_handover" || !strings.Contains(rep.Volumes[0].Detail, "lintune disk handover /dev/vda3") {
		t.Fatalf("before handover: %+v", rep.Volumes)
	}
	if got := fmt.Sprint(rep.Unencrypted); got != "[{/dev/vda2 / ext4} {/dev/vda4 [SWAP] swap}]" {
		t.Errorf("unencrypted: %s (the EFI partition, snaps and removable media are not counted)", got)
	}
	d := r.a.diskEngine()
	if _, _, err := d.handOver(r.a.p.DiskKeyDir(), "/dev/vda3", []byte("wrong")); err == nil {
		t.Fatal("a wrong passphrase was accepted")
	}
	uuid, slot, err := d.handOver(r.a.p.DiskKeyDir(), "/dev/vda3", []byte("correct horse battery"))
	if err != nil || uuid != r.luks.uuid || slot != 1 || r.luks.tokens[1] != diskTokenType {
		t.Fatalf("handover: %s %d %v %v", uuid, slot, err, r.luks.tokens)
	}
	if b, _ := os.ReadFile(filepath.Join(r.a.p.DiskKeyDir(), uuid+".cred")); !strings.HasPrefix(string(b), "sealed:") || len(b) != 7+64 {
		t.Errorf("the management key was not sealed: %q", b)
	}
	if _, _, err := d.handOver(r.a.p.DiskKeyDir(), "/dev/vda3", []byte("correct horse battery")); err == nil || !strings.Contains(err.Error(), "already holds") {
		t.Errorf("a second handover: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(r.root, "run/lintune/disk")); len(ents) != 0 {
		t.Errorf("key files were left behind: %v", ents)
	}
}

func TestDisksRecoveryKeyEscrowRotationAndTPM(t *testing.T) {
	r := newDiskRig(t)
	d := r.a.diskEngine()
	if _, _, err := d.handOver(r.a.p.DiskKeyDir(), "/dev/vda3", []byte("correct horse battery")); err != nil {
		t.Fatal(err)
	}
	pol := r.policy("tpm2", []int{7}, 1, 0)
	res := r.a.disksTick(pol, true)
	if len(res) != 1 || res[0].Outcome != "unchanged" || !strings.Contains(res[0].Detail, "1 volumes managed") {
		t.Fatalf("result: %+v", res)
	}
	v := r.report().Volumes[0]
	if v.State != "managed" || v.TPM != "at_next_start" || v.RecoverySlot != 2 || v.RecoveryInEscrow {
		t.Fatalf("managed volume: %+v", v)
	}
	if got := slotsOf(v, "other"); fmt.Sprint(got) != "[0:password]" {
		t.Errorf("a key slot LinTune did not make is reported: %v", got)
	}
	if got := slotsOf(v, "lintune"); fmt.Sprint(got) != "[1:lintune 2:recovery 3:tpm2]" {
		t.Errorf("LinTune's slots: %v", got)
	}
	if !strings.Contains(r.read("etc/crypttab"), "luks,discard,tpm2-device=auto") {
		t.Errorf("crypttab: %q", r.read("etc/crypttab"))
	}
	deps := r.deposits()
	if len(deps) != 1 || deps[0].Kind != "disk_recovery" || deps[0].Slot != 2 {
		t.Fatalf("deposits: %+v", deps)
	}
	first := r.open(deps[0])
	if !recoveryKeyRE.MatchString(first) || r.luks.slots[2] != first {
		t.Fatalf("the escrowed key is not the volume's recovery key: %q", first)
	}
	// Once the server confirms it, the key is proved by finding its slot unchanged.
	r.confirm()
	r.clock = r.clock.Add(time.Minute)
	r.a.disksTick(pol, false)
	if v := r.report().Volumes[0]; !v.RecoveryInEscrow || !v.RecoveryProved.Equal(r.clock) || len(r.deposits()) != 0 {
		t.Fatalf("after confirmation: %+v, deposits %d", v, len(r.deposits()))
	}

	// A key read out of escrow is replaced: the old one stays until the new one is in escrow.
	pol = r.policy("tpm2", []int{7}, 2, 0)
	r.a.disksTick(pol, true)
	deps = r.deposits()
	if len(deps) != 1 || deps[0].Rotation != 2 || !r.luks.opens(first) {
		t.Fatalf("rotation: %+v, old key still opens: %v", deps, r.luks.opens(first))
	}
	second := r.open(deps[0])
	r.confirm()
	r.clock = r.clock.Add(time.Minute)
	r.a.disksTick(pol, false)
	if r.luks.opens(first) || !r.luks.opens(second) {
		t.Fatalf("after the new key reached escrow, the old one must not open the volume (old %v, new %v)", r.luks.opens(first), r.luks.opens(second))
	}

	// A recovery slot removed by hand is noticed, and a new key made.
	delete(r.luks.slots, r.report().Volumes[0].RecoverySlot)
	_ = os.WriteFile(r.a.p.DisksPoke(), nil, 0o600)
	r.a.disksTick(pol, false)
	var st disksState
	_ = readJSON(r.a.p.DisksState(), &st)
	kinds := []string{}
	for _, e := range st.Events {
		kinds = append(kinds, e.Kind)
	}
	if !strings.Contains(strings.Join(kinds, " "), "recovery_broken recovery_enrolled") || len(r.deposits()) != 1 {
		t.Errorf("events: %v, deposits %d", kinds, len(r.deposits()))
	}
	for _, c := range r.luks.calls {
		if strings.Contains(c, "correct horse") || strings.Contains(c, first) || strings.Contains(c, second) {
			t.Errorf("a key was passed on a command line: %s", c)
		}
	}
}

func TestDisksOfflineWithdrawsTheTPM(t *testing.T) {
	r := newDiskRig(t)
	if _, _, err := r.a.diskEngine().handOver(r.a.p.DiskKeyDir(), "/dev/vda3", []byte("correct horse battery")); err != nil {
		t.Fatal(err)
	}
	pol := r.policy("tpm2", []int{7}, 1, 3)
	r.a.disksTick(pol, true)
	if r.report().Volumes[0].TPM != "at_next_start" {
		t.Fatal("not bound to the TPM")
	}
	// Four days without a check-in.
	r.clock = r.clock.Add(96 * time.Hour)
	r.a.disksTick(pol, true)
	v := r.report().Volumes[0]
	if v.TPM != "withdrawn" || len(slotsOf(v, "lintune")) != 2 {
		t.Fatalf("offline: %+v", v)
	}
	for _, tt := range r.luks.tokens {
		if tt == "systemd-tpm2" {
			t.Fatal("the TPM slot is still there")
		}
	}
	// Back in contact: bound again.
	r.checkin(r.clock)
	r.a.disksTick(pol, true)
	if v := r.report().Volumes[0]; v.TPM != "enrolled" {
		t.Errorf("after a check-in: %+v", v)
	}
	// A policy that keeps the volume's own methods leaves the binding as it is.
	r.a.disksTick(r.policy("keep", nil, 1, 0), true)
	if v := r.report().Volumes[0]; v.TPM != "enrolled" || !strings.Contains(v.TPMDetail, "kept as found") {
		t.Errorf("keep: %+v", v)
	}
}

func TestDisksRootNeedsDracutForTheTPM(t *testing.T) {
	r := newDiskRig(t)
	lsblk := strings.Replace(strings.Replace(testLsblk, `"mountpoints":["/srv/data"]`, `"mountpoints":["/"]`, 1), `"mountpoints":["/"],"rm":false},`, `"mountpoints":["/home"],"rm":false},`, 1)
	r.a.runner = r.luks.runner(lsblk)
	if _, _, err := r.a.diskEngine().handOver(r.a.p.DiskKeyDir(), "/dev/vda3", []byte("correct horse battery")); err != nil {
		t.Fatal(err)
	}
	r.a.disksTick(r.policy("tpm2", []int{7}, 1, 0), true)
	v := r.report().Volumes[0]
	if !v.Root || v.TPM != "not_at_boot" || !strings.Contains(v.TPMDetail, "dracut") || v.RecoverySlot == 0 {
		t.Fatalf("root on initramfs-tools: %+v", v)
	}
	write(t, r.root, "usr/bin/dracut", "", 0o755)
	r.a.disksTick(r.policy("tpm2", []int{7}, 1, 0), true)
	if v := r.report().Volumes[0]; v.TPM != "at_next_start" || !hasArg(r.luks.calls, "dracut --force --regenerate-all") {
		t.Errorf("root with dracut: %+v", v)
	}
}

func (r *diskRig) read(p string) string {
	b, _ := os.ReadFile(filepath.Join(r.root, p))
	return string(b)
}
