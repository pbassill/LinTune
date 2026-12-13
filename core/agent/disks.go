// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// Disk encryption.
//
// LinTune manages LUKS2 volumes; it does not encrypt a volume in place. To
// change a volume's key slots it needs a key that opens the volume, so for
// each volume it manages it holds one of its own, the management key, in a
// key slot marked with a token of type lintune-agent. The management key is
// sealed on the system with systemd-creds, to the TPM where there is one, and
// is never sent anywhere. LinTune is given its first way in once: by the
// build's one-time passphrase, or by an administrator at the machine with
// `lintune disk handover`.
//
// With it the applier keeps a recovery key in a slot of its own, generated
// on the system by systemd-cryptenroll, sealed to the tenant's escrow key and
// deposited with the server; it replaces the key when the policy's rotation
// rises, retiring the old slot only once the new key is in escrow. It proves
// the escrowed key still opens the volume without using it, by finding its
// slot unchanged. Where the policy asks, it binds the volume to the TPM, and
// withdraws that binding from a machine that has been out of contact too
// long. Key slots LinTune did not make are reported, never removed.

const (
	diskInterval  = 15 * time.Minute
	diskTokenType = "lintune-agent"
	diskCredName  = "lintune-disk"
)

// recoveryKeyRE matches the recovery key systemd-cryptenroll prints: eight
// groups of eight modhex characters.
var recoveryKeyRE = regexp.MustCompile(`\b[cbdefghijklnrtuv]{8}(?:-[cbdefghijklnrtuv]{8}){7}\b`)

// DiskSlot is one key slot of a volume, and who made it.
type DiskSlot struct {
	ID    int    `json:"id"`
	Type  string `json:"type"`  // password, recovery, tpm2, fido2, pkcs11, lintune
	Owner string `json:"owner"` // lintune or other
}

// DiskVolume is one LUKS volume as the agent found it.
type DiskVolume struct {
	UUID   string   `json:"uuid"`
	Device string   `json:"device"`
	Mounts []string `json:"mounts,omitempty"`
	Root   bool     `json:"root"`
	LUKS   int      `json:"luks"`
	Cipher string   `json:"cipher,omitempty"`
	// State: managed; awaiting_handover, where LinTune has no way in yet;
	// unmanaged, where no policy applies; luks1, which LinTune cannot manage;
	// failed.
	State  string     `json:"state"`
	Slots  []DiskSlot `json:"slots"`
	Detail string     `json:"detail,omitempty"`
	// Recovery: the slot of the recovery key in escrow, whether the server has
	// confirmed it, and when the agent last found it unchanged.
	RecoverySlot     int       `json:"recovery_slot"`
	RecoveryInEscrow bool      `json:"recovery_in_escrow"`
	RecoveryProved   time.Time `json:"recovery_proved,omitempty"`
	RecoveryRotation int64     `json:"recovery_rotation,omitempty"`
	// TPM: enrolled, at_next_start, not_at_boot, unavailable, withdrawn, or
	// not_wanted when the policy keeps the volume's own methods.
	TPM       string `json:"tpm"`
	TPMDetail string `json:"tpm_detail,omitempty"`
	PCRs      []int  `json:"pcrs,omitempty"`
}

// Unencrypted is a mounted filesystem, or swap, not on encrypted storage.
type Unencrypted struct {
	Device string `json:"device"`
	Mount  string `json:"mount"`
	FSType string `json:"fstype"`
}

// DiskEvent is something the agent did or found.
type DiskEvent struct {
	Seq    int64     `json:"seq"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"` // handover, recovery_enrolled, recovery_rotated, recovery_broken, tpm_enrolled, tpm_withdrawn, failed
	UUID   string    `json:"uuid,omitempty"`
	Detail string    `json:"detail"`
}

// DisksReport is what the fetcher sends to /agent/v1/disks.
type DisksReport struct {
	Generated   time.Time     `json:"generated"`
	Policy      string        `json:"policy,omitempty"`
	TPM         bool          `json:"tpm"`
	Initrd      string        `json:"initrd"` // dracut or initramfs-tools
	Volumes     []DiskVolume  `json:"volumes"`
	Unencrypted []Unencrypted `json:"unencrypted"`
	Events      []DiskEvent   `json:"events"`
}

// DiskDeposit is a sealed recovery key waiting for the fetcher.
type DiskDeposit struct {
	Kind      string    `json:"kind"` // disk_recovery
	UUID      string    `json:"uuid"`
	Rotation  int64     `json:"rotation"`
	Slot      int       `json:"slot"`
	Sealed    string    `json:"sealed"`
	CreatedAt time.Time `json:"created_at"`
}

type recoveryState struct {
	Slot      int       `json:"slot"`
	Salt      string    `json:"salt"`
	Rotation  int64     `json:"rotation"`
	Made      time.Time `json:"made"`
	Deposited bool      `json:"deposited"`
}

type diskVolState struct {
	AgentSlot int            `json:"agent_slot"`
	Recovery  *recoveryState `json:"recovery,omitempty"`
	// Retire are earlier recovery slots, wiped once the new key is in escrow.
	Retire    []int     `json:"retire,omitempty"`
	TPMSlots  []int     `json:"tpm_slots,omitempty"`
	TPMPCRs   []int     `json:"tpm_pcrs,omitempty"`
	Withdrawn bool      `json:"withdrawn,omitempty"`
	ProvedAt  time.Time `json:"proved_at,omitempty"`
}

type disksState struct {
	Volumes   map[string]*diskVolState `json:"volumes"`
	Seq       int64                    `json:"seq"`
	Events    []DiskEvent              `json:"events"`
	CheckedAt time.Time                `json:"checked_at"`
}

// diskEngine runs the disk tools. Under a test root it runs them through the
// runner; on a live system through a transient unit, since the applier's own
// sandbox lacks the kernel interfaces cryptsetup uses.
type diskEngine struct {
	root    string
	runner  Runner
	testRun bool
	now     func() time.Time
}

func (d *diskEngine) path(p string) string {
	if d.root == "" {
		return p
	}
	return filepath.Join(d.root, p)
}

func (d *diskEngine) has(p string) bool { _, err := os.Stat(d.path(p)); return err == nil }

func (d *diskEngine) run(stdin, name string, args ...string) (string, error) {
	if d.root == "" && !d.testRun && d.has("/run/systemd/system") {
		return d.runner(stdin, "systemd-run", append([]string{"--wait", "--pipe", "--quiet", "--collect", "--service-type=exec",
			"-p", "ProtectHome=yes", "-p", "PrivateNetwork=yes", "--", name}, args...)...)
	}
	return d.runner(stdin, name, args...)
}

// keyFile writes a key where the disk tools can read it, on a memory-backed
// filesystem readable by root alone, and returns a function to remove it.
func (d *diskEngine) keyFile(key []byte) (string, func(), error) {
	dir := d.path("/run/lintune/disk")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	f, err := os.CreateTemp(dir, "k-")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	clean := func() {
		zero := make([]byte, len(key))
		_ = os.WriteFile(name, zero, 0o600)
		_ = os.Remove(name)
	}
	if err := f.Chmod(0o600); err == nil {
		_, err = f.Write(key)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		clean()
		return "", nil, err
	}
	return name, clean, nil
}

// ---- discovery

type lsblkDev struct {
	Name        string          `json:"name"`
	Path        string          `json:"path"`
	Type        string          `json:"type"`
	FSType      *string         `json:"fstype"`
	UUID        *string         `json:"uuid"`
	Mountpoints []*string       `json:"mountpoints"`
	RM          json.RawMessage `json:"rm"`
	Children    []lsblkDev      `json:"children"`
}

func (b lsblkDev) fstype() string {
	if b.FSType == nil {
		return ""
	}
	return *b.FSType
}

func (b lsblkDev) removable() bool {
	s := strings.Trim(string(b.RM), `"`)
	return s == "true" || s == "1"
}

func (b lsblkDev) mounts() []string {
	var out []string
	for _, m := range b.Mountpoints {
		if m != nil && *m != "" {
			out = append(out, *m)
		}
	}
	return out
}

type foundVolume struct {
	uuid, device string
	mounts       []string
	root         bool
}

// discover lists the LUKS volumes and the mounted filesystems that are not on
// encrypted storage.
func (d *diskEngine) discover() ([]foundVolume, []Unencrypted, error) {
	out, err := d.runner("", "lsblk", "--json", "--output", "NAME,PATH,TYPE,FSTYPE,UUID,MOUNTPOINTS,RM")
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		Devices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, nil, fmt.Errorf("lsblk: %w", err)
	}
	// Without udev, as in a container, lsblk cannot name filesystems; blkid
	// probes the devices itself.
	luks := map[string]bool{}
	if out, err := d.runner("", "blkid", "-t", "TYPE=crypto_LUKS", "-o", "device"); err == nil {
		for _, l := range strings.Fields(out) {
			luks[l] = true
		}
	}
	var vols []foundVolume
	var plain []Unencrypted
	seen := map[string]bool{}
	var mountsBelow func(b lsblkDev) []string
	mountsBelow = func(b lsblkDev) []string {
		m := b.mounts()
		for _, c := range b.Children {
			m = append(m, mountsBelow(c)...)
		}
		return m
	}
	var walk func(b lsblkDev, encrypted bool)
	walk = func(b lsblkDev, encrypted bool) {
		if b.removable() || strings.HasPrefix(b.Name, "zram") {
			return
		}
		if b.fstype() == "crypto_LUKS" || luks[b.Path] {
			uuid := ""
			if b.UUID != nil {
				uuid = *b.UUID
			} else if out, err := d.run("", "cryptsetup", "luksUUID", b.Path); err == nil {
				uuid = strings.TrimSpace(out)
			}
			if uuid == "" || seen[uuid] {
				return
			}
			seen[uuid] = true
			v := foundVolume{uuid: uuid, device: b.Path}
			for _, c := range b.Children {
				v.mounts = append(v.mounts, mountsBelow(c)...)
			}
			sort.Strings(v.mounts)
			for _, m := range v.mounts {
				v.root = v.root || m == "/"
			}
			vols = append(vols, v)
			for _, c := range b.Children {
				walk(c, true)
			}
			return
		}
		if !encrypted && b.Type != "loop" && b.Type != "rom" {
			for _, m := range b.mounts() {
				fs := b.fstype()
				if fs == "squashfs" || fs == "iso9660" || m == "/boot" || strings.HasPrefix(m, "/boot/") || strings.HasPrefix(m, "/snap/") {
					continue
				}
				plain = append(plain, Unencrypted{Device: b.Path, Mount: m, FSType: fs})
			}
		}
		for _, c := range b.Children {
			walk(c, encrypted)
		}
	}
	for _, b := range doc.Devices {
		walk(b, false)
	}
	sort.Slice(vols, func(i, j int) bool { return vols[i].device < vols[j].device })
	sort.Slice(plain, func(i, j int) bool { return plain[i].Mount < plain[j].Mount })
	return vols, plain, nil
}

// luksHeader is what the agent reads of a LUKS2 header.
type luksHeader struct {
	Keyslots map[string]struct {
		Type string `json:"type"`
		KDF  struct {
			Salt string `json:"salt"`
		} `json:"kdf"`
	} `json:"keyslots"`
	Tokens map[string]struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
	} `json:"tokens"`
	Segments map[string]struct {
		Encryption string `json:"encryption"`
	} `json:"segments"`
}

func (h luksHeader) slots() []int {
	var out []int
	for k := range h.Keyslots {
		if n, err := strconv.Atoi(k); err == nil {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

func (h luksHeader) salt(slot int) string { return h.Keyslots[strconv.Itoa(slot)].KDF.Salt }

// tokenOf gives each slot the type of the token that names it.
func (h luksHeader) tokenOf() map[int]string {
	out := map[int]string{}
	for _, t := range h.Tokens {
		for _, k := range t.Keyslots {
			if n, err := strconv.Atoi(k); err == nil {
				out[n] = t.Type
			}
		}
	}
	return out
}

func (h luksHeader) slotsOfToken(kind string) []int {
	var out []int
	for n, t := range h.tokenOf() {
		if t == kind {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

func (d *diskEngine) header(dev string) (luksHeader, int, error) {
	var h luksHeader
	out, err := d.run("", "cryptsetup", "luksDump", "--dump-json-metadata", dev)
	if err != nil {
		if plain, perr := d.run("", "cryptsetup", "luksDump", dev); perr == nil && regexp.MustCompile(`(?m)^Version:\s*1\s*$`).MatchString(plain) {
			return h, 1, nil
		}
		return h, 0, err
	}
	if err := json.Unmarshal([]byte(out), &h); err != nil {
		return h, 0, fmt.Errorf("luksDump: %w", err)
	}
	return h, 2, nil
}

func newSlots(before, after luksHeader) []int {
	had := map[int]bool{}
	for _, s := range before.slots() {
		had[s] = true
	}
	var out []int
	for _, s := range after.slots() {
		if !had[s] {
			out = append(out, s)
		}
	}
	return out
}

// ---- the management key

func (d *diskEngine) credPath(keyDir, uuid string) string { return filepath.Join(keyDir, uuid+".cred") }

// agentKey opens the volume's management key.
func (d *diskEngine) agentKey(keyDir, uuid string) ([]byte, error) {
	out, err := d.run("", "systemd-creds", "decrypt", "--name="+diskCredName, d.credPath(keyDir, uuid), "-")
	if err != nil {
		return nil, err
	}
	key := []byte(strings.TrimSpace(out))
	if len(key) != 64 {
		return nil, errors.New("the sealed management key could not be read")
	}
	return key, nil
}

// HandOver gives LinTune its way into a volume: with a key that opens it
// now, it adds a key slot of LinTune's own, marks it, and seals the new key
// on this system. The key given is not kept.
func (d *diskEngine) handOver(keyDir, dev string, existing []byte) (string, int, error) {
	h, version, err := d.header(dev)
	if err != nil {
		return "", 0, err
	}
	if version != 2 {
		return "", 0, errors.New("this is not a LUKS2 volume; LinTune manages LUKS2 only")
	}
	uuidOut, err := d.run("", "cryptsetup", "luksUUID", dev)
	if err != nil {
		return "", 0, err
	}
	uuid := strings.TrimSpace(uuidOut)
	oldFile, cleanOld, err := d.keyFile(existing)
	if err != nil {
		return "", 0, err
	}
	defer cleanOld()
	if _, err := d.run("", "cryptsetup", "open", "--test-passphrase", "--key-file", oldFile, dev); err != nil {
		return "", 0, errors.New("that key does not open this volume")
	}
	if n := h.slotsOfToken(diskTokenType); len(n) > 0 {
		if _, err := os.Stat(d.credPath(keyDir, uuid)); err == nil {
			return "", 0, fmt.Errorf("LinTune already holds key slot %d of this volume", n[0])
		}
		// A slot left by an earlier installation whose key is lost: remove it.
		for _, s := range n {
			if _, err := d.run("", "cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", oldFile, dev, strconv.Itoa(s)); err != nil {
				return "", 0, fmt.Errorf("LinTune's earlier key slot %d could not be removed: %w", s, err)
			}
		}
		if h, _, err = d.header(dev); err != nil {
			return "", 0, err
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, err
	}
	key := []byte(hex.EncodeToString(raw))
	newFile, cleanNew, err := d.keyFile(key)
	if err != nil {
		return "", 0, err
	}
	defer cleanNew()
	// A random key of 256 bits needs no costly key derivation.
	if _, err := d.run("", "cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
		"--key-file", oldFile, dev, newFile); err != nil {
		return "", 0, err
	}
	after, _, err := d.header(dev)
	if err != nil {
		return "", 0, err
	}
	added := newSlots(h, after)
	if len(added) != 1 {
		return "", 0, errors.New("could not tell which key slot was added")
	}
	slot := added[0]
	token := fmt.Sprintf(`{"type":%q,"keyslots":[]}`, diskTokenType)
	if _, err := d.run(token, "cryptsetup", "token", "import", "--json-file", "-", "--key-slot", strconv.Itoa(slot), dev); err != nil {
		_, _ = d.run("", "cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", oldFile, dev, strconv.Itoa(slot))
		return "", 0, err
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return "", 0, err
	}
	if _, err := d.run(string(key), "systemd-creds", "encrypt", "--with-key=auto", "--name="+diskCredName, "-", d.credPath(keyDir, uuid)); err != nil {
		_, _ = d.run("", "cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", oldFile, dev, strconv.Itoa(slot))
		return "", 0, fmt.Errorf("the management key could not be sealed: %w", err)
	}
	_ = os.Chmod(d.credPath(keyDir, uuid), 0o600)
	return uuid, slot, nil
}

// HandOver is `lintune disk handover`: it gives the applier its way into a
// volume, then asks it to look at the disks at once.
func HandOver(p Paths, device string, existing []byte) (string, int, error) {
	d := &diskEngine{root: p.Root, runner: execRunner, now: func() time.Time { return time.Now().UTC() }}
	if p.Root != "" {
		d.testRun = true
	}
	uuid, slot, err := d.handOver(p.DiskKeyDir(), device, existing)
	if err != nil {
		return "", 0, err
	}
	_ = os.WriteFile(p.DisksPoke(), nil, 0o600)
	return uuid, slot, nil
}

// ---- the round

func (a *Applier) diskEngine() *diskEngine {
	return &diskEngine{root: a.p.Root, runner: a.runner, testRun: a.settingsTestRun, now: a.now}
}

func diskPolicy(list []protocol.Resource) *resources.DiskEncryption {
	for _, r := range list {
		if r.Kind != resources.KindDiskEncryption {
			continue
		}
		if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
			d := v.(resources.DiskEncryption)
			return &d
		}
	}
	return nil
}

// disksTick looks after the disks: on a new manifest, when asked, every
// fifteen minutes, and as soon as the server confirms a recovery key so that
// the slot it replaces can be retired.
func (a *Applier) disksTick(list []protocol.Resource, fresh bool) []ResourceResult {
	var st disksState
	_ = readJSON(a.p.DisksState(), &st)
	if st.Volumes == nil {
		st.Volumes = map[string]*diskVolState{}
	}
	poked := false
	if _, err := os.Stat(a.p.DisksPoke()); err == nil {
		poked = true
		_ = os.Remove(a.p.DisksPoke())
	}
	confirmed := a.confirmDeposits(&st)
	pol := diskPolicy(list)
	if !fresh && !poked && !confirmed && a.now().Sub(st.CheckedAt) < diskInterval {
		return nil
	}
	rep := a.diskRound(&st, pol)
	st.CheckedAt = a.now()
	if err := writeJSONAtomic(a.p.DisksState(), st, 0o600); err != nil {
		log.Printf("disks: %v", err)
	}
	rep.Events = st.Events
	if err := a.writeShared(a.p.DisksReport(), rep); err != nil {
		log.Printf("disks: %v", err)
	}
	if !fresh || pol == nil {
		return nil
	}
	managed, waiting, failed := 0, 0, 0
	for _, v := range rep.Volumes {
		switch v.State {
		case "managed":
			managed++
		case "awaiting_handover":
			waiting++
		case "failed":
			failed++
		}
	}
	rr := ResourceResult{Kind: resources.KindDiskEncryption, ID: resources.DiskEncryptionID, Outcome: "unchanged",
		Detail: fmt.Sprintf("%d volumes managed, %d awaiting handover, %d unencrypted filesystems", managed, waiting, len(rep.Unencrypted))}
	if failed > 0 {
		rr.Outcome, rr.Detail = "failed", rr.Detail+fmt.Sprintf(", %d failed", failed)
	}
	return []ResourceResult{rr}
}

// confirmDeposits marks recovery keys the server has confirmed, from the
// fetcher's status, and says whether any was newly confirmed.
func (a *Applier) confirmDeposits(st *disksState) bool {
	var fs FetcherStatus
	if readJSON(a.p.FetcherStatus(), &fs) != nil {
		return false
	}
	any := false
	for uuid, v := range st.Volumes {
		if v.Recovery != nil && !v.Recovery.Deposited {
			if at, ok := fs.DisksDeposited[uuid]; ok && at.Equal(v.Recovery.Made) {
				v.Recovery.Deposited = true
				any = true
			}
		}
	}
	return any
}

func (a *Applier) diskEvent(st *disksState, kind, uuid, detail string) {
	st.Seq++
	st.Events = append(st.Events, DiskEvent{Seq: st.Seq, At: a.now(), Kind: kind, UUID: uuid, Detail: detail})
	if len(st.Events) > 100 {
		st.Events = st.Events[len(st.Events)-100:]
	}
	log.Printf("disks: %s: %s %s", kind, uuid, detail)
}

func (a *Applier) diskRound(st *disksState, pol *resources.DiskEncryption) DisksReport {
	d := a.diskEngine()
	rep := DisksReport{Generated: a.now(), TPM: d.has("/dev/tpmrm0"), Initrd: "initramfs-tools", Volumes: []DiskVolume{}, Unencrypted: []Unencrypted{}, Events: []DiskEvent{}}
	if d.has("/usr/bin/dracut") {
		rep.Initrd = "dracut"
	}
	if pol != nil {
		rep.Policy = pol.Policy
	}
	found, plain, err := d.discover()
	if err != nil {
		a.diskEvent(st, "failed", "", "the disks could not be listed: "+err.Error())
		return rep
	}
	rep.Unencrypted = plain
	offline := false
	if pol != nil && pol.OfflineDays > 0 {
		last := a.lastCheckin()
		offline = !last.IsZero() && a.now().Sub(last) > time.Duration(pol.OfflineDays)*24*time.Hour
	}
	var deposits []DiskDeposit
	_ = readJSON(a.p.DiskDeposits(), &deposits)
	keep := deposits[:0]
	for _, dep := range deposits {
		if v := st.Volumes[dep.UUID]; v != nil && v.Recovery != nil && !v.Recovery.Deposited && v.Recovery.Made.Equal(dep.CreatedAt) {
			keep = append(keep, dep)
		}
	}
	deposits = keep
	for _, f := range found {
		vol, dep := a.diskVolume(d, st, pol, f, rep, offline)
		rep.Volumes = append(rep.Volumes, vol)
		if dep != nil {
			deposits = append(deposits, *dep)
		}
	}
	if err := a.writeShared(a.p.DiskDeposits(), deposits); err != nil {
		log.Printf("disks: %v", err)
	}
	return rep
}

// diskVolume looks after one volume and reports it.
func (a *Applier) diskVolume(d *diskEngine, st *disksState, pol *resources.DiskEncryption, f foundVolume, rep DisksReport, offline bool) (DiskVolume, *DiskDeposit) {
	vol := DiskVolume{UUID: f.uuid, Device: f.device, Mounts: f.mounts, Root: f.root, Slots: []DiskSlot{}, TPM: "not_wanted"}
	h, version, err := d.header(f.device)
	vol.LUKS = version
	switch {
	case err != nil:
		vol.State, vol.Detail = "failed", "the header could not be read: "+err.Error()
		return vol, nil
	case version == 1:
		vol.State, vol.Detail = "luks1", "LUKS1 volumes are reported but not managed; convert with cryptsetup convert"
		return vol, nil
	}
	if s, ok := h.Segments["0"]; ok {
		vol.Cipher = s.Encryption
	}
	v := st.Volumes[f.uuid]
	var dep *DiskDeposit
	// A system built by LinTune leaves the build's passphrase for each volume.
	if v == nil {
		hand := filepath.Join(a.p.DiskHandover(), f.uuid)
		if key, err := os.ReadFile(hand); err == nil {
			if _, slot, err := d.handOver(a.p.DiskKeyDir(), f.device, bytes.TrimRight(key, "\n")); err == nil {
				a.diskEvent(st, "handover", f.uuid, fmt.Sprintf("LinTune took key slot %d using the build's passphrase", slot))
				h, _, _ = d.header(f.device)
			} else {
				a.diskEvent(st, "failed", f.uuid, "the build's passphrase could not be used: "+err.Error())
			}
			_ = os.WriteFile(hand, make([]byte, len(key)), 0o600)
			_ = os.Remove(hand)
		}
	}
	agent := h.slotsOfToken(diskTokenType)
	if _, err := os.Stat(d.credPath(a.p.DiskKeyDir(), f.uuid)); err == nil && len(agent) == 1 {
		if v == nil {
			v = &diskVolState{}
			st.Volumes[f.uuid] = v
		}
		v.AgentSlot = agent[0]
	} else {
		v = nil
		delete(st.Volumes, f.uuid)
	}
	switch {
	case v == nil:
		vol.State, vol.Detail = "awaiting_handover", "LinTune has no key to this volume yet: run sudo lintune disk handover "+f.device
	case pol == nil:
		vol.State, vol.Detail = "unmanaged", "no disk encryption policy applies to this system"
	default:
		vol.State = "managed"
		var err error
		dep, err = a.manageVolume(d, st, v, pol, f, rep, offline, &vol)
		if err != nil {
			vol.State, vol.Detail = "failed", err.Error()
			a.diskEvent(st, "failed", f.uuid, err.Error())
		}
		h, _, _ = d.header(f.device)
	}
	// Who made each slot.
	tokens := h.tokenOf()
	ours := map[int]bool{}
	if v != nil {
		ours[v.AgentSlot] = true
		if v.Recovery != nil {
			ours[v.Recovery.Slot] = true
		}
		for _, s := range append(append([]int{}, v.Retire...), v.TPMSlots...) {
			ours[s] = true
		}
	}
	for _, s := range h.slots() {
		t := map[string]string{"systemd-recovery": "recovery", "systemd-tpm2": "tpm2", "systemd-fido2": "fido2", "systemd-pkcs11": "pkcs11", diskTokenType: "lintune"}[tokens[s]]
		if t == "" {
			t = "password"
		}
		owner := "other"
		if ours[s] {
			owner = "lintune"
		}
		vol.Slots = append(vol.Slots, DiskSlot{ID: s, Type: t, Owner: owner})
	}
	if v != nil && v.Recovery != nil {
		vol.RecoverySlot = v.Recovery.Slot
		vol.RecoveryInEscrow = v.Recovery.Deposited
		vol.RecoveryProved = v.ProvedAt
		vol.RecoveryRotation = v.Recovery.Rotation
	}
	return vol, dep
}

// manageVolume keeps a managed volume's recovery key and TPM binding as the
// policy asks.
func (a *Applier) manageVolume(d *diskEngine, st *disksState, v *diskVolState, pol *resources.DiskEncryption, f foundVolume, rep DisksReport, offline bool, vol *DiskVolume) (*DiskDeposit, error) {
	key, err := d.agentKey(a.p.DiskKeyDir(), f.uuid)
	if err != nil {
		return nil, fmt.Errorf("the management key could not be opened: %w", err)
	}
	kf, clean, err := d.keyFile(key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return nil, err
	}
	defer clean()
	h, _, err := d.header(f.device)
	if err != nil {
		return nil, err
	}
	// The recovery key: proved by finding its slot unchanged; replaced when
	// it is gone or altered, or when the policy's rotation rises.
	var dep *DiskDeposit
	r := v.Recovery
	intact := r != nil && h.salt(r.Slot) != "" && h.salt(r.Slot) == r.Salt
	if r != nil && !intact {
		a.diskEvent(st, "recovery_broken", f.uuid, fmt.Sprintf("the recovery key in escrow no longer opens the volume (slot %d was removed or replaced)", r.Slot))
	}
	if intact && r.Deposited {
		v.ProvedAt = a.now()
	}
	if !intact || r.Rotation < pol.Rotation {
		out, err := d.run("", "systemd-cryptenroll", "--unlock-key-file="+kf, "--recovery-key", f.device)
		if err != nil {
			return nil, fmt.Errorf("a recovery key could not be added: %w", err)
		}
		recovery := recoveryKeyRE.FindString(out)
		after, _, herr := d.header(f.device)
		added := newSlots(h, after)
		if recovery == "" || herr != nil || len(added) != 1 {
			return nil, errors.New("the new recovery key could not be read back")
		}
		sealed, err := sealToEscrow(pol.EscrowKey, recovery)
		recovery = ""
		if err != nil {
			_, _ = d.run("", "systemd-cryptenroll", "--unlock-key-file="+kf, "--wipe-slot="+strconv.Itoa(added[0]), f.device)
			return nil, err
		}
		if r != nil && intact {
			v.Retire = append(v.Retire, r.Slot)
		}
		v.Recovery = &recoveryState{Slot: added[0], Salt: after.salt(added[0]), Rotation: pol.Rotation, Made: a.now()}
		dep = &DiskDeposit{Kind: "disk_recovery", UUID: f.uuid, Rotation: pol.Rotation, Slot: added[0], Sealed: sealed, CreatedAt: v.Recovery.Made}
		kind := "recovery_enrolled"
		if r != nil && intact {
			kind = "recovery_rotated"
		}
		a.diskEvent(st, kind, f.uuid, fmt.Sprintf("a new recovery key in key slot %d was sealed for escrow", added[0]))
		h = after
	}
	// Earlier recovery keys go only once the new one is in escrow.
	if v.Recovery != nil && v.Recovery.Deposited && len(v.Retire) > 0 {
		var wipe []string
		for _, s := range v.Retire {
			if h.salt(s) != "" {
				wipe = append(wipe, strconv.Itoa(s))
			}
		}
		if len(wipe) > 0 {
			if _, err := d.run("", "systemd-cryptenroll", "--unlock-key-file="+kf, "--wipe-slot="+strings.Join(wipe, ","), f.device); err != nil {
				return dep, fmt.Errorf("the replaced recovery key could not be removed: %w", err)
			}
			a.diskEvent(st, "recovery_rotated", f.uuid, "the replaced recovery key, in key slot "+strings.Join(wipe, ", ")+", was removed")
		}
		v.Retire = nil
		h, _, _ = d.header(f.device)
	}
	return dep, a.manageTPM(d, st, v, pol, f, rep, offline, kf, h, vol)
}

// manageTPM binds the volume to the TPM, or withdraws the binding.
func (a *Applier) manageTPM(d *diskEngine, st *disksState, v *diskVolState, pol *resources.DiskEncryption, f foundVolume, rep DisksReport, offline bool, kf string, h luksHeader, vol *DiskVolume) error {
	tpmSlots := h.slotsOfToken("systemd-tpm2")
	ours := map[int]bool{}
	for _, s := range v.TPMSlots {
		ours[s] = true
	}
	var mine []string
	for _, s := range tpmSlots {
		if ours[s] {
			mine = append(mine, strconv.Itoa(s))
		}
	}
	wipe := func(why string) error {
		if len(mine) == 0 {
			return nil
		}
		if _, err := d.run("", "systemd-cryptenroll", "--unlock-key-file="+kf, "--wipe-slot="+strings.Join(mine, ","), f.device); err != nil {
			return fmt.Errorf("the TPM binding could not be removed: %w", err)
		}
		a.diskEvent(st, "tpm_withdrawn", f.uuid, why)
		v.TPMSlots, v.TPMPCRs, mine = nil, nil, nil
		return nil
	}
	if pol.Unlock != "tpm2" {
		vol.TPM = "not_wanted"
		if len(tpmSlots) > 0 {
			vol.TPM, vol.TPMDetail = "enrolled", "kept as found: the policy leaves this volume's own methods alone"
		}
		return nil
	}
	vol.PCRs = pol.PCRs
	switch {
	case offline:
		v.Withdrawn = true
		vol.TPM, vol.TPMDetail = "withdrawn", fmt.Sprintf("no check-in for more than %d days: the recovery key is needed to start", pol.OfflineDays)
		return wipe(vol.TPMDetail)
	case !rep.TPM:
		vol.TPM, vol.TPMDetail = "unavailable", "this system has no TPM 2.0"
		return nil
	case f.root && rep.Initrd != "dracut":
		vol.TPM, vol.TPMDetail = "not_at_boot", "the root volume is opened by initramfs-tools, which cannot use the TPM; this needs dracut, as on Ubuntu 26.04"
		return wipe("withdrawn: it could not be used at boot")
	}
	if len(mine) > 0 && !intsEqual(v.TPMPCRs, pol.PCRs) {
		if err := wipe("the PCRs in the policy changed"); err != nil {
			return err
		}
	}
	if len(mine) == 0 {
		pcrs := make([]string, len(pol.PCRs))
		for i, p := range pol.PCRs {
			pcrs[i] = strconv.Itoa(p)
		}
		if _, err := d.run("", "systemd-cryptenroll", "--unlock-key-file="+kf, "--tpm2-device=auto", "--tpm2-pcrs="+strings.Join(pcrs, "+"), f.device); err != nil {
			return fmt.Errorf("the volume could not be bound to the TPM: %w", err)
		}
		after, _, err := d.header(f.device)
		if err != nil {
			return err
		}
		v.TPMSlots, v.TPMPCRs = newSlots(h, after), append([]int(nil), pol.PCRs...)
		detail := "bound to the TPM, sealed to PCR " + strings.Join(pcrs, "+")
		if v.Withdrawn {
			detail = "the system checked in again; " + detail
		}
		v.Withdrawn = false
		a.diskEvent(st, "tpm_enrolled", f.uuid, detail)
	}
	vol.TPM = "enrolled"
	changed, err := d.crypttabTPM(f.uuid)
	if err != nil {
		return fmt.Errorf("crypttab: %w", err)
	}
	if f.root && changed {
		if _, err := d.run("", "dracut", "--force", "--regenerate-all"); err != nil {
			return fmt.Errorf("the initial filesystem could not be rebuilt: %w", err)
		}
	}
	if changed {
		vol.TPM, vol.TPMDetail = "at_next_start", "used from the next start"
	}
	return nil
}

// crypttabTPM adds tpm2-device=auto to the volume's line in /etc/crypttab,
// and says whether it changed anything.
func (d *diskEngine) crypttabTPM(uuid string) (bool, error) {
	path := d.path("/etc/crypttab")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	lines := strings.Split(string(data), "\n")
	changed := false
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || (!strings.EqualFold(f[1], "UUID="+uuid) && f[1] != "/dev/disk/by-uuid/"+uuid) {
			continue
		}
		for len(f) < 4 {
			f = append(f, map[int]string{2: "none", 3: "luks"}[len(f)])
		}
		opts := strings.Split(f[3], ",")
		has := false
		for _, o := range opts {
			has = has || strings.HasPrefix(o, "tpm2-device=")
		}
		if !has {
			f[3] += ",tpm2-device=auto"
			lines[i] = strings.Join(f, " ")
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	tmp := path + ".lintune"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}

func intsEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// sealToEscrow seals a recovery key to the tenant's escrow key, which only
// the signing service can open.
func sealToEscrow(escrowKey, secret string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(escrowKey)
	if err != nil || len(k) != 32 {
		return "", errors.New("the escrow key could not be read")
	}
	var pub [32]byte
	copy(pub[:], k)
	sealed, err := box.SealAnonymous(nil, []byte(secret), &pub, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// disksSnapshot reads the disks report, for the fetcher.
func disksSnapshot(p Paths) (DisksReport, error) {
	var r DisksReport
	return r, readJSON(p.DisksReport(), &r)
}
