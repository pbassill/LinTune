// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/base64"
	"errors"
)

// KindDiskEncryption carries the disk encryption policy for a system: how its
// LUKS2 volumes unlock at boot, which volumes must be encrypted, and the
// escrow key that every volume's recovery key is sealed to.
const KindDiskEncryption = "disk_encryption"

// DiskEncryptionID is the only identifier the resource may have.
const DiskEncryptionID = "disks"

func init() { Order[KindDiskEncryption] = 13 }

// DiskEncryption is the policy in force.
type DiskEncryption struct {
	Policy string `json:"policy"` // the policy's name, for reports
	// Unlock is how a volume unlocks at boot: "tpm2" binds it to the TPM,
	// sealed to the PCRs given; "keep" leaves the volume's own methods alone
	// and manages its recovery key only.
	Unlock string `json:"unlock"`
	PCRs   []int  `json:"pcrs,omitempty"`
	// Require is which mounted filesystems must be on encrypted storage:
	// "all", "root", or "none" to report only.
	Require string `json:"require"`
	// EscrowKey is the tenant's X25519 escrow public key, standard base64.
	EscrowKey string `json:"escrow_key"`
	// Rotation rises to order new recovery keys, after one has been read.
	Rotation int64 `json:"rotation"`
	// OfflineDays, when not zero, withdraws TPM unlocking from a system that
	// has not checked in for that many days, so that a stolen machine kept
	// offline needs its recovery key to start.
	OfflineDays int `json:"offline_days,omitempty"`
}

func validateDiskEncryption(id string, spec []byte) (any, error) {
	var d DiskEncryption
	if err := decode(spec, &d); err != nil {
		return nil, err
	}
	if id != DiskEncryptionID {
		return nil, errors.New("disk encryption: id must be disks")
	}
	if !profileNameRE.MatchString(d.Policy) {
		return nil, errors.New("disk encryption: invalid policy name")
	}
	switch d.Unlock {
	case "tpm2":
		if len(d.PCRs) == 0 || len(d.PCRs) > 8 {
			return nil, errors.New("disk encryption: TPM binding needs one to eight PCRs")
		}
		seen := map[int]bool{}
		for _, p := range d.PCRs {
			if p < 0 || p > 23 || seen[p] {
				return nil, errors.New("disk encryption: each PCR is a distinct number from 0 to 23")
			}
			seen[p] = true
		}
	case "keep":
		if len(d.PCRs) != 0 {
			return nil, errors.New("disk encryption: PCRs are given only for TPM binding")
		}
	default:
		return nil, errors.New("disk encryption: unlock is tpm2 or keep")
	}
	if d.Require != "all" && d.Require != "root" && d.Require != "none" {
		return nil, errors.New("disk encryption: require is all, root or none")
	}
	if k, err := base64.StdEncoding.DecodeString(d.EscrowKey); err != nil || len(k) != 32 {
		return nil, errors.New("disk encryption: the escrow key must be a 32-byte X25519 public key")
	}
	if d.Rotation < 1 {
		return nil, errors.New("disk encryption: rotation must be positive")
	}
	if d.OfflineDays < 0 || d.OfflineDays > 365 {
		return nil, errors.New("disk encryption: offline days are from 0, off, to 365")
	}
	return d, nil
}
