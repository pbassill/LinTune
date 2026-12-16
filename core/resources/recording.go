// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// KindSessionRecording sends what is done through sudo on a system to
// LinTune's recorder as it happens, where root on the system cannot alter
// it. There is one such resource, "sudo".
const KindSessionRecording = "session_recording"

func init() { Order[KindSessionRecording] = 16 }

// SessionRecording says where the recorder is and what it records: the
// output of every command run through sudo, and the keystrokes too if Input
// is set. Strict refuses privilege while the recorder cannot be reached;
// otherwise sudo runs the command unrecorded.
type SessionRecording struct {
	Server string `json:"server"`
	Input  bool   `json:"input"`
	Strict bool   `json:"strict"`
}

var recorderRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*:[0-9]{1,5}$`)

// CheckRecorder checks the recorder's address: a host name and a port.
func CheckRecorder(s string) error {
	if len(s) > 260 || !recorderRE.MatchString(s) {
		return errors.New("session recording: the recorder is a host name and a port, such as lintune.example.org:8447")
	}
	port, _ := strconv.Atoi(s[strings.LastIndex(s, ":")+1:])
	if port < 1 || port > 65535 {
		return errors.New("session recording: the recorder's port is from 1 to 65535")
	}
	return nil
}

func validateSessionRecording(id string, spec json.RawMessage) (any, error) {
	if id != "sudo" {
		return nil, errors.New("session recording: the resource is called sudo")
	}
	var r SessionRecording
	if err := decode(spec, &r); err != nil {
		return nil, err
	}
	if err := CheckRecorder(r.Server); err != nil {
		return nil, err
	}
	return r, nil
}
