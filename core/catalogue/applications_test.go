// SPDX-License-Identifier: Apache-2.0

package catalogue

import "testing"

func TestApplicationDefinitions(t *testing.T) {
	if len(Apps()) < 10 {
		t.Fatalf("only %d definitions", len(Apps()))
	}
	for _, a := range Apps() {
		for _, tg := range a.Targets {
			// Files LinTune places in a directory carry its name, so that it
			// never takes over a file the distribution or an administrator put
			// there.
			if tg.Dir != "" && (tg.NameAllowed("security.conf") || !tg.NameAllowed(sampleName(tg))) {
				t.Errorf("%s/%s: names must be LinTune's own (%s)", a.ID, tg.ID, tg.Names)
			}
			if tg.Secrets && tg.FileMode()&0o004 != 0 {
				t.Errorf("%s/%s: secrets in a file everyone can read", a.ID, tg.ID)
			}
		}
	}
	if _, ok := LookupApp("apache2"); !ok {
		t.Error("apache2 missing")
	}
}

func sampleName(t *Target) string {
	for _, n := range []string{"lintune-x.conf", "lintune-x.json", "99-lintune-x.ini", "zz-lintune-x.cnf"} {
		if t.NameAllowed(n) {
			return n
		}
	}
	return "none"
}
