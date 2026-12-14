// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/json"
	"testing"
)

func TestPrinters(t *testing.T) {
	good := `{"queues":[{"name":"Finance-M404","description":"Finance, second floor","location":"Duxford","uri":"ipps://printer-2.acme.example/ipp/print","driver":"everywhere"},
	  {"name":"Plotter","uri":"socket://10.0.4.20:9100","driver":"drv:///hpcups.drv/hp-designjet_t230.ppd"}],"default":"Finance-M404"}`
	if _, err := Validate(KindPrinters, "cups", json.RawMessage(good)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{
		`{"queues":[{"name":"a b","uri":"ipp://p/ipp/print","driver":"everywhere"}]}`,
		`{"queues":[{"name":"a","uri":"http://p/ipp/print","driver":"everywhere"}]}`,
		`{"queues":[{"name":"a","uri":"socket://p:9100","driver":"everywhere"}]}`,
		`{"queues":[{"name":"a","uri":"ipp://p/ipp/print","driver":"../../etc/shadow"}]}`,
		`{"queues":[{"name":"a","uri":"ipp://p/ipp/print","driver":"everywhere","description":"line\nbreak"}]}`,
		`{"queues":[{"name":"a","uri":"ipp://p/../x","driver":"everywhere"}]}`,
		`{"queues":[{"name":"a","uri":"ipp://p/","driver":"everywhere"},{"name":"A","uri":"ipp://q/","driver":"everywhere"}]}`,
		`{"queues":[{"name":"a","uri":"ipp://p/","driver":"everywhere"}],"default":"b"}`,
		`{"queues":[],"shared":true}`,
	} {
		if _, err := Validate(KindPrinters, "cups", json.RawMessage(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
	if _, err := Validate(KindPrinters, "other", json.RawMessage(`{"queues":[]}`)); err == nil {
		t.Error("accepted another id")
	}
}
