// SPDX-License-Identifier: Apache-2.0

package appcfg

import (
	"encoding/json"
	"strings"
	"testing"
)

func render(t *testing.T, tpl string, ctx Context) string {
	t.Helper()
	p, err := Parse(tpl)
	if err != nil {
		t.Fatalf("parse %q: %v", tpl, err)
	}
	out, err := p.Render(ctx)
	if err != nil {
		t.Fatalf("render %q: %v", tpl, err)
	}
	return out
}

func TestTemplates(t *testing.T) {
	ctx := Context{
		Vars: map[string]json.RawMessage{
			"port":  json.RawMessage(`8443`),
			"peers": json.RawMessage(`[{"name":"a","address":"10.0.0.1"},{"name":"b","address":"10.0.0.2"}]`),
			"dns":   json.RawMessage(`["1.1.1.1","9.9.9.9"]`),
			"off":   json.RawMessage(`false`),
			"empty": json.RawMessage(`""`),
		},
		Facts:   map[string]string{"hostname": "web1"},
		Secrets: map[string]string{"token": "s3cr3t"},
	}
	cases := map[string]string{
		"Listen {{var.port}} on {{fact.hostname}}\n":                              "Listen 8443 on web1\n",
		"{{#var.peers}}\nserver {{name}} {{address}}\n{{/var.peers}}\nend\n":      "server a 10.0.0.1\nserver b 10.0.0.2\nend\n",
		"dns={{#var.dns}}{{.}} {{/var.dns}}":                                      "dns=1.1.1.1 9.9.9.9 ",
		"{{^var.off}}disabled{{/var.off}}{{#var.off}}enabled{{/var.off}}":         "disabled",
		"{{#var.empty}}x{{/var.empty}}{{^var.missing}}none{{/var.missing}}":       "none",
		"token={{secret.token}}{{! a comment }}\n":                                "token=s3cr3t\n",
		"  {{#var.peers}}\n  - {{name}} on {{fact.hostname}}\n  {{/var.peers}}\n": "  - a on web1\n  - b on web1\n",
	}
	for tpl, want := range cases {
		if got := render(t, tpl, ctx); got != want {
			t.Errorf("%q rendered %q, want %q", tpl, got, want)
		}
	}
	p, _ := Parse("{{var.port}} {{secret.token}} {{fact.hostname}} {{#var.peers}}{{name}}{{/var.peers}}")
	var refs []string
	for _, r := range p.Refs() {
		refs = append(refs, r.String())
	}
	if strings.Join(refs, ",") != "fact.hostname,secret.token,var.peers,var.port" {
		t.Errorf("refs %v", refs)
	}
	for _, bad := range []string{"{{name}}", "{{env.HOME}}", "{{fact.nonsense}}", "{{#var.a}}", "{{/var.a}}", "{{#var.a}}{{/var.b}}",
		"{{var.a", "{{{var.a}}}", "{{> partial}}", "{{=<% %>=}}", "{{#secret.x}}{{/secret.x}}", "{{&var.a}}", "a\x00b"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	p, _ = Parse("{{var.undefined}}")
	if _, err := p.Render(ctx); err == nil {
		t.Error("an undefined variable rendered")
	}
	p, _ = Parse("{{var.peers}}")
	if _, err := p.Render(ctx); err == nil {
		t.Error("a list rendered as a value")
	}
	for v, ok := range map[string]bool{`"x"`: true, `3`: true, `["a","b"]`: true, `[{"a":"b"}]`: true, `{"a":1}`: false, `["a\nb"]`: false,
		`[{"A":"x"}]`: false, `[[1]]`: false, `null`: false} {
		if err := CheckVariable(json.RawMessage(v)); (err == nil) != ok {
			t.Errorf("variable %s: %v", v, err)
		}
	}
}

type editCase struct {
	doc   string
	path  []string
	value string // "" removes
	want  string
	get   string
}

func runEdits(t *testing.T, format string, cases []editCase) {
	t.Helper()
	ed, err := EditorFor(format, " = ", ";")
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		var v json.RawMessage
		if c.value != "" {
			v = json.RawMessage(c.value)
		}
		out, err := ed.Set([]byte(c.doc), c.path, v)
		if err != nil {
			t.Errorf("%s case %d: %v", format, i, err)
			continue
		}
		if string(out) != c.want {
			t.Errorf("%s case %d:\n got %q\nwant %q", format, i, out, c.want)
		}
		if c.value != "" {
			cur, found, err := ed.Get(out, c.path)
			want, _ := Canon(format, v)
			if err != nil || !found || cur != want {
				t.Errorf("%s case %d: read back %q %v %v, want %q", format, i, cur, found, err, want)
			}
		} else if _, found, _ := ed.Get(out, c.path); found {
			t.Errorf("%s case %d: still there after removal", format, i)
		}
		if c.get != "" {
			if cur, _, _ := ed.Get([]byte(c.doc), c.path); cur != c.get {
				t.Errorf("%s case %d: read %q, want %q", format, i, cur, c.get)
			}
		}
	}
}

func TestINI(t *testing.T) {
	php := "[PHP]\n; Decides whether PHP may expose itself\nexpose_php = On\nmemory_limit = 128M\n\n[Date]\n;date.timezone =\n\n[Session]\nsession.name = PHPSESSID\n"
	runEdits(t, "ini", []editCase{
		{php, []string{"PHP", "expose_php"}, `"Off"`, strings.Replace(php, "expose_php = On", "expose_php = Off", 1), "On"},
		{php, []string{"Date", "date.timezone"}, `"UTC"`, strings.Replace(php, ";date.timezone =\n", ";date.timezone =\ndate.timezone = UTC\n", 1), ""},
		{php, []string{"Mail", "SMTP"}, `"localhost"`, php + "\n[Mail]\nSMTP = localhost\n", ""},
		{php, []string{"PHP", "memory_limit"}, "", strings.Replace(php, "memory_limit = 128M\n", "", 1), ""},
		{"a=1\n[s]\nb=2\n", []string{"c"}, `3`, "a=1\nc = 3\n[s]\nb=2\n", ""},
		{"", []string{"agent", "debug"}, `"2"`, "[agent]\nagent = \"2\"\n"[0:0] + "[agent]\ndebug = 2\n", ""},
		{"x = \"quoted value\"\n", []string{"x"}, `"\"quoted value\""`, "x = \"quoted value\"\n", "quoted value"},
	})
}

func TestJSON(t *testing.T) {
	doc := "{\n    \"policies\": {\n        \"DisableTelemetry\": false,\n        \"Homepage\": {\"URL\": \"https://a\"}\n    },\n    \"z\": 1\n}\n"
	runEdits(t, "json", []editCase{
		{doc, []string{"policies", "DisableTelemetry"}, `true`,
			"{\n    \"policies\": {\n        \"DisableTelemetry\": true,\n        \"Homepage\": {\n            \"URL\": \"https://a\"\n        }\n    },\n    \"z\": 1\n}\n", "false"},
		{doc, []string{"policies", "DNSOverHTTPS", "Enabled"}, `true`,
			"{\n    \"policies\": {\n        \"DisableTelemetry\": false,\n        \"Homepage\": {\n            \"URL\": \"https://a\"\n        },\n        \"DNSOverHTTPS\": {\n            \"Enabled\": true\n        }\n    },\n    \"z\": 1\n}\n", ""},
		{doc, []string{"z"}, "", "{\n    \"policies\": {\n        \"DisableTelemetry\": false,\n        \"Homepage\": {\n            \"URL\": \"https://a\"\n        }\n    }\n}\n", ""},
		{"", []string{"log-driver"}, `"journald"`, "{\n  \"log-driver\": \"journald\"\n}\n", ""},
		{`{"a":[1,2]}`, []string{"a", "1"}, `3`, "{\n  \"a\": [\n    1,\n    3\n  ]\n}\n", "2"},
		{`{"a":"<&>"}`, []string{"b"}, `{"y":1,"x":[true]}`, "{\n  \"a\": \"<&>\",\n  \"b\": {\n    \"y\": 1,\n    \"x\": [\n      true\n    ]\n  }\n}\n", ""},
	})
	if _, err := (jsonEditor{}).Set([]byte(`{"a":1}`), []string{"a", "b"}, json.RawMessage(`1`)); err == nil {
		t.Error("set a key inside a number")
	}
	if _, err := (jsonEditor{}).Set([]byte(`{"a":`), []string{"a"}, json.RawMessage(`1`)); err == nil {
		t.Error("edited a file that is not JSON")
	}
}

func TestYAML(t *testing.T) {
	doc := "# Settings\nserver:\n  port: 80 # the port\n  hosts:\n    - a\n    - b\n\nlogging:\n  level: info\n"
	runEdits(t, "yaml", []editCase{
		{doc, []string{"server", "port"}, `8080`, strings.Replace(doc, "port: 80 # the port", "port: 8080", 1), "80"},
		{doc, []string{"server", "tls", "enabled"}, `true`, strings.Replace(doc, "    - b\n", "    - b\n  tls:\n    enabled: true\n", 1), ""},
		{doc, []string{"server", "hosts"}, `["c"]`, strings.Replace(doc, "  hosts:\n    - a\n    - b\n", "  hosts: [\"c\"]\n", 1), ""},
		{doc, []string{"logging"}, "", "# Settings\nserver:\n  port: 80 # the port\n  hosts:\n    - a\n    - b\n\n", ""},
		{doc, []string{"metrics", "on"}, `"yes"`, doc + "metrics:\n  \"on\": \"yes\"\n", ""},
		{"a: 'it''s'\nb: \"x\"\n", []string{"a"}, `"it's"`, "a: \"it's\"\nb: \"x\"\n", `"it's"`},
		{"logging: none\n", []string{"logging", "level"}, `"debug"`, "logging:\n  level: \"debug\"\n", ""},
	})
	if _, err := (yamlEditor{}).Set([]byte("a: 1\n---\nb: 2\n"), []string{"a"}, json.RawMessage(`2`)); err == nil {
		t.Error("edited a file with two documents")
	}
	if _, err := (yamlEditor{}).Set([]byte("list:\n  - a: 1\n"), []string{"list", "a"}, json.RawMessage(`2`)); err == nil {
		t.Error("edited inside a list")
	}
}

func TestTOML(t *testing.T) {
	doc := "version = 2\n\n[plugins.\"io.containerd.grpc.v1.cri\"]\n  sandbox_image = \"registry.k8s.io/pause:3.8\" # pause\n  ports = [\n    1,\n    2, # two\n  ]\n\n[metrics]\naddress = \"\"\n"
	runEdits(t, "toml", []editCase{
		{doc, []string{"plugins", "io.containerd.grpc.v1.cri", "sandbox_image"}, `"registry.k8s.io/pause:3.10"`,
			strings.Replace(doc, "\"registry.k8s.io/pause:3.8\" # pause", "\"registry.k8s.io/pause:3.10\"", 1), `"registry.k8s.io/pause:3.8"`},
		{doc, []string{"plugins", "io.containerd.grpc.v1.cri", "ports"}, `[3]`,
			strings.Replace(doc, "  ports = [\n    1,\n    2, # two\n  ]\n", "  ports = [3]\n", 1), "[1,2]"},
		{doc, []string{"metrics", "grpc_histogram"}, `false`, strings.Replace(doc, "address = \"\"\n", "address = \"\"\ngrpc_histogram = false\n", 1), ""},
		{doc, []string{"debug", "level"}, `"info"`, doc + "\n[debug]\nlevel = \"info\"\n", ""},
		{doc, []string{"root"}, `"/var/lib/containerd"`, strings.Replace(doc, "version = 2\n", "version = 2\nroot = \"/var/lib/containerd\"\n", 1), ""},
		{doc, []string{"version"}, "", strings.Replace(doc, "version = 2\n", "", 1), ""},
		{"a = {x = 1, y.z = 'w'}\n", []string{"a"}, `{"x":2}`, "a = { x = 2 }\n", `{"x":1,"y":{"z":"w"}}`},
		{"s = \"\"\"\nline\\\n   two\"\"\"\nn = 1_000\nh = 0xff\n", []string{"n"}, `5`, "s = \"\"\"\nline\\\n   two\"\"\"\nn = 5\nh = 0xff\n", "1000"},
	})
	if cur, _, _ := (tomlEditor{}).Get([]byte("s = \"\"\"\nline\\\n   two\"\"\"\n"), []string{"s"}); cur != `"linetwo"` {
		t.Errorf("multi-line string read as %q", cur)
	}
	if _, err := (tomlEditor{}).Set([]byte("a = 1\n"), []string{"a", "b"}, json.RawMessage(`1`)); err == nil {
		t.Error("set a key inside a value")
	}
}

func TestXML(t *testing.T) {
	doc := "<!-- Wazuh -->\n<ossec_config>\n  <client>\n    <server>\n      <address>MANAGER_IP</address>\n      <port>1514</port>\n    </server>\n    <enrollment enabled=\"no\"/>\n  </client>\n</ossec_config>\n\n<ossec_config>\n  <localfile>x</localfile>\n</ossec_config>\n"
	runEdits(t, "xml", []editCase{
		{doc, []string{"ossec_config", "client", "server", "address"}, `"wazuh.example.org"`, strings.Replace(doc, "MANAGER_IP", "wazuh.example.org", 1), "MANAGER_IP"},
		{doc, []string{"ossec_config", "client", "enrollment", "@enabled"}, `"yes"`, strings.Replace(doc, `enabled="no"`, `enabled="yes"`, 1), "no"},
		{doc, []string{"ossec_config", "client", "enrollment", "agent_name"}, `"web&1"`,
			strings.Replace(doc, "<enrollment enabled=\"no\"/>", "<enrollment enabled=\"no\">\n      <agent_name>web&amp;1</agent_name>\n    </enrollment>", 1), ""},
		{doc, []string{"ossec_config", "client", "notify_time"}, `20`, strings.Replace(doc, "    <enrollment enabled=\"no\"/>\n", "    <enrollment enabled=\"no\"/>\n    <notify_time>20</notify_time>\n", 1), ""},
		{doc, []string{"ossec_config", "client", "server", "port"}, "", strings.Replace(doc, "      <port>1514</port>\n", "", 1), ""},
		{doc, []string{"ossec_config", "client", "server", "@x"}, `"1"`, strings.Replace(doc, "<server>", "<server x=\"1\">", 1), ""},
		{"", []string{"root", "a"}, `"1"`, "<root>\n  <a>1</a>\n</root>\n", ""},
	})
	if _, err := (xmlEditor{}).Set([]byte(doc), []string{"ossec_config", "client"}, json.RawMessage(`"x"`)); err == nil {
		t.Error("replaced an element holding elements")
	}
	if _, err := (xmlEditor{}).Set([]byte("<a><b></a>"), []string{"a"}, json.RawMessage(`"x"`)); err == nil {
		t.Error("edited XML that is not well formed")
	}
	if err := CheckPath("xml", []string{"@a"}); err == nil {
		t.Error("an attribute without an element was allowed")
	}
}
