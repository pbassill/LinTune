// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Token is the decoded form of an enrolment token.
type Token struct {
	ServerURL       string `json:"u"`
	RootFingerprint string `json:"f"`
	Secret          string `json:"s"`
}

// ParseToken decodes an enrolment token of the form "lt1.<base64url JSON>".
func ParseToken(s string) (*Token, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "lt1.") {
		return nil, errors.New("not a LinTune enrolment token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "lt1."))
	if err != nil {
		return nil, errors.New("enrolment token is damaged")
	}
	var t Token
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, errors.New("enrolment token is damaged")
	}
	u, err := url.Parse(t.ServerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("enrolment token names an invalid server")
	}
	if len(t.RootFingerprint) != 64 || t.Secret == "" {
		return nil, errors.New("enrolment token is incomplete")
	}
	return &t, nil
}

// apiError carries an error returned by the server.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("server returned %d: %s", e.Status, e.Message) }

// client speaks the agent API.
type client struct {
	base string
	http *http.Client
}

func newClient(base string, tlsCfg *tls.Config) *client {
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConns:          2,
		IdleConnTimeout:       90 * time.Second,
		Proxy:                 http.ProxyFromEnvironment,
	}
	return &client{base: strings.TrimRight(base, "/"), http: &http.Client{Transport: tr, Timeout: 60 * time.Second}}
}

// pinnedTLS returns a TLS configuration that trusts only the LinTune
// certificate authority and, when a key pair is given, presents the agent's
// client certificate.
func pinnedTLS(caPEM []byte, serverName string, cert *tls.Certificate) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no usable certificate authority")
	}
	cfg := &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS13}
	if cert != nil {
		c := *cert
		cfg.Certificates = []tls.Certificate{c}
	}
	return cfg, nil
}

// clientFromDisk builds a client from the enrolled agent's files.
func clientFromDisk(p Paths) (*client, *AgentConfig, error) {
	var cfg AgentConfig
	if err := readJSON(p.AgentConfig(), &cfg); err != nil {
		return nil, nil, fmt.Errorf("agent is not enrolled: %w", err)
	}
	caPEM, err := os.ReadFile(p.CAFile())
	if err != nil {
		return nil, nil, err
	}
	kp, err := tls.LoadX509KeyPair(p.CertFile(), p.KeyFile())
	if err != nil {
		return nil, nil, fmt.Errorf("load agent certificate: %w", err)
	}
	tlsCfg, err := pinnedTLS(caPEM, cfg.ServerName, &kp)
	if err != nil {
		return nil, nil, err
	}
	return newClient(cfg.ServerURL, tlsCfg), &cfg, nil
}

func (c *client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "lintune-agent/"+Version)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return &apiError{Status: resp.StatusCode, Message: e.Error}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response from %s: %w", path, err)
		}
	}
	return nil
}
