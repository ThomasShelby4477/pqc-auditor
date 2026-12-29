// Package network inventories crypto offered by explicitly selected endpoints.
package network

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const defaultTimeout = 5 * time.Second

type Prober struct {
	resolver *normalize.Resolver
	roots    *x509.CertPool
}

var _ contracts.NetworkProber = (*Prober)(nil)

// New uses only caller-supplied trust anchors for offline chain verification.
func New(resolver *normalize.Resolver, roots ...*x509.Certificate) *Prober {
	pool := x509.NewCertPool()
	for _, root := range roots {
		if root != nil {
			pool.AddCert(root)
		}
	}
	return &Prober{resolver: resolver, roots: pool}
}

func (*Prober) Name() string { return "network" }

// ProbeError reports which stage of an explicit probe failed.
type ProbeError struct {
	Target string
	Stage  string
	Cause  error
}

func (e *ProbeError) Error() string { return fmt.Sprintf("%s at %s: %v", e.Stage, e.Target, e.Cause) }
func (e *ProbeError) Unwrap() error { return e.Cause }

func (p *Prober) Probe(ctx context.Context, target contracts.NetworkProbeTarget) ([]contracts.CryptoObservation, error) {
	failure := func(stage string, err error) error {
		return &ProbeError{Target: target.Address, Stage: stage, Cause: err}
	}
	if p.resolver == nil {
		return nil, failure("configuration", errors.New("registry resolver is required"))
	}
	if target.Protocol != "tls" && target.Protocol != "ssh" {
		return nil, failure("configuration", errors.New("protocol must be tls or ssh"))
	}
	host, port, err := net.SplitHostPort(target.Address)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 {
		return nil, failure("configuration", errors.New("target must specify a host and port from 1 to 65535"))
	}
	if target.Timeout < 0 {
		return nil, failure("configuration", errors.New("timeout cannot be negative"))
	}
	timeout := target.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target.Address)
	if err != nil {
		return nil, failure("connect", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, failure("connect", err)
	}

	var observations []contracts.CryptoObservation
	if target.Protocol == "tls" {
		serverName := target.ServerName
		if serverName == "" {
			serverName = host
		}
		observations, err = p.probeTLS(ctx, conn, target.Address, serverName)
	} else {
		observations, err = p.probeSSH(conn, target.Address)
	}
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			err = contextErr
		}
		return nil, failure(target.Protocol, err)
	}
	return observations, nil
}
