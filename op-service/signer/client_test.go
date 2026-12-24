package signer

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/stretchr/testify/require"

	optls "github.com/ethereum-optimism/optimism/op-service/tls"
)

type fakeHealth struct{}

func (fakeHealth) Status() string { return "ok" }

type fakeBlockSigner struct{}

func (fakeBlockSigner) SignBlockPayload(BlockPayloadArgs) hexutil.Bytes { return make([]byte, 65) }

func newFakeSigner(t *testing.T) *httptest.Server {
	handler := rpc.NewServer()
	t.Cleanup(handler.Stop)
	require.NoError(t, handler.RegisterName("health", fakeHealth{}))
	require.NoError(t, handler.RegisterName("opsigner", fakeBlockSigner{}))
	server := httptest.NewUnstartedServer(handler)
	t.Cleanup(server.Close)
	return server
}

// TestSignBlockPayloadOfLargeBlock asserts that the size of a block does not count towards the size of
// the request, which the signer's RPC server limits to 5 MiB.
func TestSignBlockPayloadOfLargeBlock(t *testing.T) {
	server := newFakeSigner(t)
	server.Start()
	client, err := NewSignerClient(log.Root(), server.URL, nil, optls.CLIConfig{})
	require.NoError(t, err)

	block := make([]byte, 4_000_000)
	_, err = client.SignBlockPayload(context.Background(), NewBlockPayloadArgs([32]byte{}, big.NewInt(1), block, nil))
	require.NoError(t, err)
}

// TestNewSignerClientReportsUnusableTLSFiles asserts that a client without a usable client certificate or
// CA fails with an error that says so.
func TestNewSignerClientReportsUnusableTLSFiles(t *testing.T) {
	server := newFakeSigner(t)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()

	dir := t.TempDir()
	config := optls.CLIConfig{
		Enabled:   true,
		TLSCaCert: filepath.Join(dir, "ca.crt"),
		TLSCert:   filepath.Join(dir, "tls.crt"),
		TLSKey:    filepath.Join(dir, "tls.key"),
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	t.Run("no client certificate", func(t *testing.T) {
		require.NoError(t, os.WriteFile(config.TLSCaCert, ca, 0o600))
		_, err := NewSignerClient(log.Root(), server.URL, nil, config)
		require.ErrorContains(t, err, "no certificate loaded from "+config.TLSCert)
	})

	t.Run("no certificate in the CA file", func(t *testing.T) {
		require.NoError(t, os.WriteFile(config.TLSCaCert, []byte("not a certificate"), 0o600))
		_, err := NewSignerClient(log.Root(), server.URL, nil, config)
		require.ErrorContains(t, err, "no certificate in tls.ca")
	})
}
