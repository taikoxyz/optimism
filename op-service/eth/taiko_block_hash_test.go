package eth

import (
	"bytes"
	"compress/zlib"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
)

// mainnetPreconfResponse is the response that a node builds for Taiko Mainnet block 15880535.
func mainnetPreconfResponse(t *testing.T) *ExecutionPayloadEnvelope {
	fixture, err := os.ReadFile("testdata/taiko_mainnet_preconf_response.hex")
	require.NoError(t, err)
	data := common.Hex2Bytes(strings.TrimSpace(string(fixture)))
	envelope := new(ExecutionPayloadEnvelope)
	require.NoError(t, envelope.UnmarshalSSZ(uint32(len(data)), bytes.NewReader(data)))
	return envelope
}

func compress(t *testing.T, txList []byte) Data {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, err := w.Write(txList)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return b.Bytes()
}

func TestMatchesBlockHash(t *testing.T) {
	require.True(t, mainnetPreconfResponse(t).MatchesBlockHash())

	txs, ok := decodeTxList(mainnetPreconfResponse(t).ExecutionPayload.Transactions[0])
	require.True(t, ok)
	require.Len(t, txs, 2)
	encode := func(txs ...Data) []byte {
		txList, err := rlp.EncodeToBytes(txs)
		require.NoError(t, err)
		return txList
	}

	for name, alter := range map[string]func(*ExecutionPayloadEnvelope){
		"block hash":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.BlockHash[0]++ },
		"parent hash":    func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.ParentHash[0]++ },
		"fee recipient":  func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.FeeRecipient[0]++ },
		"state root":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.StateRoot = Bytes32{} },
		"receipts root":  func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.ReceiptsRoot = Bytes32{} },
		"logs bloom":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.LogsBloom[0]++ },
		"randomness":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.PrevRandao[0]++ },
		"block number":   func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.BlockNumber++ },
		"gas limit":      func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.GasLimit++ },
		"gas used":       func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.GasUsed++ },
		"timestamp":      func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.Timestamp++ },
		"extra data":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.ExtraData[0]++ },
		"base fee":       func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.BaseFeePerGas[0]++ },
		"difficulty":     func(e *ExecutionPayloadEnvelope) { e.HeaderDifficulty = big.NewInt(1) },
		"no difficulty":  func(e *ExecutionPayloadEnvelope) { e.HeaderDifficulty = nil },
		"no list":        func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.Transactions = nil },
		"two lists":      func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.Transactions = []Data{txs[0], txs[1]} },
		"not compressed": func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.Transactions[0] = encode(txs...) },
		"not a list":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.Transactions[0] = compress(t, []byte{1}) },
		"dropped tx":     func(e *ExecutionPayloadEnvelope) { e.ExecutionPayload.Transactions[0] = compress(t, encode(txs[0])) },
		"bytes after list": func(e *ExecutionPayloadEnvelope) {
			e.ExecutionPayload.Transactions[0] = compress(t, append(encode(txs...), 0))
		},
	} {
		t.Run(name, func(t *testing.T) {
			envelope := mainnetPreconfResponse(t)
			alter(envelope)
			require.False(t, envelope.MatchesBlockHash())
		})
	}
}

// The hash check rejects each list that the driver rejects, also one with the right transactions.
func TestDecodeTxListRejectsListsThatTheDriverCannotDecode(t *testing.T) {
	legacyTx, err := types.NewTx(&types.LegacyTx{V: common.Big1, R: common.Big1, S: common.Big1}).MarshalBinary()
	require.NoError(t, err)

	valid, err := rlp.EncodeToBytes([]rlp.RawValue{legacyTx})
	require.NoError(t, err)
	txs, ok := decodeTxList(compress(t, valid))
	require.True(t, ok)
	require.Equal(t, rawTransactions{legacyTx}, txs)

	inByteString, err := rlp.EncodeToBytes([]Data{legacyTx})
	require.NoError(t, err)
	_, ok = decodeTxList(compress(t, inByteString))
	require.False(t, ok)

	_, ok = decodeTxList(append(compress(t, valid), make([]byte, maxCompressedTxListBytes)...))
	require.False(t, ok)
}

func TestDecodeTxListLimits(t *testing.T) {
	list := func(items int) []byte {
		txs := make([]Data, items)
		for i := range txs {
			txs[i] = Data{types.DynamicFeeTxType, 0}
		}
		txList, err := rlp.EncodeToBytes(txs)
		require.NoError(t, err)
		return txList
	}
	txs, ok := decodeTxList(compress(t, list(maxBlockTransactions)))
	require.True(t, ok)
	require.Len(t, txs, maxBlockTransactions)

	_, ok = decodeTxList(compress(t, list(maxBlockTransactions+1)))
	require.False(t, ok)

	oversized, err := rlp.EncodeToBytes([]Data{make([]byte, maxTxListBytes)})
	require.NoError(t, err)
	_, ok = decodeTxList(compress(t, oversized))
	require.False(t, ok)
}
