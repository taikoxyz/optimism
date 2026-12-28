package eth

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"io"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/holiman/uint256"
)

const (
	// maxCompressedTxListBytes is the maximum compressed size that the driver accepts for the
	// transactions list in a preconfirmation block.
	maxCompressedTxListBytes = MaxBlobDataSize * MaxBlobsPerBlobTx
	// maxTxListBytes is the maximum decompressed size of the transactions list in a preconfirmation block.
	maxTxListBytes = 8 * 1024 * 1024
	// maxBlockTransactions is the most transactions that fit in a Taiko block, at 21,000 gas each:
	// the maximum block gas limit plus the anchor transaction gas limit.
	maxBlockTransactions = (45_000_000 + 1_000_000) / 21_000
)

// emptyRequestsHash is the requests hash of a block without requests, as in the final EIP-7685.
// types.EmptyRequestsHash of the op-geth version in go.mod still has the value of an earlier draft.
var emptyRequestsHash = common.Hash(sha256.Sum256(nil))

// MatchesBlockHash reports whether the fields of a Taiko Unzen preconfirmation envelope hash to its
// block hash. It is also false for an envelope without the execution roots, or with a transaction
// that the block dropped, so false does not prove that the envelope was altered.
func (envelope *ExecutionPayloadEnvelope) MatchesBlockHash() bool {
	payload := envelope.ExecutionPayload
	if len(payload.Transactions) != 1 {
		return false
	}
	txs, ok := decodeTxList(payload.Transactions[0])
	if !ok {
		return false
	}

	difficulty := envelope.HeaderDifficulty
	if difficulty == nil {
		difficulty = common.Big0
	}
	header := types.Header{
		ParentHash:       payload.ParentHash,
		UncleHash:        types.EmptyUncleHash,
		Coinbase:         payload.FeeRecipient,
		Root:             common.Hash(payload.StateRoot),
		TxHash:           types.DeriveSha(txs, trie.NewStackTrie(nil)),
		ReceiptHash:      common.Hash(payload.ReceiptsRoot),
		Bloom:            types.Bloom(payload.LogsBloom),
		Difficulty:       difficulty,
		Number:           new(big.Int).SetUint64(uint64(payload.BlockNumber)),
		GasLimit:         uint64(payload.GasLimit),
		GasUsed:          uint64(payload.GasUsed),
		Time:             uint64(payload.Timestamp),
		Extra:            payload.ExtraData,
		MixDigest:        common.Hash(payload.PrevRandao),
		BaseFee:          (*uint256.Int)(&payload.BaseFeePerGas).ToBig(),
		WithdrawalsHash:  &types.EmptyWithdrawalsHash,
		BlobGasUsed:      new(uint64),
		ExcessBlobGas:    new(uint64),
		ParentBeaconRoot: new(common.Hash),
		RequestsHash:     &emptyRequestsHash,
	}
	return header.Hash() == payload.BlockHash
}

// decodeTxList returns the binary encodings of the transactions in a zlib-compressed RLP list, or
// false if no block can hold the list.
func decodeTxList(compressed []byte) (rawTransactions, bool) {
	if len(compressed) > maxCompressedTxListBytes {
		return nil, false
	}
	r, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, false
	}
	defer r.Close()

	txList, err := io.ReadAll(io.LimitReader(r, maxTxListBytes+1))
	if err != nil || len(txList) > maxTxListBytes {
		return nil, false
	}
	items, rest, err := rlp.SplitList(txList)
	if err != nil || len(rest) != 0 {
		return nil, false
	}

	var txs rawTransactions
	for len(items) != 0 {
		if len(txs) == maxBlockTransactions {
			return nil, false
		}
		kind, tx, rest, err := rlp.Split(items)
		if err != nil {
			return nil, false
		}
		if kind == rlp.List {
			// The binary encoding of a legacy transaction includes the list header.
			tx = items[:len(items)-len(rest)]
		} else if len(tx) == 0 || tx[0] > 0x7f {
			// A byte string holds a typed transaction, which starts with a type up to 0x7f.
			return nil, false
		}
		txs = append(txs, tx)
		items = rest
	}
	return txs, true
}
