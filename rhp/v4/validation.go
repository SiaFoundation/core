package rhp

import (
	"fmt"
	"math"
	"math/bits"
	"time"

	"go.sia.tech/core/types"
)

var (
	maxStoragePrice    = types.NewCurrency64(1 << 60)        // per byte per block
	maxBandwidthPrice  = types.NewCurrency64(math.MaxUint64) // per byte
	maxFreeSectorPrice = maxBandwidthPrice.Mul64(SectorSize)
	maxContractPrice   = types.NewCurrency(0, 1<<36) // about 1.3 million SC
)

// Whether storing bytes for blocks could overflow storage or collateral costs
// at the price caps.
func exceedsMaxByteBlocks(bytes, blocks uint64) bool {
	hi, lo := bits.Mul64(bytes, blocks)
	return hi > 4 || (hi == 4 && lo != 0) // more than 2^66
}

func rpcBadRequestError(format string, args ...any) error {
	return NewRPCError(ErrorCodeBadRequest, fmt.Sprintf(format, args...))
}

// Validate checks the host prices for validity. It returns an error if the
// prices have expired, the signature is invalid, or a price is high enough to
// overflow cost calculations.
func (hp *HostPrices) Validate(pk types.PublicKey) error {
	if time.Until(hp.ValidUntil) <= 0 {
		return ErrPricesExpired
	}
	if !pk.VerifyHash(hp.SigHash(), hp.Signature) {
		return ErrInvalidSignature
	}
	switch {
	case hp.ContractPrice.Cmp(maxContractPrice) > 0:
		return fmt.Errorf("%w: contract price %v exceeds %v", ErrPricesTooHigh, hp.ContractPrice, maxContractPrice)
	case hp.Collateral.Cmp(maxStoragePrice) > 0:
		return fmt.Errorf("%w: collateral %v exceeds %v", ErrPricesTooHigh, hp.Collateral, maxStoragePrice)
	case hp.StoragePrice.Cmp(maxStoragePrice) > 0:
		return fmt.Errorf("%w: storage price %v exceeds %v", ErrPricesTooHigh, hp.StoragePrice, maxStoragePrice)
	case hp.IngressPrice.Cmp(maxBandwidthPrice) > 0:
		return fmt.Errorf("%w: ingress price %v exceeds %v", ErrPricesTooHigh, hp.IngressPrice, maxBandwidthPrice)
	case hp.EgressPrice.Cmp(maxBandwidthPrice) > 0:
		return fmt.Errorf("%w: egress price %v exceeds %v", ErrPricesTooHigh, hp.EgressPrice, maxBandwidthPrice)
	case hp.FreeSectorPrice.Cmp(maxFreeSectorPrice) > 0:
		return fmt.Errorf("%w: free sector price %v exceeds %v", ErrPricesTooHigh, hp.FreeSectorPrice, maxFreeSectorPrice)
	}
	return nil
}

// Validate verifies the account token is valid for use. It returns an error if
// the token has expired or the signature is invalid.
func (at AccountToken) Validate(hostKey types.PublicKey) error {
	switch {
	case at.HostKey != hostKey:
		return ErrHostKeyMismatch
	case time.Now().After(at.ValidUntil):
		return ErrTokenExpired
	case !types.PublicKey(at.Account).VerifyHash(at.SigHash(), at.Signature):
		return ErrInvalidSignature
	}
	return nil
}

// Validate validates a read sector request.
func (req *RPCReadSectorRequest) Validate(hostKey types.PublicKey) error {
	if err := req.Prices.Validate(hostKey); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	} else if err := req.Token.Validate(hostKey); err != nil {
		return fmt.Errorf("token is invalid: %w", err)
	}
	switch {
	case req.Length == 0:
		return rpcBadRequestError("length must be greater than 0")
	case req.Offset > SectorSize || req.Length > (SectorSize-req.Offset):
		return rpcBadRequestError("read request exceeds sector bounds")
	case (req.Offset+req.Length)%LeafSize != 0:
		return rpcBadRequestError("read request must be segment aligned")
	}
	return nil
}

// Validate validates a write sector request.
func (req *RPCWriteSectorRequest) Validate(hostKey types.PublicKey) error {
	if err := req.Prices.Validate(hostKey); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	} else if err := req.Token.Validate(hostKey); err != nil {
		return fmt.Errorf("token is invalid: %w", err)
	}
	switch {
	case req.DataLength == 0:
		return rpcBadRequestError("sector must not be empty")
	case req.DataLength%LeafSize != 0:
		return rpcBadRequestError("sector must be segment aligned")
	case req.DataLength > SectorSize:
		return rpcBadRequestError("sector exceeds sector bounds")
	}
	return nil
}

// Validate validates a modify sectors request. Signatures are not validated.
func (req *RPCFreeSectorsRequest) Validate(pk types.PublicKey, fc types.V2FileContract) error {
	if err := req.Prices.Validate(pk); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	} else if uint64(len(req.Indices)) > MaxSectorBatchSize {
		return rpcBadRequestError("removing too many sectors at once: %d > %d", len(req.Indices), MaxSectorBatchSize)
	}
	seen := make(map[uint64]bool)
	sectors := fc.Filesize / SectorSize
	for _, index := range req.Indices {
		if index >= sectors {
			return rpcBadRequestError("sector index %d exceeds contract sectors %d", index, sectors)
		} else if seen[index] {
			return rpcBadRequestError("duplicate sector index %d", index)
		}
		seen[index] = true
	}
	return nil
}

// Validate validates a sector roots request. Signatures are not validated.
func (req *RPCSectorRootsRequest) Validate(pk types.PublicKey, fc types.V2FileContract) error {
	if err := req.Prices.Validate(pk); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	}

	contractSectors := fc.Filesize / SectorSize
	switch {
	case req.Length == 0:
		return rpcBadRequestError("length must be greater than 0")
	case req.Offset > contractSectors || req.Length > (contractSectors-req.Offset):
		return rpcBadRequestError("read request range exceeds contract sectors: %d+%d > %d", req.Offset, req.Length, contractSectors)
	case req.Length > MaxSectorBatchSize:
		return rpcBadRequestError("read request range exceeds maximum sectors: %d > %d", req.Length, MaxSectorBatchSize)
	}
	return nil
}

// Validate validates a form contract request. Prices are not validated
func (req *RPCFormContractRequest) Validate(pk types.PublicKey, tip types.ChainIndex, maxCollateral types.Currency, maxDuration uint64) error {
	if err := req.Prices.Validate(pk); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	}

	minProofHeight := minProofHeight(tip, req.Prices)
	// validate the request fields
	switch {
	case req.MinerFee.IsZero():
		return rpcBadRequestError("miner fee must be greater than 0")
	case req.Basis == (types.ChainIndex{}):
		return rpcBadRequestError("basis must be set")
	case len(req.RenterInputs) == 0:
		return rpcBadRequestError("renter inputs must not be empty")
	case req.Contract.ProofHeight < minProofHeight:
		return rpcBadRequestError("proof height must be greater than %v", minProofHeight)
	case req.Contract.ProofHeight > math.MaxUint64-ProofWindow:
		return rpcBadRequestError("proof height %v exceeds maximum", req.Contract.ProofHeight)
	case req.Contract.ProofHeight+ProofWindow-req.Prices.TipHeight > maxDuration:
		return rpcBadRequestError("contract duration %v exceeds max duration %v", req.Contract.ProofHeight+ProofWindow-req.Prices.TipHeight, maxDuration)
	}

	// validate the contract fields
	hp := req.Prices
	switch {
	case req.Contract.Allowance.IsZero():
		return rpcBadRequestError("allowance must be greater than zero")
	case req.Contract.Collateral.Cmp(maxCollateral) > 0:
		return rpcBadRequestError("collateral %v exceeds max collateral %v", req.Contract.Collateral, maxCollateral)
	}

	// calculate the minimum allowance required for the contract based on the
	// host's locked collateral
	minRenterAllowance := MinRenterAllowance(hp, req.Contract.Collateral)
	if req.Contract.Allowance.Cmp(minRenterAllowance) < 0 {
		return rpcBadRequestError("allowance %v is less than minimum allowance %v", req.Contract.Allowance, minRenterAllowance)
	}
	return nil
}

// Validate validates a renew contract request. Prices are not validated
func (req *RPCRenewContractRequest) Validate(pk types.PublicKey, tip types.ChainIndex, existing types.V2FileContract, maxCollateral types.Currency, maxDuration uint64) error {
	if err := req.Prices.Validate(pk); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	}

	// calculate the minimum proof height for the renewal.
	minProofHeight := minProofHeight(tip, req.Prices)
	// validate the request fields
	switch {
	case req.MinerFee.IsZero():
		return rpcBadRequestError("miner fee must be greater than 0")
	case req.Basis == (types.ChainIndex{}):
		return rpcBadRequestError("basis must be set")
	case req.Renewal.ProofHeight <= existing.ProofHeight:
		return rpcBadRequestError("renewal proof height must be greater than existing proof height %v", existing.ProofHeight)
	case req.Renewal.ProofHeight < minProofHeight:
		return rpcBadRequestError("renewal proof height must be at least %v", minProofHeight)
	case req.Renewal.ProofHeight > math.MaxUint64-ProofWindow:
		return rpcBadRequestError("proof height %v exceeds maximum", req.Renewal.ProofHeight)
	case req.Renewal.ProofHeight+ProofWindow-req.Prices.TipHeight > maxDuration:
		return rpcBadRequestError("renewal duration %v exceeds max duration %v", req.Renewal.ProofHeight+ProofWindow-req.Prices.TipHeight, maxDuration)
	}

	// validate the contract fields
	hp := req.Prices
	duration := req.Renewal.ProofHeight + ProofWindow - hp.TipHeight
	switch {
	case req.Renewal.Allowance.IsZero():
		return rpcBadRequestError("allowance must be greater than zero")
	case req.Renewal.Collateral.Cmp(maxCollateral) > 0:
		return rpcBadRequestError("collateral %v exceeds max collateral %v", req.Renewal.Collateral, maxCollateral)
	case exceedsMaxByteBlocks(existing.Filesize, duration):
		return rpcBadRequestError("contract size %d for %d blocks exceeds maximum", existing.Filesize, duration)
	}

	// collateral is risked for the entire contract duration
	riskedCollateral := req.Prices.Collateral.Mul64(existing.Filesize).Mul64(duration)
	// renewals add collateral on top of the required risked collateral
	totalCollateral, overflow := req.Renewal.Collateral.AddWithOverflow(riskedCollateral)
	if overflow || totalCollateral.Cmp(maxCollateral) > 0 {
		return rpcBadRequestError("required collateral %v exceeds max collateral %v", totalCollateral, maxCollateral)
	}

	// calculate the minimum allowance required for the contract based on the
	// host's locked collateral and the contract duration
	minRenterAllowance := MinRenterAllowance(hp, req.Renewal.Collateral)
	if req.Renewal.Allowance.Cmp(minRenterAllowance) < 0 {
		return rpcBadRequestError("allowance %v is less than minimum allowance %v", req.Renewal.Allowance, minRenterAllowance)
	}
	return nil
}

// Validate validates a refresh contract request against the existing contract.
func (req *RPCRefreshContractRequest) Validate(pk types.PublicKey, tip types.ChainIndex, existing types.V2FileContract, maxCollateral types.Currency, partial bool) error {
	if err := req.Prices.Validate(pk); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	}

	// validate the request fields
	minProofHeight := minProofHeight(tip, req.Prices)
	switch {
	case req.MinerFee.IsZero():
		return rpcBadRequestError("miner fee must be greater than 0")
	case req.Basis == (types.ChainIndex{}):
		return rpcBadRequestError("basis must be set")
	case existing.ProofHeight <= minProofHeight:
		return rpcBadRequestError("contract too close to proof window %v", existing.ProofHeight)
	}

	// validate the contract fields
	hp := req.Prices
	if req.Refresh.Allowance.IsZero() {
		return rpcBadRequestError("allowance must be greater than zero")
	}

	var totalHostCollateral types.Currency
	var overflow bool
	if partial {
		totalHostCollateral, overflow = existing.RiskedCollateral().AddWithOverflow(req.Refresh.Collateral)
	} else {
		totalHostCollateral, overflow = existing.TotalCollateral.AddWithOverflow(req.Refresh.Collateral)
	}
	if overflow || totalHostCollateral.Cmp(maxCollateral) > 0 {
		return rpcBadRequestError("required collateral %v exceeds max collateral %v", totalHostCollateral, maxCollateral)
	}

	// calculate the minimum allowance required for the contract based on the
	// host's locked collateral
	minRenterAllowance := MinRenterAllowance(hp, req.Refresh.Collateral)
	if req.Refresh.Allowance.Cmp(minRenterAllowance) < 0 {
		return rpcBadRequestError("renter allowance %v is less than minimum allowance %v", req.Refresh.Allowance, minRenterAllowance)
	}
	return nil
}

// Validate checks that the request is valid
func (req *RPCVerifySectorRequest) Validate(hostKey types.PublicKey) error {
	if err := req.Prices.Validate(hostKey); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	} else if err := req.Token.Validate(hostKey); err != nil {
		return fmt.Errorf("token is invalid: %w", err)
	} else if req.LeafIndex >= LeavesPerSector {
		return rpcBadRequestError("leaf index must be less than %d", LeavesPerSector)
	}
	return nil
}

// Validate checks that the request is valid
func (req *RPCAppendSectorsRequest) Validate(pk types.PublicKey) error {
	if err := req.Prices.Validate(pk); err != nil {
		return fmt.Errorf("prices are invalid: %w", err)
	} else if len(req.Sectors) == 0 {
		return rpcBadRequestError("no sectors to append")
	} else if uint64(len(req.Sectors)) > MaxSectorBatchSize {
		return rpcBadRequestError("too many sectors to append: %d > %d", len(req.Sectors), MaxSectorBatchSize)
	}
	return nil
}

// Validate checks that the request is valid
func (req *RPCFundAccountsRequest) Validate() error {
	switch {
	case req.ContractID == (types.FileContractID{}):
		return rpcBadRequestError("contract ID must be set")
	case req.RenterSignature == (types.Signature{}):
		return rpcBadRequestError("renter signature must be set")
	case len(req.Deposits) == 0:
		return rpcBadRequestError("no deposits to fund")
	case len(req.Deposits) > MaxAccountBatchSize:
		return rpcBadRequestError("too many deposits to fund: %d > %d", len(req.Deposits), MaxAccountBatchSize)
	}
	for i, deposit := range req.Deposits {
		switch {
		case deposit.Account == (Account{}):
			return rpcBadRequestError("deposit %d has no account", i)
		case deposit.Amount.IsZero():
			return rpcBadRequestError("deposit %d has no amount", i)
		}
	}
	return nil
}

// Validate checks that the request is valid
func (req *RPCReplenishAccountsRequest) Validate() error {
	switch {
	case req.ContractID == (types.FileContractID{}):
		return rpcBadRequestError("contract ID must be set")
	case req.ChallengeSignature == (types.Signature{}):
		return rpcBadRequestError("challenge signature must be set")
	case len(req.Accounts) == 0:
		return rpcBadRequestError("no accounts to replenish")
	case len(req.Accounts) > MaxAccountBatchSize:
		return rpcBadRequestError("too many accounts to replenish: %d > %d", len(req.Accounts), MaxAccountBatchSize)
	case req.Target.IsZero():
		return rpcBadRequestError("target must be greater than zero")
	}
	for i, account := range req.Accounts {
		if account == (Account{}) {
			return rpcBadRequestError("account %d is empty", i)
		}
	}
	return nil
}

// Validate checks that the request is structurally valid. It does not verify
// signatures; callers must check ValidSignature on each entry separately.
func (req *RPCAttachPoolsRequest) Validate() error {
	if len(req.Attachments) == 0 {
		return rpcBadRequestError("no attachments")
	} else if uint64(len(req.Attachments)) > MaxAccountBatchSize {
		return rpcBadRequestError("too many attachments: %d > %d", len(req.Attachments), MaxAccountBatchSize)
	}
	now := time.Now()
	for i, a := range req.Attachments {
		switch {
		case a.Account == (Account{}):
			return rpcBadRequestError("attachment %d: account must be set", i)
		case a.Pool == (Account{}):
			return rpcBadRequestError("attachment %d: pool must be set", i)
		case a.Account == a.Pool:
			return rpcBadRequestError("attachment %d: account and pool must differ", i)
		case now.After(a.ValidUntil):
			return ErrPoolExpired
		case a.Signature == (types.Signature{}):
			return rpcBadRequestError("attachment %d: signature must be set", i)
		}
	}
	return nil
}

// Validate checks that the request is structurally valid. It does not verify
// signatures; callers must check ValidSignature on each entry separately.
func (req *RPCDetachPoolsRequest) Validate() error {
	if len(req.Detachments) == 0 {
		return rpcBadRequestError("no detachments")
	} else if uint64(len(req.Detachments)) > MaxAccountBatchSize {
		return rpcBadRequestError("too many detachments: %d > %d", len(req.Detachments), MaxAccountBatchSize)
	}
	now := time.Now()
	for i, d := range req.Detachments {
		switch {
		case d.Account == (Account{}):
			return rpcBadRequestError("detachment %d: account must be set", i)
		case d.Pool == (Account{}):
			return rpcBadRequestError("detachment %d: pool must be set", i)
		case d.Account == d.Pool:
			return rpcBadRequestError("detachment %d: account and pool must differ", i)
		case now.After(d.ValidUntil):
			return ErrPoolExpired
		case d.Signature == (types.Signature{}):
			return rpcBadRequestError("detachment %d: signature must be set", i)
		}
	}
	return nil
}

// minProofHeight returns the minimum proof height necessary for a
// host to accept a contract. This is to ensure the contract
// has enough time to be confirmed before the proof window begins.
func minProofHeight(tip types.ChainIndex, hp HostPrices) uint64 {
	height := max(tip.Height, hp.TipHeight)
	if height > math.MaxUint64-MinContractDuration {
		return math.MaxUint64
	}
	return height + MinContractDuration
}
