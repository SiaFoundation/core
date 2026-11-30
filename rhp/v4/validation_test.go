package rhp

import (
	"errors"
	"math"
	"testing"
	"time"

	"go.sia.tech/core/types"
	"lukechampine.com/frand"
)

func assertRequestError(t *testing.T, err, expected error) {
	t.Helper()

	if !errors.Is(err, expected) {
		t.Fatalf("expected %v, got %v", expected, err)
	} else if ErrorCode(err) != ErrorCodeBadRequest {
		t.Fatalf("expected ErrorCodeBadRequest, got %v", ErrorCode(err))
	}
}

func TestValidateAccountToken(t *testing.T) {
	hostKey := types.GeneratePrivateKey().PublicKey()
	renterKey := types.GeneratePrivateKey()
	account := Account(renterKey.PublicKey())

	ac := AccountToken{
		HostKey:    hostKey,
		Account:    account,
		ValidUntil: time.Now().Add(-time.Minute),
	}

	assertRequestError(t, ac.Validate(frand.Entropy256()), ErrHostKeyMismatch)
	assertRequestError(t, ac.Validate(hostKey), ErrTokenExpired)

	ac.ValidUntil = time.Now().Add(time.Minute)
	assertRequestError(t, ac.Validate(hostKey), ErrInvalidSignature)

	ac.Signature = renterKey.SignHash(ac.SigHash())
	if err := ac.Validate(hostKey); err != nil {
		t.Fatal(err)
	}
}

func TestValidateOverflow(t *testing.T) {
	hostKey := types.GeneratePrivateKey()
	pk := hostKey.PublicKey()
	renterKey := types.GeneratePrivateKey()
	token := NewAccountToken(renterKey, pk)
	prices := func(tipHeight uint64) HostPrices {
		prices := HostPrices{
			TipHeight:  tipHeight,
			ValidUntil: time.Now().Add(5 * time.Minute),
		}
		prices.Signature = hostKey.SignHash(prices.SigHash())
		return prices
	}

	readReq := RPCReadSectorRequest{Token: token, Prices: prices(0), Offset: 129, Length: math.MaxUint64}
	if err := readReq.Validate(pk); err == nil {
		t.Fatal("expected error for overflowing read sector length")
	}

	readReq = RPCReadSectorRequest{Token: token, Prices: prices(0), Offset: math.MaxUint64, Length: 129}
	if err := readReq.Validate(pk); err == nil {
		t.Fatal("expected error for overflowing read sector offset")
	}

	rootsReq := RPCSectorRootsRequest{Prices: prices(0), Offset: math.MaxUint64, Length: 129}
	if err := rootsReq.Validate(pk, types.V2FileContract{Filesize: SectorSize * 200}); err == nil {
		t.Fatal("expected error for overflowing sector roots offset")
	}

	rootsReq = RPCSectorRootsRequest{Prices: prices(0), Offset: 1, Length: math.MaxUint64}
	if err := rootsReq.Validate(pk, types.V2FileContract{Filesize: SectorSize * 200}); err == nil {
		t.Fatal("expected error for overflowing sector roots length")
	}

	formReq := RPCFormContractRequest{
		Prices:       prices(0),
		MinerFee:     types.Siacoins(1),
		Basis:        types.ChainIndex{Height: 1},
		RenterInputs: []types.SiacoinElement{{}},
		Contract: RPCFormContractParams{
			Allowance:   types.NewCurrency64(1),
			ProofHeight: math.MaxUint64,
		},
	}
	if err := formReq.Validate(pk, types.ChainIndex{}, types.ZeroCurrency, 1000); err == nil {
		t.Fatal("expected error for overflowing form proof height")
	}

	renewReq := RPCRenewContractRequest{
		Prices:   prices(0),
		MinerFee: types.Siacoins(1),
		Basis:    types.ChainIndex{Height: 1},
		Renewal: RPCRenewContractParams{
			Allowance:   types.NewCurrency64(1),
			ProofHeight: math.MaxUint64,
		},
	}
	if err := renewReq.Validate(pk, types.ChainIndex{}, types.V2FileContract{}, types.ZeroCurrency, 1000); err == nil {
		t.Fatal("expected error for overflowing renew proof height")
	}

	formReq.Prices = prices(math.MaxUint64 - 10)
	formReq.Contract.ProofHeight = 7
	if err := formReq.Validate(pk, types.ChainIndex{}, types.ZeroCurrency, 1000); err == nil {
		t.Fatal("expected error for overflowing minimum form proof height")
	}

	renewReq.Prices = prices(math.MaxUint64 - 10)
	renewReq.Renewal.ProofHeight = 7
	if err := renewReq.Validate(pk, types.ChainIndex{}, types.V2FileContract{}, types.ZeroCurrency, 1000); err == nil {
		t.Fatal("expected error for overflowing minimum renew proof height")
	}

	collateralPrices := prices(0)
	collateralPrices.Collateral = types.NewCurrency64(1)
	collateralPrices.Signature = hostKey.SignHash(collateralPrices.SigHash())

	renewReq = RPCRenewContractRequest{
		Prices:   collateralPrices,
		MinerFee: types.Siacoins(1),
		Basis:    types.ChainIndex{Height: 1},
		Renewal: RPCRenewContractParams{
			Allowance:   types.NewCurrency64(1),
			Collateral:  types.MaxCurrency,
			ProofHeight: 200,
		},
	}
	if err := renewReq.Validate(pk, types.ChainIndex{}, types.V2FileContract{Filesize: SectorSize, ProofHeight: 100}, types.MaxCurrency, 1000); err == nil {
		t.Fatal("expected error for overflowing renew collateral")
	}

	refreshReq := RPCRefreshContractRequest{
		Prices:   collateralPrices,
		MinerFee: types.Siacoins(1),
		Basis:    types.ChainIndex{Height: 1},
		Refresh: RPCRefreshContractParams{
			Allowance:  types.NewCurrency64(1),
			Collateral: types.MaxCurrency,
		},
	}
	existing := types.V2FileContract{ProofHeight: 1000, TotalCollateral: types.NewCurrency64(1)}
	if err := refreshReq.Validate(pk, types.ChainIndex{}, existing, types.MaxCurrency, false); err == nil {
		t.Fatal("expected error for overflowing refresh collateral")
	}
}

func TestValidatePrices(t *testing.T) {
	hostKey := types.GeneratePrivateKey()
	prices := HostPrices{
		ContractPrice:   types.NewCurrency64(1),
		StoragePrice:    types.NewCurrency64(2),
		IngressPrice:    types.NewCurrency64(3),
		EgressPrice:     types.NewCurrency64(4),
		Collateral:      types.NewCurrency64(5),
		FreeSectorPrice: types.NewCurrency64(6),
		TipHeight:       7,
		ValidUntil:      time.Now().Add(time.Minute),
	}
	prices.Signature = hostKey.SignHash(prices.SigHash())

	if err := prices.Validate(hostKey.PublicKey()); err != nil {
		t.Fatal(err)
	}

	prices.StoragePrice = types.ZeroCurrency
	assertRequestError(t, prices.Validate(hostKey.PublicKey()), ErrInvalidSignature)

	prices.ValidUntil = time.Now().Add(-time.Minute)
	prices.Signature = hostKey.SignHash(prices.SigHash())
	assertRequestError(t, prices.Validate(hostKey.PublicKey()), ErrPricesExpired)
}

func TestValidatePricesTooHigh(t *testing.T) {
	hostKey := types.GeneratePrivateKey()
	atCaps := HostPrices{
		ContractPrice:   maxContractPrice,
		Collateral:      maxStoragePrice,
		StoragePrice:    maxStoragePrice,
		IngressPrice:    maxBandwidthPrice,
		EgressPrice:     maxBandwidthPrice,
		FreeSectorPrice: maxFreeSectorPrice,
		ValidUntil:      time.Now().Add(time.Minute),
	}
	atCaps.Signature = hostKey.SignHash(atCaps.SigHash())
	if err := atCaps.Validate(hostKey.PublicKey()); err != nil {
		t.Fatal(err)
	}

	over := func(c types.Currency) types.Currency { return c.Add(types.NewCurrency64(1)) }
	tests := []struct {
		name   string
		modify func(*HostPrices)
	}{
		{"contract price", func(p *HostPrices) { p.ContractPrice = over(p.ContractPrice) }},
		{"collateral", func(p *HostPrices) { p.Collateral = over(p.Collateral) }},
		{"storage price", func(p *HostPrices) { p.StoragePrice = over(p.StoragePrice) }},
		{"ingress price", func(p *HostPrices) { p.IngressPrice = over(p.IngressPrice) }},
		{"egress price", func(p *HostPrices) { p.EgressPrice = over(p.EgressPrice) }},
		{"free sector price", func(p *HostPrices) { p.FreeSectorPrice = over(p.FreeSectorPrice) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prices := atCaps
			tt.modify(&prices)
			prices.Signature = hostKey.SignHash(prices.SigHash())
			assertRequestError(t, prices.Validate(hostKey.PublicKey()), ErrPricesTooHigh)
		})
	}
}
