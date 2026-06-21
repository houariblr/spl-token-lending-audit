# SPL Token Lending — Security Audit Report

**Auditor:** Houari ([@houariblr](https://github.com/houariblr))  
**Target:** [solana-labs/solana-program-library](https://github.com/solana-labs/solana-program-library) — `token-lending/`  
**Commit:** master branch (June 2026)  
**Status:** Independent public audit — unaudited program (confirmed by SPL repo)  
**Scope:** `processor.rs`, `pyth.rs`, `state/reserve.rs`

---

## Summary

The SPL Token Lending program is a Solana-native lending protocol inspired by Aave and Compound. The Solana Labs repository explicitly states that `token-lending` is **not audited** and should be deployed at the user's own risk.

This report documents findings identified during an independent security review.

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| TL-01 | Oracle price validation relies on slot number only — no real timestamp check | High | Open |
| TL-02 | Dust positions below `LIQUIDATION_CLOSE_AMOUNT` are permanently unliquidatable | Medium | Open |
| TL-03 | Flash loan callback invoked via `invoke()` with no reentrancy guard | Medium | Open |

---

## TL-01 — Oracle Staleness: Slot-Based Validation Without Timestamp

**Severity:** High  
**File:** `token-lending/program/src/pyth.rs`, `processor.rs`

### Description

The program reads Pyth oracle prices and validates freshness using Solana **slot numbers** only. The `Price` struct stores `valid_slot` and `pub_slot`, but no Unix timestamp:

```rust
// pyth.rs
pub struct Price {
    pub curr_slot: u64,
    pub valid_slot: u64,   // slot-based freshness only
    pub agg: PriceInfo,
}

pub struct PriceInfo {
    pub price: i64,
    pub conf: u64,
    pub status: PriceStatus,
    pub pub_slot: u64,    // no timestamp field
}
```

In `processor.rs`, `refresh_reserve` marks the reserve as fresh based on `clock.slot`:

```rust
reserve.last_update.update_slot(clock.slot);
```

### Root Cause

Solana slots are **not fixed-duration**. Under normal conditions, one slot ≈ 400ms. However, during validator slowdowns, network congestion, or deliberate validator manipulation, slots can stall or advance slowly. A slot number that appears "recent" may represent several minutes of real-world time.

The Pyth SDK itself provides a `publish_time: UnixTimestamp` field in newer versions — this program ignores it entirely.

### Attack Scenario

1. Solana network experiences validator slowdown or congestion.
2. Pyth oracle price becomes stale in real time but `valid_slot` appears current.
3. Attacker monitors mempool for this window.
4. Attacker calls `borrow_obligation_liquidity` using the stale (artificially low) collateral price, borrowing more than their collateral is actually worth.
5. Network recovers, price corrects, attacker's position is immediately undercollateralized.
6. Protocol absorbs the bad debt.

### Impact

- Undercollateralized borrowing during oracle stale windows
- Bad debt accumulation in the lending market
- Unfair liquidations at incorrect prices

### Recommendation

Validate the Pyth `PriceFeed.publish_time` Unix timestamp against `Clock::get()?.unix_timestamp`:

```rust
let price_feed = load_price_feed_from_account_info(oracle_info)?;
let current_timestamp = Clock::get()?.unix_timestamp;
let price = price_feed
    .get_price_no_older_than(current_timestamp, MAX_ORACLE_AGE_SECONDS)
    .ok_or(LendingError::InvalidOracleConfig)?;
```

Where `MAX_ORACLE_AGE_SECONDS` should be a configurable parameter (recommended: 60 seconds).

---

## TL-02 — Dust Positions Permanently Unliquidatable

**Severity:** Medium  
**File:** `token-lending/program/src/state/reserve.rs`

### Description

The program defines two liquidation constants:

```rust
pub const LIQUIDATION_CLOSE_FACTOR: u8 = 50;      // max 50% per liquidation call
pub const LIQUIDATION_CLOSE_AMOUNT: u64 = 2;       // min amount to close
```

`LIQUIDATION_CLOSE_AMOUNT = 2` means any obligation with a borrow balance below **2 lamports** (0.000000002 SOL) cannot be liquidated. The liquidation function returns early when the repay amount falls below this threshold.

### Root Cause

The constant is intended to prevent liquidators from wasting gas on dust. However, it creates a permanent escape hatch: a borrower can intentionally structure their debt so that after partial repayment, the remaining balance is below 2 lamports, making the position unliquidatable forever.

### Attack Scenario

1. Attacker opens a borrow position and repays all but 1 lamport.
2. Position is now undercollateralized but unliquidatable.
3. Over time, accumulated interest causes the protocol to hold bad debt it cannot recover.
4. At scale with many such positions, the protocol's solvency is at risk.

### Impact

- Permanent bad debt accumulation
- Protocol insolvency at scale
- Liquidators unable to clear underwater positions

### Recommendation

Add a "full close" path that allows liquidating the entire position when the outstanding balance is below `LIQUIDATION_CLOSE_AMOUNT`:

```rust
let repay_amount = if obligation_liquidity.borrowed_amount_wads < Decimal::from(LIQUIDATION_CLOSE_AMOUNT) {
    // Force full close for dust positions
    obligation_liquidity.borrowed_amount_wads
} else {
    calculate_liquidation_amount(...)
};
```

---

## TL-03 — Flash Loan Callback Without Reentrancy Guard

**Severity:** Medium  
**File:** `token-lending/program/src/processor.rs`

### Description

The flash loan instruction uses `invoke()` to call an external program during the loan execution:

```rust
invoke(
    &flash_loan_receiver_instruction,
    &flash_loan_receiver_account_infos,
)?;
```

There is no reentrancy guard preventing the external callback from re-entering the lending program (e.g., calling `borrow_obligation_liquidity` or `deposit_reserve_liquidity`) while the flash loan is in progress.

### Root Cause

Solana's runtime does allow Cross-Program Invocation (CPI) re-entry into the same program in certain configurations. Without an explicit guard (e.g., a flag in the reserve account set to `true` during flash loan execution), a malicious receiver can call back into the lending program mid-execution.

### Attack Scenario

1. Attacker initiates a flash loan.
2. In the receiver callback, attacker calls `deposit_reserve_liquidity` to artificially inflate reserve balances before repayment is checked.
3. The inflated balance passes the repayment validation.
4. Attacker withdraws the inflated collateral after the flash loan completes.

### Impact

- Reserve balance manipulation during flash loan execution
- Possible theft of protocol funds via balance inflation

### Recommendation

Add a reentrancy flag to the `Reserve` account state:

```rust
pub struct Reserve {
    ...
    pub flash_loan_in_progress: bool,  // add this field
}
```

Set it to `true` at the start of flash loan execution and check it at the entry of all other instructions:

```rust
if reserve.flash_loan_in_progress {
    return Err(LendingError::ReentrancyDetected.into());
}
```

---

## Conclusion

The SPL Token Lending program contains meaningful security gaps, particularly around oracle price validation. The slot-based staleness check (TL-01) is the most critical finding: it creates a window where stale prices can be exploited during network congestion or validator slowdowns — a realistic scenario on Solana's history.

These findings are submitted in good faith as a public contribution to the Solana ecosystem security.

---

**Contact:** [github.com/houariblr](https://github.com/houariblr)  
**Report published:** June 2026  
**License:** Public domain — free to use and reference
