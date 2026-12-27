# BullEscrow v5 — Defensive Security Audit Report

## Overview

- **Contract:** `BullEscrow` (`BullEscrow.sol`, 361 lines) — Non-custodial two-party OTC escrow (v5)
- **Address:** `0xb051549B70da74216468BdE2dbCBD0d7d2d5f5F9`
- **Network:** Robinhood Chain Mainnet (Chain ID `4663`)
- **Explorer:** [Robinhood Chain Blockscout](https://robinhoodchain.blockscout.com/address/0xb051549B70da74216468BdE2dbCBD0d7d2d5f5F9)
- **Proxy Status:** Non-proxy (immutable)
- **Compiler:** Solidity `v0.8.34` (`pragma solidity ^0.8.24`), `optimization_enabled: false`, partially verified on Blockscout
- **Constructor Args:**
  - `_treasury`: `0x5BCeC6E381dA592aabD723978926E8F917040f2c` (unverified on Blockscout; out of scope)
  - `_feeSigner`: `0x585770c10434fA6D434b6B27316354f9D1688bd0`

> **Scope:** Static, read-only review of the publicly verified `BullEscrow.sol` source code. No on-chain transactions were executed.

---

## Findings Summary

| ID | Severity | Title | Location |
|----|----------|-------|----------|
| H-01 | High | Full double-credit in `_trySend()` / `_send()` risks draining the token pool | `L216–232`, `L317–322`, `L330–340`, `L350–360` |
| M-01 | Medium | ERC-20 calls lack return-data bomb protection | `_pull()` `L309`, `_trySend()` `L336`, `_bal()` `L357` |
| M-02 | Medium | Negative-rebasing tokens lock `owed` claims and cause uneven partial payouts | `_maybeSettle()` `L258–261`, `cancel()` `L247–248` |
| L-01 | Low | `fundTokensWithPermit()` skips `permitDeadline` check and calls `permit()` before `fundSig` verification | `L195–207` |
| L-02 | Low | Gas-griefing risk in `_ethSend()` by forwarding all remaining gas (`gas()`) | `L343–347` |
| L-03 | Low | Immutable `DOMAIN_SEPARATOR` is not recomputed on a chain fork | `L77`, `L117` |
| L-04 | Low | Missing EIP-2 `s` upper-bound and strict `v` validation in `_recover()` | `L291–303` |
| I-01 | Info | `Claimed` event in `claimTo()` emits `to` instead of `msg.sender` | `L231` |
| I-02 | Info | Unverified `treasury` & immutable `feeSigner` (no key rotation) | `L80–81`, `L113–116` |
| I-03 | Info | No EIP-1271 (smart contract wallet) support | `L128`, `L291–303` |
| I-04 | Info | Partial verification, optimizer disabled, missing license metadata | Blockscout metadata |
| I-05 | Info | Dust fee rounds down to `0` when `payAmount * feeBps < 10_000` | `L258` |

---

## Detailed Findings & Impact

### [H-01] Full double-credit in `_trySend()` / `_send()` risks draining the token pool
- **Location:** `BullEscrow.sol` (`_send()` L317–322, `_trySend()` L330–340, `_retOk()` L350–354, `_bal()` L356–360, `claim()`/`claimTo()` L216–232)
- **Root Cause:** Whenever `_trySend()` returns `false`, `_send()` credits the entire `amount` to `owed[token][to]` instead of only the unpaid shortfall. This can occur even after tokens have already left the contract:
  1. Hook/callback-enabled tokens (ERC-777 / ERC-1363) returning a small amount during `transfer()`, causing `bal0 - bal1 < amount`.
  2. Positive-rebasing or share-based tokens rounding down by 1 wei on `balanceOf`.
  3. Non-standard tokens that move funds but return a 32-byte word other than `1`, failing `_retOk()` before checking `bal1`.
  4. Post-transfer `balanceOf(this)` reverting or returning `< 32` bytes (`b1 == false`).
- **Impact:** A recipient can receive the outgoing tokens and also hold a full `owed` credit redeemable via `claim()`/`claimTo()`, draining the contract's pooled balance for that token and leaving other users' active deals or refunds underfunded.
- **Note:** A similar issue for hook-enabled tokens was previously paid under Timotheia bounty `dde822d805` (Dec 1, 2026); the non-`1` return word and `b1` failure paths are additional variants of the same root cause.

### [M-01] ERC-20 calls are not protected against return-data bombs
- **Location:** `_pull()` L309, `_trySend()` L336, `_bal()` L357
- **Root Cause:** While `_ethSend()` uses inline assembly `call(..., 0, 0)` to avoid copying return data, ERC-20 `.call`/`.staticcall` calls use standard Solidity calls that copy all `returndata` into memory.
- **Impact:** A buggy or malicious ERC-20 returning a large byte array can exhaust memory gas and cause `cancel()`, settlement, or `claim()` to revert (Denial of Service for deals using that token).

### [M-02] Negative-rebasing tokens lock `owed` claims and create uneven partial payouts
- **Location:** `_maybeSettle()` L258–261, `cancel()` L247–248, `_send()` L317–322
- **Impact:** Post-funding balance shrinkage shifts shortfalls into `owed`, causing `claim()`/`claimTo()` to keep reverting (`TransferFailed`). When `fee > 0`, `sellerPayout` is paid in full while `treasury` absorbs the entire shortfall as stuck `owed`.

### [L-01] `fundTokensWithPermit()` skips `permitDeadline` validation and calls `permit()` before `fundSig` verification
- **Location:** `L195–207`
- **Impact:** No `block.timestamp <= permitDeadline` check is enforced. Even if `permit()` fails due to expiration, a relayer can still pull funds using a seller's pre-existing allowance as long as `d.deadline` has not passed and `fundSig` is valid. Tokens with a non-reverting `fallback()` (e.g., WETH9) also falsely set `permitted = true`.

### [L-02] Gas-griefing risk in `_ethSend()`
- **Location:** `L343–347`
- **Impact:** Forwarding all remaining `gas()` lets a malicious ETH receiver consume 63/64 of the gas, forcing counterparties to resubmit with a much higher `gasLimit` so `owed` can be recorded.

### [L-03] Immutable `DOMAIN_SEPARATOR`
- **Location:** `L77`, `L117`
- **Impact:** If the network hard-forks with a new `chainId`, `Consent` and `Fund` signatures could be replayed on the forked chain (unlike `_quoteHash()`, which already reads `block.chainid` dynamically).

### [L-04] Missing EIP-2 `s` upper-bound and strict `v` checks in `_recover()`
- **Location:** `L291–303`
- **Impact:** On-chain replay protection remains intact (keyed by message hash), but off-chain indexers or relayers assuming unique signature bytes can be affected.

---

## Recommended Defensive Patches

### 1. Credit only the unpaid shortfall in `_send()` & `_trySend()` (H-01)
```solidity
function _send(address token, address to, uint256 amount) private {
    uint256 shortfall = _trySend(token, to, amount);
    if (shortfall > 0) {
        owed[token][to] += shortfall;
        emit Owed(token, to, shortfall);
    }
}

function _sendOrRevert(address token, address to, uint256 amount) private {
    if (_trySend(token, to, amount) != 0) revert TransferFailed();
}

function _trySend(address token, address to, uint256 amount) private returns (uint256 shortfall) {
    if (token == address(0)) {
        return _ethSend(to, amount) ? 0 : amount;
    }
    (bool b0, uint256 bal0) = _bal(token);
    if (!b0) return amount;

    (bool ok2, uint256 retWord, uint256 retSize) = _erc20Transfer(token, to, amount);
    if (!ok2) return amount;

    (bool b1, uint256 bal1) = _bal(token);
    if (!b1) revert TransferFailed();

    uint256 actualSent = bal0 > bal1 ? bal0 - bal1 : 0;
    if (actualSent >= amount && (retSize < 32 || retWord == 1)) {
        return 0;
    }
    return actualSent >= amount ? 0 : (amount - actualSent);
}
```

### 2. Cap `returndata` copying to 32 bytes for ERC-20 calls (M-01)
```solidity
function _erc20Transfer(address token, address to, uint256 amount)
    private
    returns (bool ok, uint256 word, uint256 size)
{
    bytes memory data = abi.encodeWithSelector(IERC20.transfer.selector, to, amount);
    assembly {
        ok := call(gas(), token, 0, add(data, 32), mload(data), 0, 32)
        size := returndatasize()
        if iszero(lt(size, 32)) {
            word := mload(0)
        }
    }
}

function _bal(address token) private view returns (bool ok, uint256 bal) {
    bytes memory data = abi.encodeWithSelector(IERC20.balanceOf.selector, address(this));
    assembly {
        ok := staticcall(gas(), token, add(data, 32), mload(data), 0, 32)
        if and(ok, iszero(lt(returndatasize(), 32))) {
            bal := mload(0)
        }
        if lt(returndatasize(), 32) {
            ok := 0
        }
    }
}
```

### 3. Check `permitDeadline` & `fundSig` before calling `permit()` (L-01)
```solidity
function fundTokensWithPermit(
    uint256 id,
    uint256 permitDeadline,
    uint8 v,
    bytes32 r,
    bytes32 s,
    bytes calldata fundSig
) external nonReentrant {
    Deal storage d = _deals[id];
    if (d.status != Status.Open || block.timestamp > d.deadline) revert BadState();
    if (d.sellerFunded || block.timestamp > permitDeadline) revert BadState();

    if (msg.sender != d.seller) {
        if (_fundSigner(id, d, permitDeadline, fundSig) != d.seller) revert NotParty();
    }

    try IERC20Permit(d.sellToken).permit(d.seller, address(this), d.sellAmount, permitDeadline, v, r, s) {} catch {}
    if (IERC20(d.sellToken).allowance(d.seller, address(this)) < d.sellAmount) revert NotParty();

    d.sellerFunded = true;
    _pull(d.sellToken, d.seller, d.sellAmount);
    emit Funded(id, d.seller);
    _maybeSettle(id, d);
}
```

### 4. Harden `_recover()` and compute `DOMAIN_SEPARATOR` dynamically (L-03, L-04)
```solidity
uint256 private constant HALF_CURVE_ORDER =
    0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

function _recover(bytes32 digest, bytes memory sig) private pure returns (address) {
    if (sig.length != 65) return address(0);
    bytes32 r;
    bytes32 s;
    uint8 v;
    assembly {
        r := mload(add(sig, 32))
        s := mload(add(sig, 64))
        v := byte(0, mload(add(sig, 96)))
    }
    if (uint256(s) > HALF_CURVE_ORDER || (v != 27 && v != 28)) return address(0);
    return ecrecover(digest, v, r, s);
}
```
For `DOMAIN_SEPARATOR`, cache `CACHED_CHAIN_ID = block.chainid` in the constructor and recompute when `block.chainid != CACHED_CHAIN_ID` (or use OpenZeppelin's `EIP712` and `ECDSA`).

---

## Well-Implemented Security Controls
- Fully non-custodial (no owner, admin, pause, or upgrade path).
- `nonReentrant` and Checks-Effects-Interactions (CEI) across state-mutating functions.
- Strong EIP-712 parameter binding (`Consent` binds `buyer`, `sellerPayout`, `buyerReceive`, `feeBps` with a 2.5% hard cap; `Fund` binds deal `id`) and message-hash replay tracking (`usedQuote`, `usedConsent`).
- Incoming balance delta check (`_pull`) rejects fee-on-transfer tokens, and `fundPayment()` rejects `msg.value != 0` on ERC-20 deals.
