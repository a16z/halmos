# Gas

By default, dolmos does not measure gas. `gasleft()` is a fresh symbolic value at
each read, the gas argument of a call is ignored, and no frame runs out of gas. A
property proved this way holds whatever the gas is, but nothing can be said about a
contract that depends on an amount of gas.

`--gas-model metered` measures it:

```sh
dolmos --gas-model metered
dolmos --gas-model metered --evm-version amsterdam
```

Each frame has an amount of gas left. Instructions are charged according to the gas
schedule of the EVM version, a call gives its callee at most 63/64 of the gas left,
plus the 2300 stipend when it sends value, and a frame that cannot pay halts with an
out-of-gas error: the call returns 0 to its caller, as on a node. `gasleft()` returns
the gas left.

This is what makes the following visible, each as a call that fails:

- `transfer` and `send`, whose callee only has the stipend;
- `call{gas: N}` with a constant, or a value read from storage or calldata;
- a guard on `gasleft()` before a call, which the 63/64 rule may defeat.

Running the same test under `--evm-version osaka` and `--evm-version amsterdam`
shows the calls that stop working with the Glamsterdam repricing.

## Options

| Option | Default | |
|---|---|---|
| `--gas-model` | `symbolic` | `metered` to measure gas |
| `--tx-gas-limit` | `2**30` | gas of each transaction (foundry's default `gas_limit`) |
| `--gas-params` | | overrides of the schedule, `name=value,name=value` |

`setUp()`, the deployment of the test contract and each test function are one
transaction each. There is no intrinsic gas: the calls of a test are internal calls.

The metered model requires `berlin` or later.

## Schedules

Berlin to Osaka use the costs of EIP-2929, EIP-2200 and EIP-3860 (from Shanghai).

Amsterdam uses the repricing of [EIP-8038](https://eips.ethereum.org/EIPS/eip-8038)
and the state gas of [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037), as they
stood in December 2026. Both are in last call and may change, which is what
`--gas-params` is for:

| Parameter | Berlin to Osaka | Amsterdam |
|---|---|---|
| `cold_account_access` | 2600 | 3000 |
| `cold_storage_access` | 2100 | 2100 |
| `warm_access` | 100 | 100 |
| `extcode_extra` (`EXTCODESIZE`, `EXTCODECOPY`) | 0 | 100 |
| `sstore_set` (zero to nonzero, warm) | 20000 | 10100, plus state gas |
| `sstore_reset` (nonzero to another value, warm) | 2900 | 10100 |
| `sstore_cold_surcharge` | 2100 | 2000 |
| `call_value` | 9000 | 11300 |
| `new_account` (value sent to a dead account) | 25000 | 0, plus state gas |
| `create` | 32000 | 12000, plus state gas |
| `code_deposit_byte` / `code_deposit_word` | 200 / 0 | 0 / 6, plus state gas |
| `selfdestruct_new_account` | 25000 | 9000, plus state gas |
| `cost_per_state_byte` | 0 (no state gas) | 1530 |
| `state_bytes_per_storage_set` | | 64 |
| `state_bytes_per_new_account` | | 120 |
| `tx_max_gas_limit` | 0 (no reservoir) | `2**24` |

For instance, `--gas-params cost_per_state_byte=1174` checks a test against another
price of state.

### State gas (EIP-8037)

From Amsterdam, creating state is paid in state gas: 64 bytes for a new storage
slot, 120 for a new account, and each byte of deployed code, at
`cost_per_state_byte`.

- The gas of the transaction above `tx_max_gas_limit` is the **state gas
  reservoir**. With the default `--tx-gas-limit`, a transaction has `2**24` gas to
  execute and about a billion in the reservoir; with `--tx-gas-limit 16777216` or
  less, the reservoir is empty.
- State gas is paid from the reservoir first, then from the gas left.
- The reservoir is not part of what `gasleft()` returns, and it is passed whole to
  the callee: the 63/64 rule and the gas argument of a call do not limit it. A
  callee that is given 20000 gas can create a storage slot if the reservoir pays.
- State gas comes back when a slot set in the transaction is cleared, when a frame
  that paid some reverts, and when a creation fails. It comes back to the gas left
  first, so **`gasleft()` can increase**: a difference of two readings can be
  negative.

Whether a guard based on `gasleft()` still protects a call after Amsterdam therefore
depends on the reservoir: check both `--tx-gas-limit 16777216` (no reservoir) and
the default.

## Symbolic amounts

Amounts of gas are symbolic when they depend on symbolic values: the cost of an
`SSTORE` depends on the values of the slot, the cost of an access on whether a
symbolic address or slot is already warm, the gas of a call on its gas argument.

Each amount carries an interval that contains it, and the solver is only queried
when the interval does not decide whether the frame can pay. The path then splits:
one branch runs out of gas, the other continues under the constraint that it does
not. So `call{gas: g}` with a symbolic `g` gives a path where the call succeeds,
constrained by the least gas that the callee needs, and paths where it fails.

The metered model makes paths more numerous and queries heavier. Use it for the
properties that are about gas.

## What is not modeled

- **Validation.** The costs are unit-tested against the numbers of the EIPs, and
  the model was compared by reading with the reference implementation
  (`ethereum/execution-specs`, branch `forks/amsterdam`). It has not been executed
  against the reference implementation or the state tests, nor on a foundry
  project: do that before relying on a gas figure to the unit.
- **Refunds** (the refund counter of `SSTORE`): they are applied at the end of a
  transaction and are not visible to contracts. The state gas that comes back
  during execution is modeled.
- **Intrinsic gas, calldata and access-list costs** (EIP-2780, EIP-7976, EIP-7981):
  there is no transaction.
- **Warm accounts at the start**: the sender, the called contract, the coinbase
  (from Shanghai) and the precompiles. A real transaction may have an access list.
- **Precompiles**: `MODEXP` is charged its minimum cost, and the BLS12-381 and
  P256VERIFY precompiles are not supported by dolmos. A precompile call whose gas is
  symbolic and may be insufficient is assumed to have enough (with a warning).
- **Code deposit**: when the gas left of a creation is symbolic and may not cover
  the code, the creation is assumed to succeed (with a warning).
- **Account existence**: an account without code exists if its balance is not zero;
  its nonce is not modeled. The destination of a `CREATE` is assumed not to exist
  (it could hold a balance, and its creation would then not be paid).
- **EIP-7702 delegations** and their access costs.
- **Cheatcodes** cost nothing beyond the call.
- Memory offsets and the sizes of copies, hashes, logs and call data must be
  concrete for an instruction to be charged.
- A call that exceeds the depth limit consumes the gas that it was given.
