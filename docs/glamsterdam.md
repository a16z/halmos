# Glamsterdam (Amsterdam)

Glamsterdam is the Ethereum upgrade that follows Fusaka. Its execution layer is the
Amsterdam fork, which dolmos supports as an EVM version:

```sh
dolmos --evm-version amsterdam
```

`glamsterdam` is accepted as an alias, and the setting can also go in `dolmos.toml`
(`evm-version = "amsterdam"`). A test contract compiled with `evmVersion: amsterdam`
selects the fork by itself, like any other version.

Amsterdam is **not** the default. When neither the option nor the compiler metadata
gives a version, dolmos keeps executing against `osaka`: the fork is not live on
mainnet, and the list of its EIPs ([EIP-7773](https://eips.ethereum.org/EIPS/eip-7773))
is still a draft. What follows is the state of that list in December 2026.

## What changes with `--evm-version amsterdam`

| EIP | Change | In dolmos |
|---|---|---|
| [EIP-7843](https://eips.ethereum.org/EIPS/eip-7843) | `SLOTNUM` opcode (`0x4b`) | pushes the slot number of the block, a symbolic `uint64` named `block_slotnum` |
| [EIP-8024](https://eips.ethereum.org/EIPS/eip-8024) | `DUPN` (`0xe6`), `SWAPN` (`0xe7`), `EXCHANGE` (`0xe8`), with one immediate byte | executed; an invalid immediate halts the frame, a missing one reads as zero |
| [EIP-7708](https://eips.ethereum.org/EIPS/eip-7708) | ETH transfers emit a log | `CALL`, `CREATE`, `CREATE2` and `SELFDESTRUCT` with a nonzero value to another account record a `Transfer(address,address,uint256)` log of `0xff…fe` |
| [EIP-8246](https://eips.ethereum.org/EIPS/eip-8246) | `SELFDESTRUCT` no longer burns ETH | an account deleted at the end of the transaction keeps its balance |

Before Amsterdam, the four opcodes halt the frame with an invalid-opcode error, as
they do on a node (they used to stop the path with `Unsupported opcode`).

### Slot number

No cheatcode sets the slot number, and it cannot be derived from the timestamp, so
it is left unconstrained: a property that reads `SLOTNUM` is checked for every slot.

### Transfer logs

The log is the first event of the frame that receives the value, so it is dropped
with the transfer when that frame reverts. It is visible in the traces and to
`vm.expectEmit`, which matches an ordered subsequence of the logs: the expectations
of existing tests are not affected by the additional logs.

Two approximations:

- the log is recorded as soon as the value is not syntactically zero and the two
  accounts are not syntactically the same. With a symbolic value that can be zero,
  the log is also present on the executions where a node would not emit it; dolmos
  warns once when this happens. Only an expectation on the transfer log itself, or
  a counted expectation that it matches, can be affected;
- no log is recorded for the value sent to a precompile whose success is symbolic,
  nor for the value of the test transaction itself (there is no such transaction in
  a test: the calls of a test are internal calls).

### SELFDESTRUCT

The deletion of an account created in the same transaction still clears its code,
its storage and its nonce. Its balance is kept: the one it had if it self-destructed
to itself, plus what it received afterwards.

## What does not change

- **Contract size ([EIP-7954](https://eips.ethereum.org/EIPS/eip-7954)).** dolmos
  does not enforce the code size and initcode size limits in any version, so the
  new limits (64 KiB and 128 KiB) need nothing.
- **Deterministic factory ([EIP-7997](https://eips.ethereum.org/EIPS/eip-7997)).**
  The factory at `0x4e59b44847b379578588920cA78FbF26c0B4956C` is not predeployed.
  A test that relies on it has to deploy it, e.g. with `vm.etch`.
- **Block-level access lists, ePBS and the consensus changes** are not visible to
  contracts.

## Gas

Most of the risk of Glamsterdam for deployed contracts comes from its gas changes:
state creation and state access are repriced
([EIP-8037](https://eips.ethereum.org/EIPS/eip-8037),
[EIP-8038](https://eips.ethereum.org/EIPS/eip-8038)), and so are the intrinsic gas
and the access lists (EIP-2780, EIP-7976, EIP-7981, EIP-7778).

By default dolmos does not measure gas, under any version. `gasleft()` is a fresh
symbolic value at each read, the gas argument of a call is ignored, and no call fails
for lack of gas. So `--evm-version amsterdam` alone does **not** tell whether a
contract that relies on a gas amount still works after the fork: a `transfer` that
depends on the 2300 stipend, a `call{gas: N}`, a guard on `gasleft()`.

What the symbolic `gasleft()` does give: a property proved by dolmos holds whatever
the gas readings are, including the non-monotonic ones that the state-gas reservoir
of EIP-8037 makes possible.

To check a contract against the new costs, measure gas:

```sh
dolmos --evm-version amsterdam --gas-model metered
```

The schedule of Amsterdam then applies, with the state gas of EIP-8037 and its
reservoir: see [gas.md](gas.md).
