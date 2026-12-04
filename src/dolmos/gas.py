# SPDX-License-Identifier: AGPL-3.0

"""
Metered gas model (--gas-model metered).

By default dolmos does not measure gas: `gasleft()` is a fresh symbolic value at each
read, the gas argument of a call is ignored, and no frame runs out of gas. With the
metered model, each frame has an amount of gas left, each instruction is charged
according to the gas schedule of the EVM version, calls forward at most 63/64 of the
gas left (EIP-150), and a frame that cannot pay halts with an out-of-gas error.

The schedule of Amsterdam (Glamsterdam) includes the repricing of state access
(EIP-8038) and the state gas of EIP-8037, with its reservoir: state gas is paid from
the reservoir first, the reservoir is passed whole to the callee and is not visible to
GAS, and gas comes back to the frame when a slot set in the transaction is cleared.

Amounts of gas are symbolic when they depend on symbolic values (the cost of an SSTORE
depends on the values of the slot, the cost of an access on whether the account or the
slot is already warm, the gas of a call on its gas argument, ...). Each amount carries
an interval that contains it, so that the solver is only queried when the interval does
not decide whether the frame can pay. In that case the path is split: one branch runs
out of gas, the other one continues with the constraint that it does not.

See docs/gas.md for what is modeled, and what is not.
"""

from dataclasses import dataclass, fields, replace

from dolmos.bitvec import ZERO
from dolmos.bitvec import DolmosBitVec as BV
from dolmos.bytevec import ByteVec
from dolmos.contract import (
    CALL_OPCODES,
    OP_BALANCE,
    OP_CALL,
    OP_CALLCODE,
    OP_CALLDATACOPY,
    OP_CODECOPY,
    OP_CREATE,
    OP_CREATE2,
    OP_EXP,
    OP_EXTCODECOPY,
    OP_EXTCODEHASH,
    OP_EXTCODESIZE,
    OP_LOG0,
    OP_LOG4,
    OP_MCOPY,
    OP_MLOAD,
    OP_MSTORE,
    OP_MSTORE8,
    OP_RETURN,
    OP_RETURNDATACOPY,
    OP_REVERT,
    OP_SELFDESTRUCT,
    OP_SHA3,
    OP_SLOAD,
    OP_SSTORE,
)
from dolmos.evm_version import is_at_least
from dolmos.exceptions import DolmosException, OutOfGasError, Revert
from dolmos.logs import warn
from dolmos.utils import EVM, con, con_addr, uint160
from dolmos.zfast import (
    UGE,
    UGT,
    ULE,
    And,
    If,
    LShR,
    Not,
    Or,
    eq,
    is_bv_value,
    is_false,
    is_true,
    simplify,
    unsat,
)

#
# gas schedules
#


@dataclass(frozen=True)
class GasSchedule:
    """
    The costs that differ between forks, or that may still change (EIP-8037 and
    EIP-8038 are not final). Every field can be overridden with --gas-params.
    """

    # account and storage access (EIP-2929)
    warm_access: int = 100
    cold_account_access: int = 2600
    cold_storage_access: int = 2100

    # extra cost of EXTCODESIZE and EXTCODECOPY (EIP-8038)
    extcode_extra: int = 0

    # SSTORE: cost when the slot is warm, by case (EIP-2200, EIP-2929)
    sstore_noop: int = 100  # new value == current value
    sstore_set: int = 20000  # current == original == 0
    sstore_reset: int = 2900  # current == original != 0
    sstore_dirty: int = 100  # current != original
    sstore_cold_surcharge: int = 2100
    sstore_sentry: int = 2300  # SSTORE fails if gas left <= sentry (EIP-2200)

    # calls
    call_value: int = 9000
    call_stipend: int = 2300
    new_account: int = 25000  # value sent to a dead account

    # contract creation
    create: int = 32000
    initcode_word: int = 2  # EIP-3860, from Shanghai
    keccak_word: int = 6
    code_deposit_byte: int = 200
    code_deposit_word: int = 0

    selfdestruct: int = 5000
    selfdestruct_new_account: int = 25000

    # state gas (EIP-8037): cost per state byte, 0 when there is no state gas
    cost_per_state_byte: int = 0
    state_bytes_per_storage_set: int = 64
    state_bytes_per_new_account: int = 120

    # gas of the transaction above this limit goes to the state gas reservoir
    # (EIP-8037, with the limit of EIP-7825); 0 when there is no reservoir
    tx_max_gas_limit: int = 0

    @property
    def state_storage_set(self) -> int:
        return self.state_bytes_per_storage_set * self.cost_per_state_byte

    @property
    def state_new_account(self) -> int:
        return self.state_bytes_per_new_account * self.cost_per_state_byte


# Berlin to Osaka
BERLIN_SCHEDULE = GasSchedule()

# Amsterdam: EIP-8038 (state access) and EIP-8037 (state creation), as of December 2026
AMSTERDAM_SCHEDULE = GasSchedule(
    cold_account_access=3000,
    extcode_extra=100,
    # WARM_ACCESS + STORAGE_WRITE; the creation of the slot is paid in state gas
    sstore_set=10100,
    sstore_reset=10100,
    # COLD_STORAGE_ACCESS - WARM_ACCESS
    sstore_cold_surcharge=2000,
    # ACCOUNT_WRITE + CALL_STIPEND
    call_value=11300,
    # the creation of the account is paid in state gas
    new_account=0,
    # CREATE_ACCESS
    create=12000,
    code_deposit_byte=0,
    code_deposit_word=6,
    # ACCOUNT_WRITE
    selfdestruct_new_account=9000,
    cost_per_state_byte=1530,
    tx_max_gas_limit=2**24,
)


def parse_gas_params(spec: str) -> dict[str, int]:
    """Parses `name=value,name=value` into the overrides of a gas schedule."""
    names = {f.name for f in fields(GasSchedule)}
    overrides = {}
    for item in filter(None, (s.strip() for s in (spec or "").split(","))):
        name, sep, value = item.partition("=")
        name = name.strip().replace("-", "_")
        if not sep or name not in names:
            raise DolmosException(
                f"invalid gas parameter: {item} (parameters: {', '.join(sorted(names))})"
            )
        try:
            overrides[name] = int(value.strip().replace("_", ""), 0)
        except ValueError:
            raise DolmosException(f"invalid gas parameter value: {item}") from None
        if overrides[name] < 0:
            raise DolmosException(f"invalid gas parameter value: {item}")
    return overrides


def schedule_for(evm_version: str, params: str = "") -> GasSchedule:
    if not is_at_least(evm_version, "berlin"):
        raise DolmosException(
            f"--gas-model metered requires berlin or later (EVM version: {evm_version})"
        )
    amsterdam = is_at_least(evm_version, "amsterdam")
    schedule = AMSTERDAM_SCHEDULE if amsterdam else BERLIN_SCHEDULE
    return replace(schedule, **parse_gas_params(params))


# cost of the instructions whose cost is constant, or the constant part of their cost
STATIC_COST: dict[int, int] = {
    EVM.JUMPDEST: 1,
    EVM.BLOCKHASH: 20,
    EVM.SHA3: 30,
    EVM.EXP: 10,
    EVM.TLOAD: 100,
    EVM.TSTORE: 100,
}
for _cost, _names in (
    (
        2,
        "ADDRESS ORIGIN CALLER CALLVALUE CALLDATASIZE CODESIZE GASPRICE COINBASE "
        "TIMESTAMP NUMBER DIFFICULTY GASLIMIT CHAINID RETURNDATASIZE POP PC MSIZE GAS "
        "BASEFEE BLOBBASEFEE PUSH0 SLOTNUM",
    ),
    (
        3,
        "ADD SUB NOT LT GT SLT SGT EQ ISZERO AND OR XOR BYTE SHL SHR SAR CALLDATALOAD "
        "MLOAD MSTORE MSTORE8 BLOBHASH DUPN SWAPN EXCHANGE CALLDATACOPY CODECOPY "
        "RETURNDATACOPY MCOPY",
    ),
    (5, "MUL DIV SDIV MOD SMOD SIGNEXTEND SELFBALANCE CLZ"),
    (8, "ADDMOD MULMOD JUMP"),
    (10, "JUMPI"),
):
    for _name in _names.split():
        STATIC_COST[getattr(EVM, _name)] = _cost
for _opcode in range(EVM.PUSH1, EVM.SWAP16 + 1):  # PUSH1..PUSH32, DUP1..16, SWAP1..16
    STATIC_COST[_opcode] = 3

# precompiles whose address is warm from the start of the transaction (EIP-2929):
# 0x01..0x11 (up to the BLS12-381 precompiles of Prague) and P256VERIFY (Osaka)
PRECOMPILE_ADDRESSES = tuple(range(1, 0x12)) + (0x100,)


#
# amounts of gas
#


@dataclass(frozen=True, slots=True)
class Amount:
    """
    An amount of gas: an int, or a 256-bit term with an interval [lo, hi] that
    contains its value on the current path.
    """

    term: object
    lo: int
    hi: int

    @property
    def is_concrete(self) -> bool:
        return type(self.term) is int

    def z3(self):
        return con(self.term) if type(self.term) is int else self.term

    def __str__(self) -> str:
        return str(self.term) if self.is_concrete else f"[{self.lo}, {self.hi}]"


def amount(n: int) -> Amount:
    return Amount(n, n, n)


NO_GAS = amount(0)
MAX_WORD = 2**256 - 1


def _mk(term, lo: int, hi: int) -> Amount:
    lo = max(lo, 0)
    if lo >= hi:
        # the interval is sound, so the term has this value on the path
        return amount(lo)
    term = simplify(term)
    if is_bv_value(term):
        return amount(term.as_long())
    return Amount(term, lo, hi)


def add(a: Amount, b: Amount) -> Amount:
    if type(a.term) is int and type(b.term) is int:
        return amount(a.term + b.term)
    return _mk(a.z3() + b.z3(), a.lo + b.lo, a.hi + b.hi)


def sub(a: Amount, b: Amount) -> Amount:
    """a - b, when b <= a holds on the path"""
    if type(a.term) is int and type(b.term) is int:
        return amount(max(a.term - b.term, 0))
    return _mk(a.z3() - b.z3(), a.lo - b.hi, a.hi - b.lo)


def minimum(a: Amount, b: Amount) -> Amount:
    if a.hi <= b.lo:
        return a
    if b.hi <= a.lo:
        return b
    x, y = a.z3(), b.z3()
    return _mk(If(ULE(x, y), x, y), min(a.lo, b.lo), min(a.hi, b.hi))


def ite(cond, a: Amount, b: Amount) -> Amount:
    if cond is True:
        return a
    if cond is False:
        return b
    cond = simplify(cond)
    if is_true(cond):
        return a
    if is_false(cond):
        return b
    if a == b:
        return a
    return _mk(If(cond, a.z3(), b.z3()), min(a.lo, b.lo), max(a.hi, b.hi))


def all_but_one_64th(a: Amount) -> Amount:
    """the most gas that a frame can give to a callee (EIP-150)"""
    if type(a.term) is int:
        return amount(a.term - a.term // 64)
    t = a.z3()
    return _mk(t - LShR(t, con(6)), a.lo - a.lo // 64, a.hi - a.hi // 64)


def from_word(w) -> Amount:
    """the amount given by a stack word, e.g. the gas argument of a call"""
    z = as_term(w)
    if is_bv_value(z):
        return amount(z.as_long())
    return Amount(z, 0, MAX_WORD)


def as_term(w):
    """the 256-bit term of a stack word"""
    if not isinstance(w, BV):
        w = BV(w, size=256)
    return w.as_z3()


def nonzero(w):
    """whether a stack word is nonzero: True, False or a condition"""
    z = as_term(w)
    if is_bv_value(z):
        return z.as_long() != 0
    return z != con(0)


def words(size: int) -> int:
    return (size + 31) // 32


def memory_cost(num_words: int) -> int:
    return 3 * num_words + num_words * num_words // 512


def _any(conds) -> object:
    """the disjunction of conditions that are True, False or terms"""
    terms = []
    for cond in conds:
        if cond is True:
            return True
        if cond is False:
            continue
        cond = simplify(cond)
        if is_true(cond):
            return True
        if not is_false(cond):
            terms.append(cond)
    if not terms:
        return False
    return terms[0] if len(terms) == 1 else Or(*terms)


def _all(*conds) -> object:
    """the conjunction of conditions that are True, False or terms"""
    terms = []
    for cond in conds:
        if cond is False:
            return False
        if cond is True:
            continue
        cond = simplify(cond)
        if is_false(cond):
            return False
        if not is_true(cond):
            terms.append(cond)
    if not terms:
        return True
    return terms[0] if len(terms) == 1 else And(*terms)


def _not(cond) -> object:
    if cond is True or cond is False:
        return not cond
    return Not(cond)


def _same(x, y) -> object:
    """whether two terms are equal: True, False or a condition"""
    if eq(x, y):
        return True
    return _all(x == y)


#
# state of a frame
#


@dataclass(frozen=True, slots=True)
class PendingCall:
    """Gas given to the call or creation that the current instruction is making."""

    forwarded: Amount  # taken from the gas left of the caller
    stipend: Amount  # given for free to the callee, when the call has a value
    state: Amount  # state gas charged for the creation of the account


class GasMeter:
    """
    Gas of a call frame. Stored in its CallContext, and copied with it when the path
    branches: all the fields are immutable values.
    """

    __slots__ = (
        "left",
        "memory_words",
        # state gas (EIP-8037)
        "reservoir",
        "state_from_left",
        "state_baseline",
        # transaction-wide sets, handed over to the callee and taken back from it
        "warm_addresses",
        "warm_slots",
        "originals",
        # bookkeeping
        "pending",
        "charged_pc",
        "out_of_gas_pc",
    )

    def __init__(self, left: Amount, reservoir: Amount = NO_GAS) -> None:
        # gas left for execution: what GAS returns
        self.left = left
        self.memory_words = 0

        # state gas reservoir, state gas paid from the gas left by this frame, and
        # reservoir at the entry of the frame (restored if the frame fails)
        self.reservoir = reservoir
        self.state_from_left = NO_GAS
        self.state_baseline = reservoir

        # accounts and (account, slot) pairs accessed in the transaction (EIP-2929)
        self.warm_addresses: tuple = ()
        self.warm_slots: tuple = ()

        # (account, slot, value) for the slots written in the transaction: the value
        # is the original value of the slot, i.e. its value before the transaction
        self.originals: tuple = ()

        self.pending: PendingCall | None = None

        # instruction that has been charged: an instruction that is executed again by
        # a branch of the path (e.g. one branch per alias of an address) is not
        # charged twice
        self.charged_pc = -1

        # set in the branch where the instruction at this pc runs out of gas
        self.out_of_gas_pc = -1

    def copy(self) -> "GasMeter":
        new = GasMeter.__new__(GasMeter)
        for name in GasMeter.__slots__:
            setattr(new, name, getattr(self, name))
        return new

    __copy__ = copy

    def __deepcopy__(self, memo) -> "GasMeter":
        return self.copy()

    def __repr__(self) -> str:
        return f"GasMeter(left={self.left}, reservoir={self.reservoir})"


#
# the model
#


class GasModel:
    def __init__(self, sevm) -> None:
        self.sevm = sevm
        options = sevm.options
        evm_version = sevm.evm_version

        self.schedule = schedule_for(evm_version, options.gas_params)
        self.tx_gas_limit = options.tx_gas_limit
        if self.tx_gas_limit <= 0:
            raise DolmosException(f"invalid --tx-gas-limit: {self.tx_gas_limit}")

        self.has_state_gas = self.schedule.cost_per_state_byte > 0
        self.eip3860 = is_at_least(evm_version, "shanghai")  # initcode cost
        self.eip3651 = is_at_least(evm_version, "shanghai")  # warm coinbase
        self.eip7883 = is_at_least(evm_version, "osaka")  # MODEXP minimum cost

    #
    # frames
    #

    def begin_transaction(self, ex) -> GasMeter:
        """
        Gives the gas of the transaction to its top-level frame. The intrinsic gas is
        not deducted: a test is not a transaction, its calls are internal calls.
        """
        schedule = self.schedule
        total = self.tx_gas_limit
        left = total
        if self.has_state_gas and schedule.tx_max_gas_limit:
            left = min(total, schedule.tx_max_gas_limit)

        meter = GasMeter(amount(left), amount(total - left))

        message = ex.message()
        warm = [con_addr(n) for n in PRECOMPILE_ADDRESSES]
        accounts = [message.origin, message.caller, message.target]
        if self.eip3651:
            accounts.append(ex.block.coinbase)
        for account in accounts:
            if account is None:
                continue
            account = uint160(account).as_z3()
            if not any(eq(account, known) for known in warm):
                warm.append(account)
        meter.warm_addresses = tuple(warm)

        ex.context.gas = meter
        return meter

    def meter_of(self, ex) -> GasMeter:
        meter = ex.context.gas
        if meter is None:
            # a frame that was not entered through a call: a transaction of its own
            meter = self.begin_transaction(ex)
        return meter

    def enter(self, ex, sub_context) -> PendingCall:
        """Gives the pending gas of the current instruction to the frame of the callee."""
        meter = self.meter_of(ex)
        pending = meter.pending
        if pending is None:
            raise DolmosException("gas: no pending call")

        # the callee gets the whole reservoir (EIP-8037)
        child = GasMeter(add(pending.forwarded, pending.stipend), meter.reservoir)
        child.warm_addresses = meter.warm_addresses
        child.warm_slots = meter.warm_slots
        child.originals = meter.originals
        sub_context.gas = child
        return pending

    def leave(self, meter: GasMeter, subcall, pending: PendingCall) -> None:
        """Gives back to the caller what the frame of the callee has not used."""
        child: GasMeter = subcall.gas
        error = subcall.output.error

        # the original values are those of the transaction, whatever the frame does
        meter.originals = child.originals

        if error is None:
            meter.left = add(meter.left, child.left)
            meter.reservoir = child.reservoir
            meter.warm_addresses = child.warm_addresses
            meter.warm_slots = child.warm_slots

            if self.has_state_gas:
                # the caller now owes the state gas that the callee paid from its
                # gas left; what the reservoir holds is used to pay it back
                owed = add(meter.state_from_left, child.state_from_left)
                back = minimum(meter.reservoir, owed)
                meter.left = add(meter.left, back)
                meter.reservoir = sub(meter.reservoir, back)
                meter.state_from_left = sub(owed, back)
            return

        # the frame reverted or halted: its state changes are dropped, and with them
        # its accesses (EIP-2929) and the state gas that it has charged (EIP-8037)
        meter.reservoir = child.state_baseline
        if isinstance(error, Revert):
            meter.left = add(meter.left, add(child.left, child.state_from_left))
        # otherwise, an exceptional halt consumes all the gas of the frame

        self.refill(meter, pending.state)

    def cancel_pending(self, ex) -> None:
        """The call or creation fails before its frame is entered: nothing is spent."""
        meter = ex.context.gas
        if meter is None or meter.pending is None:
            return
        pending = meter.pending
        meter.pending = None
        meter.left = add(meter.left, pending.forwarded)
        self.refill(meter, pending.state)

    def consume_pending(self, ex) -> None:
        """
        The creation fails on an address collision: the gas set aside for it is spent.
        The account exists, so its creation is not paid.
        """
        meter = ex.context.gas
        if meter is None or meter.pending is None:
            return
        pending = meter.pending
        meter.pending = None
        self.refill(meter, pending.state)

    def settle_unknown_call(self, ex, to, arg, exit_code, ret):
        """
        Call to an account without code, a precompile or a cheatcode: there is no
        frame, the gas given to the call comes back except the cost of a precompile.
        Returns the exit code and return data, changed when the precompile fails for
        lack of gas.
        """
        meter = ex.context.gas
        if meter is None or meter.pending is None:
            return exit_code, ret
        pending = meter.pending
        meter.pending = None

        given = add(pending.forwarded, pending.stipend)
        cost = self.precompile_cost(to, arg)

        if cost > given.hi:
            # the precompile runs out of gas: the call fails
            self.refill(meter, pending.state)
            return ZERO, ByteVec()

        if cost > given.lo:
            warn(
                "gas: a precompile call may run out of gas; this case is not explored",
                allow_duplicate=False,
            )
            ex.path.append(ULE(con(cost), given.z3()))

        if exit_code.is_concrete and exit_code.value == 0:
            # a failed precompile consumes all the gas of the call
            self.refill(meter, pending.state)
            return exit_code, ret

        meter.left = add(meter.left, sub(given, amount(cost)))
        return exit_code, ret

    def precompile_cost(self, to, arg: ByteVec) -> int:
        if not to.is_concrete:
            return 0
        address = int(to)
        num_words = words(len(arg))
        match address:
            case 1:  # ecrecover
                return 3000
            case 2:  # sha256
                return 60 + 12 * num_words
            case 3:  # ripemd160
                return 600 + 120 * num_words
            case 4:  # identity
                return 15 + 3 * num_words
            case 5:  # modexp
                warn(
                    "gas: MODEXP is charged its minimum cost",
                    allow_duplicate=False,
                )
                return 500 if self.eip7883 else 200
            case 6:  # ecadd
                return 150
            case 7:  # ecmul
                return 6000
            case 8:  # ecpairing
                return 45000 + 34000 * (len(arg) // 192)
            case 9:  # blake2f: 1 per round
                rounds = arg.slice(0, 4).unwrap() if len(arg) >= 4 else b""
                if isinstance(rounds, bytes):
                    return int.from_bytes(rounds, "big")
                warn(
                    "gas: BLAKE2F with a symbolic number of rounds is not charged",
                    allow_duplicate=False,
                )
                return 0
            case 10:  # point evaluation
                return 50000
        return 0

    #
    # charging
    #

    def require(self, ex, stack, cost: Amount, start) -> None:
        """
        Halts the frame with an out-of-gas error if it cannot pay `cost`. If that
        depends on the path, splits the path: the out-of-gas case is a new branch that
        executes the instruction again and halts there.
        """
        meter: GasMeter = ex.context.gas
        left = meter.left

        if cost.hi <= left.lo:
            return

        if cost.lo > left.hi:
            raise OutOfGasError(f"gas: {cost} > {left}")

        out_of_gas = simplify(UGT(cost.z3(), left.z3()))
        if is_false(out_of_gas):
            return
        enough = Not(out_of_gas)

        if is_true(out_of_gas) or ex.check(enough) == unsat:
            raise OutOfGasError(f"gas: {cost} > {left}")

        if ex.check(out_of_gas) != unsat:
            branch = self.sevm.create_branch(ex, out_of_gas, ex.pc)
            branch_meter: GasMeter = branch.context.gas
            branch_meter.left, branch_meter.reservoir, branch_meter.state_from_left = (
                start
            )
            branch_meter.out_of_gas_pc = ex.pc
            stack.push(branch)

        ex.path.append(enough, branching=True)

    def charge(self, ex, stack, cost: Amount, start) -> None:
        self.require(ex, stack, cost, start)
        meter: GasMeter = ex.context.gas
        meter.left = sub(meter.left, cost)

    def charge_state(self, ex, stack, cost: Amount, start) -> None:
        """State gas is paid from the reservoir first, then from the gas left."""
        if cost.hi == 0:
            return
        meter: GasMeter = ex.context.gas
        from_reservoir = minimum(cost, meter.reservoir)
        rest = sub(cost, from_reservoir)
        self.require(ex, stack, rest, start)
        meter.reservoir = sub(meter.reservoir, from_reservoir)
        meter.left = sub(meter.left, rest)
        meter.state_from_left = add(meter.state_from_left, rest)

    def refill(self, meter: GasMeter, credit: Amount) -> None:
        """State gas that comes back: to the gas left first, up to what it has paid."""
        if credit.hi == 0:
            return
        to_left = minimum(credit, meter.state_from_left)
        meter.left = add(meter.left, to_left)
        meter.state_from_left = sub(meter.state_from_left, to_left)
        meter.reservoir = add(meter.reservoir, sub(credit, to_left))

    def expand(self, meter: GasMeter, memory_words: int, loc: int, size: int) -> int:
        """the number of words of the memory once [loc, loc + size) is accessed"""
        if size == 0:
            return memory_words
        return max(memory_words, words(loc + size))

    def memory_expansion(self, meter: GasMeter, memory_words: int) -> int:
        if memory_words <= meter.memory_words:
            return 0
        return memory_cost(memory_words) - memory_cost(meter.memory_words)

    def account_access(self, meter: GasMeter, account, warm_cost=None):
        """
        Returns the cost of the access to an account, and the accessed accounts once
        it is done.
        """
        schedule = self.schedule
        if warm_cost is None:
            warm_cost = schedule.warm_access
        is_warm = _any(_same(known, account) for known in meter.warm_addresses)
        cost = ite(is_warm, amount(warm_cost), amount(schedule.cold_account_access))
        warm = meter.warm_addresses
        if is_warm is not True and not any(eq(known, account) for known in warm):
            warm = warm + (account,)
        return cost, warm

    def slot_is_warm(self, meter: GasMeter, account, slot):
        is_warm = _any(
            _all(_same(a, account), _same(s, slot)) for a, s in meter.warm_slots
        )
        warm = meter.warm_slots
        if is_warm is not True and not any(
            eq(a, account) and eq(s, slot) for a, s in warm
        ):
            warm = warm + ((account, slot),)
        return is_warm, warm

    def original_value(self, meter: GasMeter, account, slot, current):
        """
        Returns the value that the slot had before the transaction, given its current
        value, and the recorded original values once the slot is written.

        The first write of the transaction to a slot records its current value, which
        is its original value. Symbolic slots may be the same slot.
        """
        original = current
        for a, s, value in meter.originals:
            same = _all(_same(a, account), _same(s, slot))
            if same is True:
                return value, meter.originals
            if same is not False:
                original = If(same, value, original)
        original = simplify(original)
        return original, meter.originals + ((account, slot, original),)

    def is_dead(self, ex, account):
        """
        Whether the account does not exist (EIP-161): True, False or a condition.
        An account with code exists. So do the precompiles, which are assumed to be
        funded as on mainnet. Otherwise, the account exists if its balance is not zero:
        the nonce of an account without code is not modeled.
        """
        for known in ex.code:
            if eq(known, account):
                return False
        if is_bv_value(account) and account.as_long() in PRECOMPILE_ADDRESSES:
            return False
        return _all(simplify(ex.balance_of(account)) == con(0))

    #
    # instructions
    #

    def charge_instruction(self, ex, insn, stack) -> None:
        """
        Charges the instruction that is about to be executed. Calls are charged by
        charge_call, once the address of the callee is resolved.
        """
        meter = ex.context.gas
        if meter is None:
            meter = self.begin_transaction(ex)

        pc = ex.pc
        if meter.out_of_gas_pc == pc:
            raise OutOfGasError("gas: out of gas")
        if meter.charged_pc == pc:
            return

        opcode = insn.opcode
        if opcode in CALL_OPCODES:
            return

        handler = DYNAMIC.get(opcode)
        if handler is None:
            # constant cost: the common case
            cost = STATIC_COST.get(opcode, 0)
            left = meter.left
            if type(left.term) is int:
                if cost > left.term:
                    raise OutOfGasError(f"gas: {cost} > {left}")
                meter.left = amount(left.term - cost)
            else:
                start = (left, meter.reservoir, meter.state_from_left)
                self.charge(ex, stack, amount(cost), start)
        else:
            handler(self, ex, meter, opcode, stack)

        meter.charged_pc = pc

    def _pay(
        self,
        ex,
        meter: GasMeter,
        stack,
        cost: Amount,
        memory_words: int | None = None,
    ):
        """Charges the cost and the expansion of the memory, and returns the start state."""
        start = (meter.left, meter.reservoir, meter.state_from_left)
        if memory_words is not None:
            expansion = self.memory_expansion(meter, memory_words)
            if expansion:
                cost = add(cost, amount(expansion))
        self.charge(ex, stack, cost, start)
        if memory_words is not None and memory_words > meter.memory_words:
            meter.memory_words = memory_words
        return start

    def _memory_access(self, ex, meter, opcode, stack) -> None:
        st = ex.st
        loc = ex.int_of(st.peek(1), "symbolic memory offset")
        match opcode:
            case EVM.MLOAD | EVM.MSTORE:
                size = 32
            case EVM.MSTORE8:
                size = 1
            case _:  # RETURN, REVERT
                size = ex.int_of(st.peek(2), "symbolic memory size")
        cost = amount(STATIC_COST.get(opcode, 0))
        self._pay(
            ex, meter, stack, cost, self.expand(meter, meter.memory_words, loc, size)
        )

    def _sha3(self, ex, meter, opcode, stack) -> None:
        st = ex.st
        loc = ex.int_of(st.peek(1), "symbolic SHA3 offset")
        size = ex.int_of(st.peek(2), "symbolic SHA3 size")
        cost = amount(STATIC_COST[opcode] + self.schedule.keccak_word * words(size))
        self._pay(
            ex, meter, stack, cost, self.expand(meter, meter.memory_words, loc, size)
        )

    def _copy(self, ex, meter, opcode, stack) -> None:
        st = ex.st
        loc = ex.int_of(st.peek(1), "symbolic memory offset")
        size = ex.int_of(st.peek(3), "symbolic copy size")
        if opcode == OP_MCOPY:
            loc = max(loc, ex.int_of(st.peek(2), "symbolic memory offset"))
        cost = amount(STATIC_COST[opcode] + 3 * words(size))
        self._pay(
            ex, meter, stack, cost, self.expand(meter, meter.memory_words, loc, size)
        )

    def _log(self, ex, meter, opcode, stack) -> None:
        st = ex.st
        loc = ex.int_of(st.peek(1), "symbolic memory offset")
        size = ex.int_of(st.peek(2), "symbolic LOG data size")
        cost = amount(375 * (opcode - OP_LOG0 + 1) + 8 * size)
        self._pay(
            ex, meter, stack, cost, self.expand(meter, meter.memory_words, loc, size)
        )

    def _exp(self, ex, meter, opcode, stack) -> None:
        exponent = as_term(ex.st.peek(2))
        if is_bv_value(exponent):
            per_byte = amount(50 * ((exponent.as_long().bit_length() + 7) // 8))
        else:
            term = con(0)
            for num_bytes in range(1, 33):
                threshold = con(1 << (8 * (num_bytes - 1)))
                term = If(UGE(exponent, threshold), con(50 * num_bytes), term)
            per_byte = _mk(term, 0, 50 * 32)
        self._pay(ex, meter, stack, add(amount(STATIC_COST[opcode]), per_byte))

    def _account(self, ex, meter, opcode, stack) -> None:
        """BALANCE, EXTCODESIZE, EXTCODEHASH, EXTCODECOPY"""
        st = ex.st
        account = uint160(st.peek(1)).as_z3()
        cost, warm = self.account_access(meter, account)
        memory_words = None
        if opcode in (OP_EXTCODESIZE, OP_EXTCODECOPY):
            cost = add(cost, amount(self.schedule.extcode_extra))
        if opcode == OP_EXTCODECOPY:
            loc = ex.int_of(st.peek(2), "symbolic memory offset")
            size = ex.int_of(st.peek(4), "symbolic copy size")
            cost = add(cost, amount(3 * words(size)))
            memory_words = self.expand(meter, meter.memory_words, loc, size)
        self._pay(ex, meter, stack, cost, memory_words)
        meter.warm_addresses = warm

    def _sload(self, ex, meter, opcode, stack) -> None:
        schedule = self.schedule
        slot = as_term(ex.st.peek(1))
        is_warm, warm = self.slot_is_warm(meter, ex.this(), slot)
        cost = ite(
            is_warm,
            amount(schedule.warm_access),
            amount(schedule.cold_storage_access),
        )
        self._pay(ex, meter, stack, cost)
        meter.warm_slots = warm

    def _sstore(self, ex, meter, opcode, stack) -> None:
        if ex.message().is_static:
            return  # the instruction halts the frame

        schedule = self.schedule
        st = ex.st
        this = ex.this()
        slot = as_term(st.peek(1))
        new = as_term(st.peek(2))

        start = (meter.left, meter.reservoir, meter.state_from_left)

        # EIP-2200: fails if the gas left is not more than the stipend of a call
        self.require(ex, stack, amount(schedule.sstore_sentry + 1), start)

        sevm = self.sevm
        current = as_term(sevm.storage_model.load(ex, ex.storage, this, slot))
        original, originals = self.original_value(meter, this, slot, current)
        is_warm, warm = self.slot_is_warm(meter, this, slot)

        zero = con(0)
        unchanged = _same(new, current)
        clean = _same(current, original)
        original_is_zero = _same(original, zero)

        cost = ite(
            unchanged,
            amount(schedule.sstore_noop),
            ite(
                clean,
                ite(
                    original_is_zero,
                    amount(schedule.sstore_set),
                    amount(schedule.sstore_reset),
                ),
                amount(schedule.sstore_dirty),
            ),
        )
        cost = add(cost, ite(is_warm, NO_GAS, amount(schedule.sstore_cold_surcharge)))
        self.charge(ex, stack, cost, start)

        if self.has_state_gas:
            # the creation of the slot is paid in state gas, which comes back if the
            # slot is cleared in the same transaction (EIP-8037)
            state_cost = amount(schedule.state_storage_set)
            current_is_zero = _same(current, zero)
            new_is_zero = _same(new, zero)
            created = _all(original_is_zero, current_is_zero, _not(new_is_zero))
            cleared = _all(original_is_zero, _not(current_is_zero), new_is_zero)
            self.charge_state(ex, stack, ite(created, state_cost, NO_GAS), start)
            self.refill(meter, ite(cleared, state_cost, NO_GAS))

        meter.warm_slots = warm
        meter.originals = originals

    def _selfdestruct(self, ex, meter, opcode, stack) -> None:
        if ex.message().is_static:
            return  # the instruction halts the frame

        schedule = self.schedule
        beneficiary = uint160(ex.st.peek(1)).as_z3()

        # a warm beneficiary costs nothing
        access, warm = self.account_access(meter, beneficiary, warm_cost=0)

        has_balance = _not(_all(simplify(ex.balance_of(ex.this())) == con(0)))
        creates = _all(has_balance, self.is_dead(ex, beneficiary))

        cost = add(amount(schedule.selfdestruct), access)
        cost = add(
            cost, ite(creates, amount(schedule.selfdestruct_new_account), NO_GAS)
        )
        start = self._pay(ex, meter, stack, cost)
        if self.has_state_gas:
            state_cost = ite(creates, amount(schedule.state_new_account), NO_GAS)
            self.charge_state(ex, stack, state_cost, start)
        meter.warm_addresses = warm

    def _create(self, ex, meter, opcode, stack) -> None:
        if ex.message().is_static:
            return  # the instruction halts the frame

        schedule = self.schedule
        st = ex.st
        loc = ex.int_of(st.peek(2), "symbolic CREATE offset")
        size = ex.int_of(st.peek(3), "symbolic CREATE size")
        num_words = words(size)

        cost = schedule.create
        if self.eip3860:
            cost += schedule.initcode_word * num_words
        if opcode == OP_CREATE2:
            cost += schedule.keccak_word * num_words

        memory_words = self.expand(meter, meter.memory_words, loc, size)
        start = self._pay(ex, meter, stack, amount(cost), memory_words)

        # the creation of the account is paid in state gas, before the gas of the
        # creation is set aside; it comes back if the creation fails (EIP-8037)
        state_cost = NO_GAS
        if self.has_state_gas:
            state_cost = amount(schedule.state_new_account)
            self.charge_state(ex, stack, state_cost, start)

        forwarded = all_but_one_64th(meter.left)
        meter.left = sub(meter.left, forwarded)
        meter.pending = PendingCall(forwarded, NO_GAS, state_cost)

    def charge_call(self, ex, opcode: int, to_alias, stack) -> None:
        """
        Charges a CALL, CALLCODE, DELEGATECALL or STATICCALL, and sets aside the gas
        that it gives to the callee. `to_alias` is the resolved address of the callee,
        or None if the account has no code.
        """
        meter = ex.context.gas
        if meter is None:
            meter = self.begin_transaction(ex)

        pc = ex.pc
        if meter.out_of_gas_pc == pc:
            raise OutOfGasError("gas: out of gas")
        if meter.charged_pc == pc:
            return

        schedule = self.schedule
        st = ex.st
        requested = from_word(st.peek(1))
        to = uint160(st.peek(2)).as_z3()
        account = to_alias if to_alias is not None else to
        if isinstance(account, BV):
            account = account.as_z3()

        has_value = False
        base = 3
        if opcode in (OP_CALL, OP_CALLCODE):
            has_value = nonzero(st.peek(3))
            base = 4

        arg_loc = ex.int_of(st.peek(base), "symbolic memory offset")
        arg_size = ex.int_of(st.peek(base + 1), "symbolic CALL input data size")
        ret_loc = ex.int_of(st.peek(base + 2), "symbolic memory offset")
        ret_size = ex.int_of(st.peek(base + 3), "symbolic CALL return data size")
        memory_words = self.expand(meter, meter.memory_words, arg_loc, arg_size)
        memory_words = self.expand(meter, memory_words, ret_loc, ret_size)

        cost, warm = self.account_access(meter, account)
        cost = add(cost, ite(has_value, amount(schedule.call_value), NO_GAS))

        # a CALL that sends value to an account that does not exist creates it
        creates = False
        if opcode == OP_CALL and has_value is not False and to_alias is None:
            creates = _all(has_value, self.is_dead(ex, to))
        cost = add(cost, ite(creates, amount(schedule.new_account), NO_GAS))

        start = self._pay(ex, meter, stack, cost, memory_words)

        state_cost = NO_GAS
        if self.has_state_gas:
            state_cost = ite(creates, amount(schedule.state_new_account), NO_GAS)
            self.charge_state(ex, stack, state_cost, start)

        # at most all but one 64th of the gas left goes to the callee (EIP-150)
        forwarded = minimum(requested, all_but_one_64th(meter.left))
        meter.left = sub(meter.left, forwarded)
        stipend = ite(has_value, amount(schedule.call_stipend), NO_GAS)
        meter.pending = PendingCall(forwarded, stipend, state_cost)

        meter.warm_addresses = warm
        meter.charged_pc = pc

    def charge_code_deposit(self, ex, subcall) -> bool:
        """
        Charges the frame of a successful creation for the code that it returns.
        Returns False if the frame cannot pay: the creation then fails.
        """
        schedule = self.schedule
        child: GasMeter = subcall.gas
        size = len(subcall.output.data)

        cost = amount(
            schedule.code_deposit_byte * size + schedule.code_deposit_word * words(size)
        )
        state_cost = amount(schedule.cost_per_state_byte * size)
        from_reservoir = minimum(state_cost, child.reservoir)
        rest = sub(state_cost, from_reservoir)
        total = add(cost, rest)

        if total.lo > child.left.hi:
            return False

        if total.hi > child.left.lo:
            warn(
                "gas: a contract creation may run out of gas when its code is stored; "
                "this case is not explored",
                allow_duplicate=False,
            )
            ex.path.append(ULE(total.z3(), child.left.z3()))

        child.left = sub(child.left, total)
        child.reservoir = sub(child.reservoir, from_reservoir)
        child.state_from_left = add(child.state_from_left, rest)
        return True


DYNAMIC = {
    OP_MLOAD: GasModel._memory_access,
    OP_MSTORE: GasModel._memory_access,
    OP_MSTORE8: GasModel._memory_access,
    OP_RETURN: GasModel._memory_access,
    OP_REVERT: GasModel._memory_access,
    OP_SHA3: GasModel._sha3,
    OP_CALLDATACOPY: GasModel._copy,
    OP_CODECOPY: GasModel._copy,
    OP_RETURNDATACOPY: GasModel._copy,
    OP_MCOPY: GasModel._copy,
    OP_EXP: GasModel._exp,
    OP_BALANCE: GasModel._account,
    OP_EXTCODESIZE: GasModel._account,
    OP_EXTCODEHASH: GasModel._account,
    OP_EXTCODECOPY: GasModel._account,
    OP_SLOAD: GasModel._sload,
    OP_SSTORE: GasModel._sstore,
    OP_SELFDESTRUCT: GasModel._selfdestruct,
    OP_CREATE: GasModel._create,
    OP_CREATE2: GasModel._create,
}
for _opcode in range(OP_LOG0, OP_LOG4 + 1):
    DYNAMIC[_opcode] = GasModel._log
