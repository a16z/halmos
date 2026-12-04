"""
Metered gas model (--gas-model metered): costs of the instructions, calls, out of gas,
and the state gas of Amsterdam (EIP-8037, EIP-8038).
"""

import pytest
from z3 import (
    UGE,
    ULT,
    BitVec,
    BitVecSort,
    BitVecVal,
    Implies,
    K,
    Not,
    Solver,
    Store,
    unsat,
)

from dolmos.__main__ import mk_block, mk_solver
from dolmos.bytevec import ByteVec
from dolmos.config import ConfigSource, default_config
from dolmos.exceptions import DolmosException, OutOfGasError
from dolmos.gas import (
    AMSTERDAM_SCHEDULE,
    BERLIN_SCHEDULE,
    Amount,
    add,
    all_but_one_64th,
    amount,
    ite,
    minimum,
    parse_gas_params,
    schedule_for,
    sub,
)
from dolmos.mapper import BuildOut
from dolmos.sevm import SEVM, CallContext, Contract, Message, Path, int_of
from dolmos.utils import EVM

THIS = 0xAAAA
OTHER = 0xBBBB
SENDER = 0xCCCC
LIMIT = 1_000_000

# the value of the transaction is symbolic: a way to get a symbolic word on the stack
VALUE = BitVec("msg_value", 256)

STATE_SET = 64 * 1530  # state gas of a new storage slot (EIP-8037)
STATE_ACCOUNT = 120 * 1530  # state gas of a new account


@pytest.fixture(autouse=True)
def empty_build_out(monkeypatch):
    """contract creations look the new code up in the build output"""
    build_out = BuildOut()
    for attr in ("_build_out_map_reverse", "_build_out_map_code", "_vyper_code"):
        monkeypatch.setattr(build_out, attr, None)
    monkeypatch.setattr(build_out, "_build_out_map", {})


def addr(n: int):
    return BitVecVal(n, 160)


def iter_run(
    hexcode: str,
    fun_info,
    evm_version: str = "osaka",
    extra_code=None,
    tx_gas_limit: int = LIMIT,
    **options,
):
    args = default_config().with_overrides(
        ConfigSource.command_line,
        evm_version=evm_version,
        gas_model="metered",
        tx_gas_limit=tx_gas_limit,
        **options,
    )
    sevm = SEVM(args, fun_info)

    this = addr(THIS)
    bytecode = Contract.from_hexcode(hexcode)
    code = {this: bytecode}
    storage = {this: sevm.mk_storagedata()}
    transient_storage = {this: sevm.mk_storagedata()}
    for address, other_hexcode in (extra_code or {}).items():
        code[addr(address)] = Contract.from_hexcode(other_hexcode)
        storage[addr(address)] = sevm.mk_storagedata()
        transient_storage[addr(address)] = sevm.mk_storagedata()

    balance = Store(K(BitVecSort(160), BitVecVal(0, 256)), this, BitVecVal(100, 256))

    message = Message(
        target=this,
        caller=addr(SENDER),
        origin=addr(SENDER),
        value=VALUE,
        data=ByteVec(),
        call_scheme=EVM.CALL,
    )

    ex = sevm.mk_exec(
        code=code,
        storage=storage,
        transient_storage=transient_storage,
        balance=balance,
        block=mk_block(),
        context=CallContext(message),
        pgm=bytecode,
        path=Path(mk_solver(args)),
    )
    # the paths share their solver: the conditions of a path can only be checked
    # when it is yielded, before the next one is explored
    yield from sevm.run(ex)


def run_all(hexcode: str, fun_info, *args, **kwargs):
    return list(iter_run(hexcode, fun_info, *args, **kwargs))


def run(hexcode: str, fun_info, *args, **kwargs):
    [out] = run_all(hexcode, fun_info, *args, **kwargs)
    return out


def holds(out, cond) -> bool:
    """whether the condition holds on the path (the solver of the path has a timeout)"""
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(Not(cond))
    return solver.check() == unsat


def used(out, limit: int = LIMIT) -> int:
    """execution gas used by the top-level frame"""
    left = out.context.gas.left
    assert left.is_concrete
    return limit - left.term


def top(out) -> int:
    return int_of(out.st.stack[-1])


def push(n: int, size: int = 1) -> str:
    return f"{0x5F + size:02x}{n:0{2 * size}x}"


def call(to: int, gas: str, value: int = 0, opcode: str = "f1") -> str:
    """CALL with no input and no output; `gas` is the code that pushes the gas"""
    value_arg = "" if opcode in ("f4", "fa") else push(value)
    return f"6000600060006000{value_arg}{push(to, 2)}{gas}{opcode}"


#
# amounts
#


def test_amounts():
    x = Amount(BitVec("x", 256), 10, 20)
    assert add(amount(1), amount(2)) == amount(3)
    assert sub(amount(5), amount(2)) == amount(3)
    assert all_but_one_64th(amount(6400)) == amount(6300)

    assert (add(x, amount(5)).lo, add(x, amount(5)).hi) == (15, 25)
    assert (sub(amount(100), x).lo, sub(amount(100), x).hi) == (80, 90)
    assert minimum(x, amount(5)) == amount(5)
    assert minimum(x, amount(30)) is x
    assert (minimum(x, amount(15)).lo, minimum(x, amount(15)).hi) == (10, 15)

    cond = BitVec("c", 256) == 0
    choice = ite(cond, amount(100), amount(2600))
    assert (choice.lo, choice.hi) == (100, 2600)
    assert ite(True, amount(1), amount(2)) == amount(1)
    assert ite(cond, amount(7), amount(7)) == amount(7)


def test_schedules():
    assert schedule_for("osaka") is not None
    assert schedule_for("berlin") == BERLIN_SCHEDULE
    assert schedule_for("amsterdam") == AMSTERDAM_SCHEDULE
    assert AMSTERDAM_SCHEDULE.state_storage_set == STATE_SET
    assert AMSTERDAM_SCHEDULE.state_new_account == STATE_ACCOUNT
    assert BERLIN_SCHEDULE.state_storage_set == 0

    with pytest.raises(DolmosException):
        schedule_for("istanbul")


def test_gas_params():
    assert parse_gas_params("") == {}
    assert parse_gas_params("cost_per_state_byte=1174, cold-account-access=0xbb8") == {
        "cost_per_state_byte": 1174,
        "cold_account_access": 3000,
    }
    schedule = schedule_for("amsterdam", "cost_per_state_byte=1000")
    assert schedule.state_storage_set == 64000

    for invalid in ("unknown=1", "create", "create=abc", "create=-1"):
        with pytest.raises(DolmosException):
            parse_gas_params(invalid)


#
# instructions
#


def test_not_metered_by_default(fun_info):
    args = default_config()
    assert args.gas_model == "symbolic"
    sevm = SEVM(args, fun_info)
    assert sevm.gas is None


@pytest.mark.parametrize(
    "hexcode, expected",
    [
        ("6001600201", 3 + 3 + 3),  # PUSH1; PUSH1; ADD
        ("5a", 2),  # GAS
        ("5b", 1),  # JUMPDEST
        ("6001600052", 3 + 3 + 3 + 3),  # MSTORE: one word of memory
        ("600160005260016000 52", 3 + 3 + 3 + 3 + 3 + 3 + 3),  # no new expansion
        ("600161040052", 3 + 3 + 3 + (3 * 33 + 33 * 33 // 512)),  # 33 words
        ("60006000 20", 3 + 3 + 30),  # SHA3 of nothing
        ("60406000 20", 3 + 3 + 30 + 6 * 2 + 3 * 2),  # SHA3 of two words
        ("6002600a0a", 3 + 3 + 10 + 50),  # EXP with a one-byte exponent
        ("610100600a0a", 3 + 3 + 10 + 100),  # two-byte exponent
        ("60006000a0", 3 + 3 + 375),  # LOG0
        ("600160206000a1", 3 * 3 + 750 + 8 * 32 + 3),  # LOG1 of one word
        ("600054", 3 + 2100),  # cold SLOAD
        ("600054600054", 3 + 2100 + 3 + 100),  # then warm
        ("3031", 2 + 100),  # BALANCE of the executing account: warm
        (f"{push(OTHER, 2)}31", 3 + 2600),  # cold account
        (f"{push(OTHER, 2)}31{push(OTHER, 2)}3b", 3 + 2600 + 3 + 100),  # then warm
        ("600131", 3 + 100),  # precompiles are warm
        ("6001600055", 3 + 3 + 22100),  # SSTORE: cold, zero to nonzero
        ("6000600055", 3 + 3 + 2100 + 100),  # cold, no change
        ("60016000556002600055", 6 + 22100 + 6 + 100),  # second write: dirty slot
        ("600054506001600055", 3 + 2100 + 2 + 6 + 20000),  # warmed by the SLOAD
        ("60006000f3", 6),  # RETURN of nothing
        ("60206000fd", 6 + 3),  # REVERT of one word
    ],
)
def test_instruction_costs(hexcode, expected, fun_info):
    out = run(hexcode.replace(" ", "") + "00", fun_info)
    assert used(out) == expected


def test_gas_opcode(fun_info):
    out = run("5a5a00", fun_info)
    assert [int_of(x) for x in out.st.stack] == [LIMIT - 2, LIMIT - 4]


def test_out_of_gas(fun_info):
    out = run("600160020100", fun_info, tx_gas_limit=8)
    assert isinstance(out.context.output.error, OutOfGasError)

    out = run("600160020100", fun_info, tx_gas_limit=9)
    assert out.context.output.error is None


def test_sstore_needs_more_than_the_stipend(fun_info):
    # EIP-2200: SSTORE fails with 2300 gas left or less, whatever its cost
    out = run("6000600055", fun_info, tx_gas_limit=6 + 2300)
    assert isinstance(out.context.output.error, OutOfGasError)


def test_symbolic_sstore(fun_info):
    # SSTORE of a symbolic value: the cost depends on whether it is zero
    [out] = run_all("3460005500", fun_info)
    left = out.context.gas.left
    assert not left.is_concrete
    assert left.lo == LIMIT - 2 - 3 - 22100
    assert left.hi == LIMIT - 2 - 3 - 2200
    z = left.z3()
    assert holds(out, Implies(VALUE == 0, z == LIMIT - 5 - 2200))
    assert holds(out, Implies(VALUE != 0, z == LIMIT - 5 - 22100))


#
# calls
#

# callee: PUSH1 0; SLOAD; STOP
SLOAD_CALLEE = "60005400"
SLOAD_CALLEE_COST = 3 + 2100

# cost of the caller around the call: seven pushes
PUSHES = 5 * 3 + 3 + 3


def test_call_with_enough_gas(fun_info):
    code = call(OTHER, push(3000, 2)) + "00"
    out = run(code, fun_info, extra_code={OTHER: SLOAD_CALLEE})

    assert top(out) == 1
    assert used(out) == PUSHES + 2600 + SLOAD_CALLEE_COST

    [subcall] = out.context.subcalls()
    assert subcall.gas.left == amount(3000 - SLOAD_CALLEE_COST)


def test_call_without_enough_gas(fun_info):
    code = call(OTHER, push(2000, 2)) + "00"
    out = run(code, fun_info, extra_code={OTHER: SLOAD_CALLEE})

    # the callee runs out of gas: the call fails, and the gas given to it is spent
    assert top(out) == 0
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, OutOfGasError)
    assert used(out) == PUSHES + 2600 + 2000


def test_reverted_call_gives_its_gas_back(fun_info):
    # callee: PUSH1 0; PUSH1 0; REVERT
    code = call(OTHER, push(3000, 2)) + "00"
    out = run(code, fun_info, extra_code={OTHER: "60006000fd"})

    assert top(out) == 0
    assert used(out) == PUSHES + 2600 + 6


def test_all_but_one_64th(fun_info):
    # CALL with all the gas (GAS as the gas argument)
    code = call(OTHER, "5a") + "00"
    out = run(code, fun_info, extra_code={OTHER: "00"})

    [subcall] = out.context.subcalls()
    before = LIMIT - (6 * 3 + 2) - 2600
    assert subcall.gas.left == amount(before - before // 64)
    assert used(out) == 6 * 3 + 2 + 2600


def test_stipend(fun_info):
    # CALL with value and no gas: the callee has the 2300 stipend
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info, extra_code={OTHER: "5a00"})

    assert top(out) == 1
    [subcall] = out.context.subcalls()
    assert subcall.gas.left == amount(2300 - 2)
    # the caller pays for the value, and gets the unused stipend
    assert used(out) == 7 * 3 + 2600 + 9000 - 2298


def test_stipend_is_not_enough_to_write(fun_info):
    # callee: PUSH1 1; PUSH1 0; SSTORE; STOP
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info, extra_code={OTHER: "600160005500"})

    assert top(out) == 0
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, OutOfGasError)


def test_value_to_a_new_account(fun_info):
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info)

    assert top(out) == 1
    # cold access, value, new account; the stipend comes back
    assert used(out) == 7 * 3 + 2600 + 9000 + 25000 - 2300


def test_call_to_precompile(fun_info):
    # identity, with no input: 15 gas
    out = run(call(4, push(100)) + "00", fun_info)
    assert top(out) == 1
    assert used(out) == 7 * 3 + 100 + 15

    # not enough gas for the precompile: the call fails and its gas is spent
    out = run(call(4, push(14)) + "00", fun_info)
    assert top(out) == 0
    assert used(out) == 7 * 3 + 100 + 14


def test_staticcall_and_delegatecall(fun_info):
    for opcode in ("fa", "f4"):
        code = call(OTHER, push(3000, 2), opcode=opcode) + "00"
        out = run(code, fun_info, extra_code={OTHER: "5a00"})
        assert top(out) == 1
        assert used(out) == 6 * 3 + 2600 + 2


def test_symbolic_gas_argument(fun_info):
    # CALL(gas = msg.value): the call succeeds iff the gas covers the callee
    code = call(OTHER, "34") + "00"
    results = set()
    for out in iter_run(code, fun_info, extra_code={OTHER: SLOAD_CALLEE}):
        results.add(top(out))
        if top(out) == 1:
            # the path of the success excludes the gas amounts that are too small
            assert holds(out, UGE(VALUE, SLOAD_CALLEE_COST))
            assert used(out) == 6 * 3 + 2 + 2600 + SLOAD_CALLEE_COST
        else:
            assert holds(out, ULT(VALUE, SLOAD_CALLEE_COST))
            [subcall] = out.context.subcalls()
            assert isinstance(subcall.output.error, OutOfGasError)

    assert results == {0, 1}


def test_create(fun_info):
    # CREATE with empty initcode
    out = run("600060006000f000", fun_info)
    assert top(out) != 0
    assert used(out) == 3 * 3 + 32000


def test_create_pays_for_the_code(fun_info):
    # initcode: PUSH1 0x20; PUSH1 0; RETURN (32 zero bytes of code)
    initcode = "60206000f3"
    code = f"64{initcode}600052" + "6005601b6000f0" + "00"
    out = run(code, fun_info)

    assert top(out) != 0
    creation = 3 + 3 + 3 + 3 + 3 * 3 + 32000 + 2  # MSTORE, CREATE, one word of initcode
    assert used(out) == creation + (3 + 3 + 3) + 200 * 32


#
# Amsterdam: EIP-8038 and EIP-8037
#

BIG_LIMIT = 2**24 + 300_000  # 300000 gas in the state gas reservoir


def test_amsterdam_access_costs(fun_info):
    out = run(f"{push(OTHER, 2)}3100", fun_info, "amsterdam")
    assert used(out) == 3 + 3000

    # EXTCODESIZE pays an additional warm access
    out = run(f"{push(OTHER, 2)}3b00", fun_info, "amsterdam")
    assert used(out) == 3 + 3000 + 100


def test_reservoir(fun_info):
    out = run("00", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    meter = out.context.gas
    assert meter.left == amount(2**24)
    assert meter.reservoir == amount(300_000)

    # no reservoir before Amsterdam, or under the limit
    out = run("00", fun_info, "osaka", tx_gas_limit=BIG_LIMIT)
    assert out.context.gas.left == amount(BIG_LIMIT)
    assert out.context.gas.reservoir == amount(0)

    out = run("00", fun_info, "amsterdam")
    assert out.context.gas.left == amount(LIMIT)
    assert out.context.gas.reservoir == amount(0)


def test_new_slot_is_paid_from_the_reservoir(fun_info):
    out = run("600160005500", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    meter = out.context.gas
    assert meter.left == amount(2**24 - 6 - 2100 - 10000)
    assert meter.reservoir == amount(300_000 - STATE_SET)
    assert meter.state_from_left == amount(0)


def test_new_slot_is_paid_from_the_gas_left_without_reservoir(fun_info):
    out = run("600160005500", fun_info, "amsterdam")

    meter = out.context.gas
    assert meter.left == amount(LIMIT - 6 - 2100 - 10000 - STATE_SET)
    assert meter.state_from_left == amount(STATE_SET)


def test_gasleft_can_increase(fun_info):
    # SSTORE(0, 1); GAS; SSTORE(0, 0); GAS: clearing the slot gives the state gas back
    out = run("60016000555a60006000555a00", fun_info, "amsterdam")

    first, second = (int_of(x) for x in out.st.stack)
    assert first == LIMIT - 6 - 12100 - STATE_SET - 2
    assert second == first - 6 - 100 + STATE_SET - 2
    assert second > first
    assert out.context.gas.state_from_left == amount(0)

    # not before Amsterdam
    out = run("60016000555a60006000555a00", fun_info, "osaka")
    first, second = (int_of(x) for x in out.st.stack)
    assert second < first


def test_gas_does_not_see_the_reservoir(fun_info):
    out = run("5a00", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    assert top(out) == 2**24 - 2


WRITER = "600160005500"  # PUSH1 1; PUSH1 0; SSTORE; STOP
WRITER_COST = 6 + 2100 + 10000


def test_reservoir_is_passed_whole_to_the_callee(fun_info):
    # the callee gets 20000 gas: enough to execute, not to pay the state gas
    code = call(OTHER, push(20000, 2)) + "00"

    # with a reservoir, the state gas of the callee is paid from it
    out = run(
        code, fun_info, "amsterdam", extra_code={OTHER: WRITER}, tx_gas_limit=BIG_LIMIT
    )
    assert top(out) == 1
    assert out.context.gas.reservoir == amount(300_000 - STATE_SET)
    assert used(out, 2**24) == PUSHES + 3000 + WRITER_COST

    # without it, the callee runs out of gas
    out = run(code, fun_info, "amsterdam", extra_code={OTHER: WRITER})
    assert top(out) == 0
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, OutOfGasError)
    assert used(out) == PUSHES + 3000 + 20000


def test_state_gas_of_a_reverted_callee_comes_back(fun_info):
    # callee: SSTORE(0, 1); REVERT
    callee = "600160005560006000fd"
    code = call(OTHER, push(20000, 2)) + "00"
    out = run(
        code, fun_info, "amsterdam", extra_code={OTHER: callee}, tx_gas_limit=BIG_LIMIT
    )

    assert top(out) == 0
    assert out.context.gas.reservoir == amount(300_000)
    assert used(out, 2**24) == PUSHES + 3000 + WRITER_COST + 6


def test_state_gas_paid_by_the_callee_from_its_gas(fun_info):
    # no reservoir, and enough gas for the callee to pay the state gas itself
    code = call(OTHER, push(200_000, 3)) + "00"
    out = run(code, fun_info, "amsterdam", extra_code={OTHER: WRITER})

    assert top(out) == 1
    meter = out.context.gas
    assert used(out) == PUSHES + 3000 + WRITER_COST + STATE_SET
    # the caller now owes it, if the slot is cleared later in the transaction
    assert meter.state_from_left == amount(STATE_SET)


def test_amsterdam_create(fun_info):
    out = run("600060006000f000", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    assert top(out) != 0
    assert used(out, 2**24) == 3 * 3 + 12000
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT)


def test_amsterdam_value_to_a_new_account(fun_info):
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) == 1
    assert used(out, 2**24) == 7 * 3 + 3000 + 11300 - 2300
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT)


def test_no_state_gas_with_a_zero_cost_per_state_byte(fun_info):
    out = run("600160005500", fun_info, "amsterdam", gas_params="cost_per_state_byte=0")
    assert used(out) == 6 + 2100 + 10000


def test_amsterdam_create_pays_for_the_code(fun_info):
    # initcode: PUSH1 0x20; PUSH1 0; RETURN (32 zero bytes of code)
    initcode = "60206000f3"
    code = f"64{initcode}600052" + "6005601b6000f0" + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) != 0
    creation = 3 + 3 + 3 + 3 + 3 * 3 + 12000 + 2
    # hashing the code is execution gas, storing it is state gas
    assert used(out, 2**24) == creation + (3 + 3 + 3) + 6
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT - 1530 * 32)


def test_failed_creation_gives_the_state_gas_back(fun_info):
    # initcode: PUSH1 0; PUSH1 0; REVERT
    initcode = "60006000fd"
    code = f"64{initcode}600052" + "6005601b6000f0" + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) == 0
    assert out.context.gas.reservoir == amount(300_000)


def test_branches_keep_their_own_gas(fun_info):
    # JUMPI on a symbolic condition: one more JUMPDEST on the taken branch
    #   CALLVALUE; PUSH1 6; JUMPI; STOP; INVALID; JUMPDEST; JUMPDEST; STOP
    lefts = set()
    for out in iter_run("3460065700fe5b5b00", fun_info):
        assert out.context.output.error is None
        lefts.add(used(out))
    assert lefts == {2 + 3 + 10, 2 + 3 + 10 + 1 + 1}


def test_gas_of_each_transaction(fun_info):
    # the meter of a frame is not shared between the paths that branch from it
    [first] = run_all("5a00", fun_info)
    [second] = run_all("5a5a00", fun_info)
    assert used(first) == 2
    assert used(second) == 4
