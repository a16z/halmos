"""
Semantics that change with Amsterdam, the execution layer of the Glamsterdam upgrade:
ETH transfer logs (EIP-7708) and SELFDESTRUCT without burn (EIP-8246).

The opcodes of the fork (SLOTNUM, DUPN, SWAPN, EXCHANGE) are in test_evm_version.py.
"""

import pytest
from z3 import BitVecSort, BitVecVal, K, Solver, Store, simplify, unsat

from dolmos.__main__ import mk_block
from dolmos.bytevec import ByteVec
from dolmos.config import ConfigSource, default_config
from dolmos.exceptions import Revert
from dolmos.mapper import BuildOut
from dolmos.sevm import (
    SEVM,
    SYSTEM_ADDRESS,
    TRANSFER_LOG_TOPIC,
    CallContext,
    Contract,
    EventLog,
    Message,
    Path,
    int_of,
)
from dolmos.utils import EVM

THIS = 0xAAAA
OTHER = 0xBBBB
SENDER = 0xCCCC
INITIAL_BALANCE = 100


@pytest.fixture(autouse=True)
def empty_build_out(monkeypatch):
    """contract creations look the new code up in the build output"""
    build_out = BuildOut()
    for attr in ("_build_out_map_reverse", "_build_out_map_code", "_vyper_code"):
        monkeypatch.setattr(build_out, attr, None)
    monkeypatch.setattr(build_out, "_build_out_map", {})


def addr(n: int):
    return BitVecVal(n, 160)


def run(hexcode: str, evm_version: str, fun_info, solver, extra_code=None):
    args = default_config().with_overrides(
        ConfigSource.command_line, evm_version=evm_version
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

    balance = Store(
        K(BitVecSort(160), BitVecVal(0, 256)), this, BitVecVal(INITIAL_BALANCE, 256)
    )

    message = Message(
        target=this,
        caller=addr(SENDER),
        origin=addr(SENDER),
        value=BitVecVal(0, 256),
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
        path=Path(solver),
    )
    [out] = list(sevm.run(ex))
    assert out.context.output.error is None
    return out


def balance_of(ex, address) -> int:
    return int_of(simplify(ex.balance_of(address)))


def assert_transfer_log(log, sender: int, to: int, value: int) -> None:
    assert isinstance(log, EventLog)
    assert int_of(log.address) == int_of(SYSTEM_ADDRESS)
    assert len(log.topics) == 3
    assert int_of(log.topics[0]) == int_of(TRANSFER_LOG_TOPIC)
    assert log.topics[1].size == 256
    assert int_of(log.topics[1]) == sender
    assert int_of(log.topics[2]) == to
    assert len(log.data) == 32
    assert int_of(log.data.get_word(0)) == value


def call_with_value(to: int, value: int) -> str:
    """CALL(gas=0, to, value, no input, no output); STOP"""
    return f"600060006000600060{value:02x}61{to:04x}6000f100"


#
# EIP-7708: ETH transfers emit a log
#


def test_call_to_account_without_code(fun_info, solver):
    out = run(call_with_value(OTHER, 5), "amsterdam", fun_info, solver)

    [subcall] = out.context.subcalls()
    [log] = subcall.logs()
    assert_transfer_log(log, THIS, OTHER, 5)
    assert not list(out.context.logs())
    assert balance_of(out, addr(OTHER)) == 5


def test_no_transfer_log_before_amsterdam(fun_info, solver):
    out = run(call_with_value(OTHER, 5), "osaka", fun_info, solver)

    [subcall] = out.context.subcalls()
    assert not list(subcall.logs())
    assert balance_of(out, addr(OTHER)) == 5


def test_no_transfer_log_for_zero_value(fun_info, solver):
    out = run(call_with_value(OTHER, 0), "amsterdam", fun_info, solver)

    [subcall] = out.context.subcalls()
    assert not list(subcall.logs())


def test_no_transfer_log_for_self_transfer(fun_info, solver):
    out = run(call_with_value(THIS, 5), "amsterdam", fun_info, solver)

    logs = [log for subcall in out.context.subcalls() for log in subcall.logs()]
    assert not logs


def test_transfer_log_precedes_the_logs_of_the_callee(fun_info, solver):
    # callee: LOG0 with no data; STOP
    callee = "60006000a000"
    out = run(call_with_value(OTHER, 5), "amsterdam", fun_info, solver, {OTHER: callee})

    [subcall] = out.context.subcalls()
    assert subcall.output.error is None
    transfer, emitted = subcall.logs()
    assert_transfer_log(transfer, THIS, OTHER, 5)
    assert int_of(emitted.address) == OTHER


def test_transfer_log_is_dropped_with_a_reverted_call(fun_info, solver):
    # callee: REVERT with no data
    callee = "60006000fd"
    out = run(call_with_value(OTHER, 5), "amsterdam", fun_info, solver, {OTHER: callee})

    # the log belongs to the reverted frame, not to the caller
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, Revert)
    [log] = subcall.logs()
    assert_transfer_log(log, THIS, OTHER, 5)
    assert not list(out.context.logs())
    assert balance_of(out, addr(OTHER)) == 0


def test_create_with_value(fun_info, solver):
    # CREATE(value=7, empty initcode); STOP
    out = run("600060006007f000", "amsterdam", fun_info, solver)

    new_addr = int_of(out.st.stack[-1])
    assert new_addr != 0
    [subcall] = out.context.subcalls()
    [log] = subcall.logs()
    assert_transfer_log(log, THIS, new_addr, 7)


def test_selfdestruct_to_another_account(fun_info, solver):
    # PUSH2 OTHER; SELFDESTRUCT
    out = run(f"61{OTHER:04x}ff", "amsterdam", fun_info, solver)

    [log] = out.context.logs()
    assert_transfer_log(log, THIS, OTHER, INITIAL_BALANCE)
    assert balance_of(out, addr(OTHER)) == INITIAL_BALANCE


def test_selfdestruct_to_itself_emits_no_log(fun_info, solver):
    # ADDRESS; SELFDESTRUCT
    out = run("30ff", "amsterdam", fun_info, solver)

    assert not list(out.context.logs())
    assert balance_of(out, addr(THIS)) == INITIAL_BALANCE


#
# EIP-8246: SELFDESTRUCT no longer burns the balance
#

# stores the initcode `ADDRESS; SELFDESTRUCT` in memory, then CREATE(value=7); STOP:
# the new account self-destructs to itself in the transaction that creates it
CREATE_AND_SELFDESTRUCT_TO_SELF = "6130ff6000526002601e6007f000"


@pytest.mark.parametrize("evm_version, remaining", [("osaka", 0), ("amsterdam", 7)])
def test_selfdestruct_burn(evm_version, remaining, fun_info, solver):
    out = run(CREATE_AND_SELFDESTRUCT_TO_SELF, evm_version, fun_info, solver)

    new_addr = out.st.stack[-1]
    assert int_of(new_addr) != 0

    # the account is deleted either way; its balance is only burnt before Amsterdam
    # not checked with the solver of the path, which has a 1ms timeout
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(out.balance_of(new_addr) != remaining)
    assert solver.check() == unsat
    assert balance_of(out, addr(THIS)) == INITIAL_BALANCE - 7
