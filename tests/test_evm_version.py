import pytest
from test_sevm import caller, mk_ex, this
from z3 import Solver, sat, unsat

from dolmos.__main__ import with_evm_version
from dolmos.config import ConfigSource, default_config
from dolmos.contract import decode_pair, decode_single
from dolmos.evm_version import (
    EVM_VERSIONS,
    LATEST_EVM_VERSION,
    evm_version_from_metadata,
    is_at_least,
    normalize_evm_version,
    unavailable_opcodes,
)
from dolmos.exceptions import DolmosException, InvalidOpcode, StackUnderflowError
from dolmos.sevm import SEVM
from dolmos.utils import EVM, int_of


def mk_sevm(fun_info, evm_version: str) -> SEVM:
    args = default_config().with_overrides(
        ConfigSource.command_line, evm_version=evm_version
    )
    return SEVM(args, fun_info)


def test_versions_are_ordered():
    assert EVM_VERSIONS.index("shanghai") < EVM_VERSIONS.index("cancun")
    assert LATEST_EVM_VERSION == "amsterdam"
    assert is_at_least("prague", "cancun")
    assert not is_at_least("shanghai", "cancun")


@pytest.mark.parametrize(
    "name, expected",
    [
        ("cancun", "cancun"),
        ("Cancun", "cancun"),
        ("tangerinewhistle", "tangerineWhistle"),
        ("merge", "paris"),
        ("unknown", None),
    ],
)
def test_normalize(name, expected):
    assert normalize_evm_version(name) == expected


def test_unavailable_opcodes():
    amsterdam = {EVM.SLOTNUM, EVM.DUPN, EVM.SWAPN, EVM.EXCHANGE}
    assert unavailable_opcodes("amsterdam") == frozenset()
    assert unavailable_opcodes("osaka") == amsterdam
    assert unavailable_opcodes("prague") == {EVM.CLZ} | amsterdam
    assert (
        unavailable_opcodes("shanghai")
        == {
            EVM.TLOAD,
            EVM.TSTORE,
            EVM.MCOPY,
            EVM.BLOBHASH,
            EVM.BLOBBASEFEE,
            EVM.CLZ,
        }
        | amsterdam
    )
    assert EVM.PUSH0 in unavailable_opcodes("paris")
    assert EVM.PUSH0 not in unavailable_opcodes("shanghai")
    assert EVM.BASEFEE in unavailable_opcodes("berlin")
    assert EVM.CHAINID in unavailable_opcodes("petersburg")
    assert EVM.CREATE2 in unavailable_opcodes("byzantium")
    assert EVM.REVERT in unavailable_opcodes("spuriousDragon")


def test_metadata():
    assert (
        evm_version_from_metadata({"metadata": {"settings": {"evmVersion": "paris"}}})
        == "paris"
    )
    assert evm_version_from_metadata({}) is None
    assert evm_version_from_metadata({"metadata": "not a dict"}) is None


def test_with_evm_version_from_metadata():
    args = with_evm_version(
        default_config(), {"metadata": {"settings": {"evmVersion": "shanghai"}}}
    )
    assert args.evm_version == "shanghai"


def test_with_evm_version_option_wins():
    cli = default_config().with_overrides(
        ConfigSource.command_line, evm_version="cancun"
    )
    args = with_evm_version(cli, {"metadata": {"settings": {"evmVersion": "paris"}}})
    assert args.evm_version == "cancun"


def test_with_evm_version_unknown_in_metadata():
    args = with_evm_version(
        default_config(), {"metadata": {"settings": {"evmVersion": "future"}}}
    )
    assert args.evm_version == ""  # falls back to the default fork


def test_unsupported_version_rejected(fun_info):
    with pytest.raises(DolmosException):
        mk_sevm(fun_info, "future")


@pytest.mark.parametrize(
    "hexcode, evm_version, valid",
    [
        ("5f00", "shanghai", True),  # PUSH0; STOP
        ("5f00", "paris", False),
        ("60015f5d00", "cancun", True),  # PUSH1 1; PUSH0; TSTORE; STOP
        ("60015f5d00", "shanghai", False),
        ("60011e00", "osaka", True),  # PUSH1 1; CLZ; STOP
        ("60011e00", "prague", False),
        ("4800", "london", True),  # BASEFEE; STOP
        ("4800", "berlin", False),
    ],
)
def test_opcode_availability(hexcode, evm_version, valid, fun_info, solver):
    sevm = mk_sevm(fun_info, evm_version)
    ex = mk_ex(
        bytes.fromhex(hexcode), sevm, solver, sevm.mk_storagedata(), caller, this
    )
    [out] = list(sevm.run(ex))
    error = out.context.output.error
    if valid:
        assert error is None
    else:
        assert isinstance(error, InvalidOpcode)


#
# Amsterdam (Glamsterdam)
#


def test_amsterdam_is_supported_but_not_default():
    from dolmos.evm_version import DEFAULT_EVM_VERSION

    assert LATEST_EVM_VERSION == "amsterdam"
    assert DEFAULT_EVM_VERSION == "osaka"
    assert normalize_evm_version("glamsterdam") == "amsterdam"
    assert normalize_evm_version("Amsterdam") == "amsterdam"
    assert unavailable_opcodes("amsterdam") == frozenset()
    assert unavailable_opcodes("osaka") == {
        EVM.SLOTNUM,
        EVM.DUPN,
        EVM.SWAPN,
        EVM.EXCHANGE,
    }


def test_default_version_is_not_amsterdam(fun_info):
    sevm = mk_sevm(fun_info, "")
    assert sevm.evm_version == "osaka"
    assert not sevm.eip7708
    assert not sevm.eip8246


def test_amsterdam_from_metadata():
    args = with_evm_version(
        default_config(), {"metadata": {"settings": {"evmVersion": "amsterdam"}}}
    )
    assert args.evm_version == "amsterdam"


def run_code(hexcode: str, evm_version: str, fun_info, solver):
    sevm = mk_sevm(fun_info, evm_version)
    ex = mk_ex(
        bytes.fromhex(hexcode), sevm, solver, sevm.mk_storagedata(), caller, this
    )
    [out] = list(sevm.run(ex))
    return out


def stack_of(out) -> list[int]:
    """the stack, from top to bottom"""
    return [int_of(x) for x in reversed(out.st.stack)]


@pytest.mark.parametrize(
    "x, expected",
    [
        (0x80, 17),
        (0xDB, 108),
        (0x00, 145),
        (0x5A, 235),
        (0xFF, 144),
        (0x5B, None),
        (0x60, None),
        (0x5F, None),
        (0x7F, None),
    ],
)
def test_decode_single(x, expected):
    assert decode_single(x) == expected


@pytest.mark.parametrize(
    "x, expected",
    [
        (0x9D, (2, 3)),
        (0x2F, (1, 19)),
        (0x50, (14, 16)),
        (0x51, (14, 15)),
        (0x00, (9, 16)),
        (0x8E, (1, 2)),
        (0x8F, (1, 29)),
        (0x52, None),
        (0x5B, None),
        (0x7F, None),
    ],
)
def test_decode_pair(x, expected):
    assert decode_pair(x) == expected


def test_decode_pair_range():
    pairs = {decode_pair(x) for x in range(256)} - {None}
    for n, m in pairs:
        assert 1 <= n <= 14
        assert n < m <= 30 - n
    # the encoding is a bijection on the valid immediates
    assert len(pairs) == 256 - (0x7F - 0x52 + 1)


# execution test vectors of EIP-8024
def test_dupn(fun_info, solver):
    out = run_code(
        "60016000808080808080808080808080808080e680", "amsterdam", fun_info, solver
    )
    assert out.context.output.error is None
    assert stack_of(out) == [1] + [0] * 16 + [1]


def test_swapn(fun_info, solver):
    out = run_code(
        "600160008080808080808080808080808080806002e780", "amsterdam", fun_info, solver
    )
    assert out.context.output.error is None
    assert stack_of(out) == [1] + [0] * 16 + [2]


def test_exchange_at_end_of_code(fun_info, solver):
    # the missing immediate reads as zero: EXCHANGE 9 16
    out = run_code(
        "600260008080808080600160008080808080808080e8", "amsterdam", fun_info, solver
    )
    assert out.context.output.error is None
    stack = stack_of(out)
    assert len(stack) == 17
    assert stack[-1] == 1  # bottom
    assert stack[9] == 2  # 10th from the top
    assert sum(stack) == 3


def test_exchange(fun_info, solver):
    out = run_code("600060016002e88e", "amsterdam", fun_info, solver)
    assert out.context.output.error is None
    assert stack_of(out) == [2, 0, 1]


def test_exchange_deep(fun_info, solver):
    out = run_code(
        "600080808080808080808080808080808080808080808080808080808060016002e88f",
        "amsterdam",
        fun_info,
        solver,
    )
    assert out.context.output.error is None
    assert stack_of(out) == [2] + [0] * 28 + [1]


def test_exchange_then_continue(fun_info, solver):
    # PUSH1 0; DUP1; DUP1; EXCHANGE 1 2; ISZERO: the immediate is skipped
    out = run_code("60008080e88e15", "amsterdam", fun_info, solver)
    assert out.context.output.error is None
    assert stack_of(out) == [1, 0, 0]


def test_immediate_jumpdest_is_still_a_jumpdest(fun_info, solver):
    # PUSH1 4; JUMP; INVALID_DUPN; JUMPDEST
    out = run_code("600456e65b", "amsterdam", fun_info, solver)
    assert out.context.output.error is None


@pytest.mark.parametrize(
    "hexcode, error",
    [
        ("e75b", InvalidOpcode),  # invalid immediate
        ("e852", InvalidOpcode),
        ("e6605b", InvalidOpcode),
        ("6000808080808080808080808080808080e680", StackUnderflowError),  # 16 items
    ],
)
def test_eip8024_exceptional_halt(hexcode, error, fun_info, solver):
    out = run_code(hexcode, "amsterdam", fun_info, solver)
    assert isinstance(out.context.output.error, error)


@pytest.mark.parametrize("hexcode", ["e680", "e780", "e88e", "4b00"])
def test_amsterdam_opcodes_invalid_before(hexcode, fun_info, solver):
    out = run_code(hexcode, "osaka", fun_info, solver)
    assert isinstance(out.context.output.error, InvalidOpcode)


def check_on_path(out, cond):
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(cond)
    return solver.check()


def test_slotnum(fun_info, solver):
    out = run_code("4b00", "amsterdam", fun_info, solver)
    assert out.context.output.error is None
    [slot] = out.st.stack
    # any uint64 (not checked with the solver of the path, which has a 1ms timeout)
    slot = slot.as_z3()
    assert check_on_path(out, slot == 123456) == sat
    assert check_on_path(out, slot == 2**64) == unsat
