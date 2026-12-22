# Copyright 2026 Quantova Inc
# SPDX-License-Identifier: Apache-2.0 OR MIT

import json
import os
import sys

try:
    import quantova_qcore as qcore
except ModuleNotFoundError:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "python"))
    import quantova_qcore as qcore

failures = 0

def ok(label, cond):
    global failures
    if cond:
        print("  ok   " + label)
    else:
        failures += 1
        print("  FAIL " + label)

LOCAL_CHAIN_ID = qcore.local_chain_id()
MAINNET_CHAIN_ID = qcore.mainnet_chain_id()
TESTNET_CHAIN_ID = qcore.testnet_chain_id()

UNSIGNED_TAIL_HEX = 2 * (1 + 8 + 3309)


def unsigned(tx_hex):
    return tx_hex[:len(tx_hex) - UNSIGNED_TAIL_HEX]

def main():
    seed = bytearray.fromhex("0b" * 32)
    target = qcore.address(seed, 1)

    plain = json.loads(qcore.sign_call(seed, 0, target, "", 3, 21000, 500, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    payable = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 0, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a payable call with no value on the local chain matches a plain call",
       unsigned(payable["tx_hex"]) == unsigned(plain["tx_hex"]))

    unpaid = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 0, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    paid = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 4200, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a nonzero value changes the signed bytes", unsigned(unpaid["tx_hex"]) != unsigned(paid["tx_hex"]))

    on_local = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 0, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    on_mainnet = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 0, MAINNET_CHAIN_ID, 300, 500, 0, "ab" * 32))
    on_testnet = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 0, TESTNET_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a different chain id changes the signed bytes", unsigned(on_local["tx_hex"]) != unsigned(on_mainnet["tx_hex"]))
    ok("mainnet and testnet chain ids sign to different bytes", unsigned(on_mainnet["tx_hex"]) != unsigned(on_testnet["tx_hex"]))

    upper = json.loads(qcore.sign_payable_call(seed, 0, target, "", 3, 21000, 500, 10, TESTNET_CHAIN_ID, 300, 500, 0, "ab" * 32))
    lower = json.loads(qcore.sign_payable_call(seed, 0, target.lower(), "", 3, 21000, 500, 10, TESTNET_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("the target address case never changes the signed bytes", unsigned(upper["tx_hex"]) == unsigned(lower["tx_hex"]))
    ok("the from field renders as an uppercase Q1 address", upper["from"].startswith("Q1"))

    for bad in ("not an address", "", "Q1zzzz", target[:-1] + ("q" if target[-1] != "q" else "p")):
        threw = False
        try:
            qcore.sign_payable_call(seed, 0, bad, "", 3, 21000, 500, 0, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32)
        except ValueError:
            threw = True
        ok(f"a malformed target is refused: {bad!r}", threw)

    def refusal(fn):
        try:
            fn()
        except ValueError as err:
            return str(err)
        return None

    ok("every call pays the one locked fee whatever its meter",
       qcore.vm_call_fee(500, 21000) == 500 and qcore.vm_call_fee(500, 1210) == 500
       and qcore.vm_call_fee(500, 1) == 500 and qcore.vm_call_fee(500, 12_500_000) == 500)
    low = refusal(lambda: qcore.sign_call(seed, 0, target, "", 3, 1209, 500, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a meter limit below 1210 is refused", low is not None and "meter limit" in low)
    high = refusal(lambda: qcore.sign_payable_call(
        seed, 0, target, "", 3, 12_500_001, qcore.vm_call_fee(500, 12_500_001), 0, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a meter limit above 12500000 is refused", high is not None and "meter limit" in high)
    ceiling = json.loads(qcore.sign_call(
        seed, 0, target, "", 3, 12_500_000, qcore.vm_call_fee(500, 12_500_000), LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("the chain meter ceiling signs", bool(ceiling["tx_hex"]))
    big = refusal(lambda: qcore.sign_call(
        seed, 0, target, "00" * (128 * 1024 + 1), 3, 21000, 500, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("call arguments above 128 KiB are refused", big is not None and "byte cap" in big)
    cheap = refusal(lambda: qcore.sign_call(seed, 0, target, "", 3, 21000, 499, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a fee below the locked fee is refused", cheap is not None and "below" in cheap)
    dear = refusal(lambda: qcore.sign_call(seed, 0, target, "", 3, 21000, 9000, LOCAL_CHAIN_ID, 300, 500, 0, "ab" * 32))
    ok("a fee above the locked fee is refused", dear is not None and "above" in dear)
    forever = refusal(lambda: qcore.sign_call(seed, 0, target, "", 3, 21000, 500, LOCAL_CHAIN_ID, 0, 500, 0, "ab" * 32))
    ok("a deadline of zero is refused", forever is not None and "never expires" in forever)
    ok("the testnet chain id follows the testnet network",
       qcore.local_chain_id() == qcore.chain_id_from_name(qcore.Network.testnet().chain_id))
    capped = refusal(lambda: qcore.check_valid_until(1000 + 3600 + 1, 1000))
    ok("a deadline more than 3600 blocks past the head is refused",
       capped is not None and refusal(lambda: qcore.check_valid_until(1000 + 3600, 1000)) is None)

    if failures > 0:
        print("\npayable: " + str(failures) + " checks failed")
        sys.exit(1)
    print("\npayable: all cases passed")

if __name__ == "__main__":
    main()
