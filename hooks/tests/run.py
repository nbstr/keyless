#!/usr/bin/env python3
"""Run the whole battery. Exit 0 only when every layer is green.

    python3 tests/run.py              contract + fail-open + adversarial + latency
    python3 tests/run.py --fast       skip latency (it spends ~4s timing)

Never pipe this into `tail` when you intend to read the result: a pipeline exits
with its LAST stage's status and `tail` always succeeds, so a failing battery
reports success. Redirect to a file and read `$?` separately.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
import test_act_not_word  # noqa: E402
import test_allow_list_remedy  # noqa: E402
import test_clobber  # noqa: E402
import test_adversarial  # noqa: E402
import test_contract  # noqa: E402
import test_contract_agent_stores  # noqa: E402
import test_contract_dest  # noqa: E402
import test_contract_env  # noqa: E402
import test_contract_file_read  # noqa: E402
import test_contract_heredoc  # noqa: E402
import test_contract_vault  # noqa: E402
import test_contract_write  # noqa: E402
import test_cwd_walk  # noqa: E402
import test_delegated_commands  # noqa: E402
import test_daemon_advice  # noqa: E402
import test_deadline  # noqa: E402
import test_entry_preload  # noqa: E402
import test_export_check  # noqa: E402
import test_failopen  # noqa: E402
import test_false_positive_assign  # noqa: E402
import test_false_positive_env  # noqa: E402
import test_false_positive_file  # noqa: E402
import test_false_positive_vault  # noqa: E402
import test_false_positive_write  # noqa: E402
import test_fingerprint  # noqa: E402
import test_foreign_commands  # noqa: E402
import test_guard_grammar  # noqa: E402
import test_install  # noqa: E402
import test_latency  # noqa: E402
import test_mutate  # noqa: E402
import test_mutate_ledger  # noqa: E402
import test_no_value_reaches_a_transcript  # noqa: E402
import test_not_a_path  # noqa: E402
import test_piped_shell  # noqa: E402
import test_paths  # noqa: E402
import test_publication  # noqa: E402
import test_run_config  # noqa: E402
import test_script_indirection  # noqa: E402
import test_script_reads  # noqa: E402
import test_sealed_run  # noqa: E402
import test_seen_evidence  # noqa: E402
import test_shell_grammar  # noqa: E402
import test_shell_string_spellings  # noqa: E402
import test_switch  # noqa: E402
import test_switch_declarations  # noqa: E402
import test_switch_guardfile_programs  # noqa: E402
import test_switch_settings  # noqa: E402
import test_switch_settings_programs  # noqa: E402
import test_wrapper_strings  # noqa: E402


# The floor each layer must clear. Deliberately well under the current counts —
# this catches a layer that collapsed to nothing, not a layer that lost one case.
#
# The seven `test_contract*` keys and `test_fingerprint` were ONE key over
# a 1,279-line layer, so eight layers' worth of arms could collapse into one
# and still clear a single floor of 120. They are now one floor per layer,
# and their sum is several times the floor they replaced, so a collapse is
# visible per layer rather than per file.
MIN_CHECKS = {
    "test_act_not_word": 40,
    "test_allow_list_remedy": 35,
    "test_clobber": 30,
    "test_contract": 8,
    "test_contract_agent_stores": 100,
    "test_contract_dest": 36,
    "test_contract_env": 27,
    "test_contract_file_read": 65,
    "test_contract_heredoc": 32,
    "test_contract_vault": 114,
    "test_contract_write": 76,
    "test_fingerprint": 55,
    # The false-positive layer is five modules now, and each floor below is
    # its own module's runtime assertion count scaled by the fraction the
    # single-module floor used — so none of them is a round number somebody
    # picked, and all five stay deliberately well under, like every other
    # entry here. Write down neither term of that fraction: a ratio of two
    # measured counts is a census claim, and a count copied in beside a
    # floor reads as checked long after the next case has moved it. The
    # floors are the only figures this block carries.
    "test_false_positive_vault": 34,
    "test_false_positive_file": 23,
    "test_false_positive_env": 6,
    "test_false_positive_assign": 20,
    "test_false_positive_write": 38,
    "test_export_check": 6,
    "test_failopen": 60,
    "test_entry_preload": 6,
    "test_foreign_commands": 90,
    "test_guard_grammar": 100,
    "test_adversarial": 60,
    "test_cwd_walk": 50,
    "test_delegated_commands": 150,
    "test_not_a_path": 85,
    "test_run_config": 60,
    "test_script_reads": 80,
    "test_seen_evidence": 15,
    "test_daemon_advice": 15,
    "test_deadline": 25,
    "test_install": 8,
    "test_latency": 4,
    "test_latency_controls": 10,
    "test_mutate": 24,
    "test_mutate_ledger": 8,
    "test_no_value_reaches_a_transcript": 50,
    "test_paths": 150,
    "test_piped_shell": 30,
    "test_publication": 30,
    "test_script_indirection": 50,
    "test_sealed_run": 45,
    "test_shell_grammar": 40,
    "test_shell_string_spellings": 90,
    "test_switch": 40,
    "test_switch_declarations": 90,
    "test_switch_guardfile_programs": 400,
    "test_switch_settings": 150,
    "test_switch_settings_programs": 120,
    "test_wrapper_strings": 45,
}


def main():
    fast = "--fast" in sys.argv
    layers = [test_contract_file_read, test_contract_vault,
              test_contract_env, test_contract_write,
              test_contract_heredoc, test_fingerprint,
              test_contract_dest, test_contract, test_contract_agent_stores,
              # the five false-positive modules, in the order the single
              # module ran them
              test_false_positive_vault, test_false_positive_file,
              test_false_positive_env, test_false_positive_assign,
              test_false_positive_write,
              test_failopen, test_entry_preload, test_deadline, test_export_check,
              test_adversarial, test_shell_grammar, test_guard_grammar,
              test_foreign_commands,
              test_daemon_advice,
              test_install, test_publication, test_switch,
              test_switch_declarations,
              test_switch_guardfile_programs,
              test_switch_settings, test_switch_settings_programs,
              test_mutate, test_mutate_ledger,
              test_no_value_reaches_a_transcript, test_script_indirection,
              test_sealed_run, test_piped_shell,
              test_act_not_word, test_allow_list_remedy, test_paths, test_clobber,
              test_cwd_walk, test_not_a_path, test_script_reads,
              test_run_config, test_seen_evidence,
              test_delegated_commands, test_shell_string_spellings,
              test_wrapper_strings,
              test_latency.CONTROLS]
    if not fast:
        layers.append(test_latency)

    ok = True
    total = 0
    for module in layers:
        suite = module.run()
        ran = suite.passed + len(suite.failures)
        total += ran
        ok = suite.report() and ok
        # A layer that runs NOTHING reports 0/0 and reads as a pass. That is the
        # shape a previous effort's negative controls failed in: the name filters
        # were wrong, zero tests matched, and the run exited 0. A floor per layer
        # turns "it exercised nothing" into a failure instead of a green line.
        if ran < MIN_CHECKS.get(module.__name__, 1):
            sys.stderr.write("FAIL  %s ran %d checks, floor is %d — the layer "
                             "exercised nothing\n"
                             % (module.__name__, ran, MIN_CHECKS.get(module.__name__, 1)))
            ok = False
    harness.cleanup()
    print("\n%d checks. %s" % (total, "ALL GREEN" if ok else "FAILURES ABOVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
