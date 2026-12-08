"""The axioms the Lean proofs rest on (lean_audit.py).

`lean FILE` exits 0 on a theorem proved by `sorry` (a warning) and on one
proved from an axiom the file declares (silence), so CI's `lean
lean/BoundedDebt.lean` alone cannot tell a proof from a hole. The audit
refuses both, and native_decide, which trusts the compiler. Each bad file
below is first shown passing plain `lean`."""
import shutil
import subprocess

import pytest

import tests.support  # noqa: F401
from tests.support import ROOT
import lean_audit

LEAN = shutil.which("lean")
needs_lean = pytest.mark.skipif(LEAN is None, reason="no lean on PATH")

GOOD = """namespace Demo
def double (n : Nat) : Nat := n + n
theorem double_eq (n : Nat) : double n = 2 * n := by unfold double; omega
theorem small : 2 + 2 = 4 := by decide
end Demo
"""


@needs_lean
def test_the_bounded_debt_proofs_rest_on_leans_own_axioms_only():
    problems, constants = lean_audit.audit(str(ROOT / "lean" / "BoundedDebt.lean"))
    assert problems == []
    theorems = [n for n, (kind, _) in constants.items() if kind == "theorem"]
    assert "Corrected.total_debt_le_potential" in theorems and len(theorems) > 90
    assert {a for _, axioms in constants.values() for a in axioms} <= set(lean_audit.ALLOWED)


@needs_lean
def test_a_clean_file_passes(tmp_path):
    f = tmp_path / "Good.lean"; f.write_text(GOOD)
    problems, constants = lean_audit.audit(str(f))
    assert problems == [] and {"Demo.double_eq", "Demo.small", "Demo.double"} <= set(constants)


@needs_lean
@pytest.mark.parametrize("extra, refused", [
    ("theorem hole : 1 = 2 := by sorry", "sorryAx"),
    ("axiom wish : 1 = 2\ntheorem wished : 1 = 2 := wish", "an axiom the file declares"),
    ("theorem big : 2 ^ 20 = 1048576 := by native_decide", "Lean.ofReduceBool"),
    ("def junk : Nat := sorry", "sorryAx"),
    ("private theorem hidden : 1 = 2 := by sorry", "sorryAx"),
    ("theorem Demo.double_eq._cstage1 : 1 = 2 := by sorry", "did not list"),
], ids=["sorry", "an axiom of its own", "native_decide", "sorry in a def", "a private sorry",
        "a sorry named like the compiler's"])
def test_what_plain_lean_lets_through_the_audit_refuses(tmp_path, extra, refused):
    f = tmp_path / "Bad.lean"; f.write_text(GOOD + extra + "\n")
    plain = subprocess.run([LEAN, str(f)], capture_output=True, text=True, timeout=300)
    assert plain.returncode == 0, plain.stdout + plain.stderr           # what CI checked until now
    problems, _ = lean_audit.audit(str(f))
    assert any(refused in p for p in problems), problems


@needs_lean
def test_a_proof_replaced_by_sorry_in_the_real_file_is_refused(tmp_path):
    src = (ROOT / "lean" / "BoundedDebt.lean").read_text()
    proof = ("  have := spent_plus_left_le R c Φ hΦ rest s hchain\n"
             "  unfold totalDebt\n  omega\n")
    assert src.count(proof) == 1                       # Corrected.total_debt_le_potential's
    f = tmp_path / "BoundedDebt.lean"
    f.write_text(src.replace(proof, "  sorry\n"))
    problems, _ = lean_audit.audit(str(f))
    assert any(p.startswith("Corrected.total_debt_le_potential:") and "sorryAx" in p for p in problems), problems


@needs_lean
def test_a_file_lean_refuses_is_refused(tmp_path):
    f = tmp_path / "Broken.lean"; f.write_text(GOOD + "theorem wrong : 1 = 2 := by decide\n")
    problems, _ = lean_audit.audit(str(f))
    assert problems and "lean refused the file" in problems[0]


def test_without_lean_nothing_is_checked_and_it_says_so(tmp_path):
    f = tmp_path / "Good.lean"; f.write_text(GOOD)
    problems, constants = lean_audit.audit(str(f), lean=str(tmp_path / "no-such-lean"))
    assert problems and constants == {}


def test_the_command_line_exits_one_on_a_refusal(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(lean_audit, "audit", lambda path: (["x: depends on sorryAx"], {}))
    assert lean_audit.main([str(tmp_path / "Any.lean")]) == 1
    assert "REFUSED  x: depends on sorryAx" in capsys.readouterr().out


def test_a_listing_that_lists_nothing_or_not_all_is_refused():
    """The probe's own output is checked: no constant listed, or fewer lines
    than it says the file declares, is a refusal, never a pass."""
    assert "declares nothing" in lean_audit.judge(GOOD, "")[0][0]
    listing = "AUDIT\ttheorem\tDemo.small\t\nAUDITED\t3\n"
    assert any("listed 1 of 3" in p for p in lean_audit.judge("theorem small : True := trivial", listing)[0])
