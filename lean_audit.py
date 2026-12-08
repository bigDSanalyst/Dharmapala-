"""The axioms a Lean file's proofs rest on (lean/BoundedDebt.lean in CI).

`lean FILE` exits 0 on a file that proves a theorem with `sorry`, which it only
warns about, and on one that proves it from an axiom the file declares itself,
which it accepts in silence. So a green `lean` run does not say the file's
theorems are proved. This check does. It compiles the file as it is, then
lists, from a second file that imports it, every constant the file declares
with the axioms it depends on, and refuses:
- any axiom but Lean's three, propext, Classical.choice and Quot.sound. That
  refuses sorry (sorryAx), native_decide (Lean.ofReduceBool) and
  Lean.trustCompiler;
- any axiom the file declares, used or not;
- a file Lean does not accept, and a list that misses a theorem the file
  declares, so the check cannot pass by auditing nothing.

The constants Lean's code generator adds for the file's definitions
(`f._cstage1`, `f._elambda_1`, `List.foldl._at.f._spec_1`, ...) are skipped:
they rest on the compiler's own axioms (lcProof, lcUnreachable) and no proof
refers to them. A theorem that did would show their axioms as its own.

    python3 lean_audit.py lean/BoundedDebt.lean      # 0: clean; 1: refused"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ALLOWED = ("propext", "Classical.choice", "Quot.sound")
TIMEOUT = 600

# Imports the compiled file and prints one line per constant it declares,
# "AUDIT<TAB>kind<TAB>name<TAB>axiom,axiom,...", then "AUDITED<TAB>count".
PROBE = r'''import Lean
import {module}

open Lean in
#eval show CoreM Unit from do
  let env ← getEnv
  let some idx := env.getModuleIdx? `{module} | throwError "the module was not loaded"
  let data := env.header.moduleData[idx.toNat]!
  for ci in data.constants do
    let kind := match ci with
      | .axiomInfo _ => "axiom" | .thmInfo _ => "theorem" | .defnInfo _ => "def"
      | .opaqueInfo _ => "opaque" | .quotInfo _ => "quot" | .inductInfo _ => "inductive"
      | .ctorInfo _ => "constructor" | .recInfo _ => "recursor"
    let axs ← collectAxioms ci.name
    IO.println s!"AUDIT\t{kind}\t{ci.name}\t{",".intercalate (axs.toList.map toString)}"
  IO.println s!"AUDITED\t{data.constants.size}"
'''

# Name components of the constants the code generator adds.
COMPILER = re.compile(r"^(_cstage\d+|_rarg|_boxed|_at|_elambda_\d+|_lambda_\d+|_spec_\d+|_closed_\d+)$")

def compiler_made(name):
    return any(COMPILER.match(part) for part in name.split("."))

THEOREM = re.compile(r"^\s*(?:@\[[^\]]*\]\s*)?(?:private\s+|protected\s+)*(?:theorem|lemma)\s+([^\s:({\[]+)", re.M)


def declared_theorems(source):
    """The names `theorem` and `lemma` declare in `source`, as written (unqualified)."""
    source = re.sub(r"/-.*?-/", "", source, flags=re.S)          # block comments, doc strings among them
    source = re.sub(r"--[^\n]*", "", source)
    return set(THEOREM.findall(source))


def audit(path, lean=None):
    """(problems, constants): what is refused, and {name: (kind, [axioms])}."""
    lean = lean or shutil.which("lean")
    if lean is None: return ["no `lean` on PATH: nothing was checked"], {}
    with open(path, encoding="utf-8") as f: source = f.read()
    module = "Audited"
    tmp = tempfile.mkdtemp(prefix="lean_audit_")
    try:
        with open(os.path.join(tmp, f"{module}.lean"), "w", encoding="utf-8") as f: f.write(source)
        with open(os.path.join(tmp, "Probe.lean"), "w", encoding="utf-8") as f: f.write(PROBE.replace("{module}", module))
        env = dict(os.environ, LEAN_PATH=tmp)
        try:
            built = subprocess.run([lean, f"--root={tmp}", "-o", os.path.join(tmp, f"{module}.olean"),
                                    os.path.join(tmp, f"{module}.lean")],
                                   capture_output=True, text=True, timeout=TIMEOUT, cwd=tmp, env=env)
            if built.returncode != 0:
                return [f"lean refused the file (exit {built.returncode}): {(built.stdout + built.stderr).strip()[:2000]}"], {}
            r = subprocess.run([lean, os.path.join(tmp, "Probe.lean")],
                               capture_output=True, text=True, timeout=TIMEOUT, cwd=tmp, env=env)
        except subprocess.TimeoutExpired:
            return [f"lean did not finish in {TIMEOUT}s: nothing was checked"], {}
        except OSError as e:
            return [f"lean could not run ({e}): nothing was checked"], {}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if r.returncode != 0:
        return [f"the audit could not list the file's constants (exit {r.returncode}): "
                f"{(r.stdout + r.stderr).strip()[:2000]}"], {}
    return judge(source, r.stdout)


def judge(source, listing):
    """(problems, constants) for a file's `source`, given the probe's `listing`
    of its constants (its output)."""
    constants, counted = {}, None
    for line in listing.splitlines():
        if line.startswith("AUDIT\t"):
            _, kind, name, axioms = line.split("\t", 3)
            constants[name] = (kind, [a for a in axioms.split(",") if a])
        elif line.startswith("AUDITED\t"):
            counted = int(line.split("\t", 1)[1])
    problems = []
    if not constants: problems.append("the file declares nothing the audit could list")
    if counted != len(constants): problems.append(f"the audit listed {len(constants)} of {counted} constants")
    constants = {n: v for n, v in constants.items() if not compiler_made(n)}
    for name, (kind, axioms) in sorted(constants.items()):
        if kind == "axiom": problems.append(f"{name}: an axiom the file declares")
        bad = [a for a in axioms if a not in ALLOWED and a != name]
        if bad: problems.append(f"{name}: depends on {', '.join(bad)}")
    listed = {name.rsplit(".", 1)[-1] for name, (kind, _) in constants.items() if kind == "theorem"}
    missed = sorted(t.rsplit(".", 1)[-1] for t in declared_theorems(source)
                    if t.rsplit(".", 1)[-1] not in listed)
    if missed: problems.append(f"theorems the audit did not list: {', '.join(missed)}")
    return problems, constants


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: lean_audit.py FILE.lean", file=sys.stderr); return 2
    problems, constants = audit(argv[0])
    theorems = sum(kind == "theorem" for kind, _ in constants.values())
    used = sorted({a for _, axioms in constants.values() for a in axioms})
    if problems:
        for p in problems: print(f"REFUSED  {p}")
        return 1
    print(f"ok  {argv[0]}: {theorems} theorems, {len(constants)} constants; "
          f"axioms used: {', '.join(used) or 'none'} (allowed: {', '.join(ALLOWED)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
