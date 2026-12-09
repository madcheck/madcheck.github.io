/-
  MAD gate reference decider — extraction lane (Build #6 lane 3).
  Compiles the kernel-checked model in MadProof.lean to a native executable
  via Lean -> C (`lake build gate-decider`). This file adds ONLY I/O:
  parsing a TSV line into MadGate.Stamp / MadGate.GateCtx and printing
  MadGate.verify's status + decision. No decision logic lives here; every
  verdict is `MadGate.verify` / `MadGate.verifyDecision` from MadProof.lean
  (sha256 ac2f1311f164d94ff0490b9683a64442587d3030121a30e117393fdef75019f4,
  unchanged by this lane).

  Protocol: one case per stdin line, 20 tab-separated fields, one
  "status<TAB>decision" line out per case, in order. Fields:
    1 wellFormed 0/1        11 mlDsaValid 0/1
    2 keyEpoch Nat          12 expiresParseable 0/1
    3 trustedEpoch Nat      13 now epoch-seconds Nat
    4 keyId                 14 expiresAt epoch-seconds Nat
    5 trustedKeyId          15 payee
    6 stampId               16 amount Nat minor units
    7 revokedStampIds csv|- 17 chain
    8 revokedKeyIds csv|-   18 expectedPayee or - (none)
    9 signerAvailable 0/1   19 expectedAmount Nat or - (none)
   10 ecdsaValid 0/1        20 expectedChain or - (none)
  String fields must not contain tab; csv fields must not contain comma
  (the conformance harness restricts its alphabet accordingly and asserts it).
  Status strings are gate.py's exact status strings.
-/
import MadProof

open MadGate

def statusStr : Status → String
  | .valid => "valid"
  | .malformed => "malformed"
  | .epochMismatch => "epoch-mismatch"
  | .keyMismatch => "key-mismatch"
  | .revoked => "revoked"
  | .unavailable => "unavailable"
  | .tampered => "tampered"
  | .stale => "stale"
  | .bindingMismatch => "binding-mismatch"

def decisionStr : Decision → String
  | .allow => "ALLOW"
  | .deny => "DENY"

def parseBool (s : String) : Bool := s == "1"

def parseCsv (s : String) : List String :=
  if s == "-" || s == "" then [] else s.splitOn ","

def parseOptStr (s : String) : Option String :=
  if s == "-" then none else some s

def parseOptNat (s : String) : Option Nat :=
  if s == "-" then none else s.toNat?

/-- Parse one TSV line; `none` on wrong field count / bad Nat. -/
def parseCase (line : String) : Option (GateCtx × Stamp) :=
  match line.splitOn "\t" with
  | [wf, keyEpoch, trustedEpoch, keyId, trustedKeyId, stampId,
     revokedStamps, revokedKeys, signerAvail, ecdsa, mldsa, expParse,
     now, expiresAt, payee, amount, chain, expPayee, expAmount, expChain] =>
    match keyEpoch.toNat?, trustedEpoch.toNat?, now.toNat?,
          expiresAt.toNat?, amount.toNat? with
    | some ke, some te, some nw, some ea, some amt =>
      some (
        { trustedKeyId := trustedKeyId,
          trustedEpoch := te,
          revokedStampIds := parseCsv revokedStamps,
          revokedKeyIds := parseCsv revokedKeys,
          now := nw,
          expectedPayee := parseOptStr expPayee,
          expectedAmount := parseOptNat expAmount,
          expectedChain := parseOptStr expChain },
        { stampId := stampId,
          payee := payee,
          amount := amt,
          chain := chain,
          expiresAt := ea,
          keyId := keyId,
          keyEpoch := ke,
          wellFormed := parseBool wf,
          expiresParseable := parseBool expParse,
          signerAvailable := parseBool signerAvail,
          ecdsaValid := parseBool ecdsa,
          mlDsaValid := parseBool mldsa } )
    | _, _, _, _, _ => none
  | _ => none

partial def loop (stdin : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line == "" then
    return ()
  let line := line.trimRight
  if line == "" then
    loop stdin
  else
    match parseCase line with
    | some (ctx, stamp) =>
      IO.println s!"{statusStr (verify ctx stamp)}\t{decisionStr (verifyDecision ctx stamp)}"
      loop stdin
    | none =>
      IO.println "PARSE-ERROR\tDENY"
      loop stdin

def main (args : List String) : IO Unit := do
  if args == ["--example"] then
    IO.println s!"{statusStr (verify exampleCtx exampleStamp)}\t{decisionStr (verifyDecision exampleCtx exampleStamp)}"
  else
    let stdin ← IO.getStdin
    loop stdin
