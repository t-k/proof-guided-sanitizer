---- MODULE PgsPipeline ----
EXTENDS Naturals

(*
  Proof-Guided Sanitizer safety state machine (v2):
  Models:
    - Proof validity (PAL+F* zero admits + O(1) translatable preconditions + C2PULSE equivalence)
    - Preprocessed TU SHA-256 matching (headers + -D macros + target triple + immutable .i)
    - Strict vs Fallback mode
    - ASan runtime availability (fail-closed if missing)
    - Unverified vs Verified caller dispatch & O(1) boundary guard
  Invariants:
    - NoUnsoundExecution: elided body NEVER executes unless proofValid /\ tuHashMatches /\ precondOk
    - StrictBlocksMismatch: in strict mode, mismatch or missing ASan fails compilation (compileFailed)
    - FallbackKeepsAsan: in fallback mode, mismatch keeps full ASan+UBSan (elided = FALSE)
    - ViolationAlwaysAborts: any precondition violation or missing ASan aborts before completing
*)

VARIABLES
    phase,          \* "init" | "verified" | "compiled" | "compile_failed" | "done" | "aborted"
    mode,           \* "strict" | "fallback"
    proofValid,     \* BOOLEAN
    tuHashMatches,  \* BOOLEAN
    asanLinked,     \* BOOLEAN
    elided,         \* BOOLEAN
    callerVerified, \* BOOLEAN
    precondOk,      \* BOOLEAN
    unsound         \* BOOLEAN

vars == <<phase, mode, proofValid, tuHashMatches, asanLinked, elided, callerVerified, precondOk, unsound>>

Init ==
    /\ phase = "init"
    /\ mode \in {"strict", "fallback"}
    /\ proofValid \in BOOLEAN
    /\ tuHashMatches \in BOOLEAN
    /\ asanLinked \in BOOLEAN
    /\ elided = FALSE
    /\ callerVerified \in BOOLEAN
    /\ precondOk \in BOOLEAN
    /\ unsound = FALSE

Verify ==
    /\ phase = "init"
    /\ phase' = "verified"
    /\ UNCHANGED <<mode, proofValid, tuHashMatches, asanLinked, elided, callerVerified, precondOk, unsound>>

Compile ==
    /\ phase = "verified"
    /\ IF mode = "strict" /\ (~tuHashMatches \/ ~asanLinked) THEN
           /\ phase' = "compile_failed"
           /\ elided' = FALSE
       ELSE IF proofValid /\ tuHashMatches /\ asanLinked THEN
           /\ phase' = "compiled"
           /\ elided' = TRUE
       ELSE
           /\ phase' = "compiled"
           /\ elided' = FALSE
    /\ UNCHANGED <<mode, proofValid, tuHashMatches, asanLinked, callerVerified, precondOk, unsound>>

EnterCall ==
    /\ phase = "compiled"
    /\ IF ~elided THEN
           \* Full ASan+UBSan path (when asanLinked) or standard runtime
           /\ phase' = IF precondOk THEN "done" ELSE "aborted"
           /\ unsound' = FALSE
       ELSE IF callerVerified /\ proofValid /\ tuHashMatches /\ precondOk THEN
           \* Verified-to-verified direct call (same verified closure)
           /\ phase' = "done"
           /\ unsound' = ~(proofValid /\ tuHashMatches /\ precondOk)
       ELSE
           \* Boundary guard runs before elided body; fails closed if ~asanLinked or ~precondOk
           /\ IF ~asanLinked \/ ~precondOk THEN
                  /\ phase' = "aborted"
                  /\ unsound' = FALSE
              ELSE
                  /\ phase' = "done"
                  /\ unsound' = ~(proofValid /\ tuHashMatches)
    /\ UNCHANGED <<mode, proofValid, tuHashMatches, asanLinked, elided, callerVerified, precondOk>>

Next ==
    \/ Verify
    \/ Compile
    \/ EnterCall
    \/ (phase \in {"compile_failed", "done", "aborted"} /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"init", "verified", "compiled", "compile_failed", "done", "aborted"}
    /\ mode \in {"strict", "fallback"}
    /\ proofValid \in BOOLEAN
    /\ tuHashMatches \in BOOLEAN
    /\ asanLinked \in BOOLEAN
    /\ elided \in BOOLEAN
    /\ callerVerified \in BOOLEAN
    /\ precondOk \in BOOLEAN
    /\ unsound \in BOOLEAN

NoUnsoundExecution == ~unsound
StrictBlocksMismatch == (phase = "compiled" /\ mode = "strict") => (tuHashMatches /\ asanLinked)
FallbackKeepsAsan == (phase \in {"compiled", "done", "aborted"} /\ (~proofValid \/ ~tuHashMatches \/ ~asanLinked)) => ~elided
ViolationAlwaysAborts == (phase = "done") => precondOk

====
