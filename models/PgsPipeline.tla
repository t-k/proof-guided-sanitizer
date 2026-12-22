---- MODULE PgsPipeline ----
EXTENDS Naturals

(*
  Proof-Guided Sanitizer safety state machine (v3):
  Models:
    - Certificate presence, JSON/schema v3 validity, HMAC signature, TU SHA-256 matching
    - Proof validity (PAL+F* zero admits/assumes, no unchecked pointer fields, allowlisted annotations,
      no undefined external callees, C2PULSE equivalence)
    - Function shape / wrapper validation (validateWrapperInputs)
    - Strict vs Fallback mode (including missing/corrupt cert and per-function shape mismatch)
    - ASan runtime availability (fail-closed if missing)
    - Unverified vs Verified caller dispatch & entry boundary guard

  Configurable defense gates (CONSTANTS, all TRUE in production PgsPipeline.cfg;
  individual gates are flipped to FALSE in negative .cfg variants to verify TLC catches
  every real soundness regression):
    - CheckCertStrict:     strict mode rejects missing/corrupt/schema!=3/unsigned cert
    - CheckTuHash:         pass verifies TU SHA-256 before eliding checks
    - CheckFuncShape:      pass validates wrapper inputs (strict -> compile_failed, fallback -> keep ASan)
    - CheckBoundaryGuard:  unverified caller entry guard checks precondOk & asanLinked before elided body
*)

CONSTANTS
    CheckCertStrict,
    CheckTuHash,
    CheckFuncShape,
    CheckBoundaryGuard

VARIABLES
    phase,          \* "init" | "verified" | "compiled" | "compile_failed" | "done" | "aborted"
    mode,           \* "strict" | "fallback"
    certPresent,    \* BOOLEAN: --pgs-cert provided and file exists
    certValid,      \* BOOLEAN: valid JSON + schema_version == 3
    certSigValid,   \* BOOLEAN: HMAC-SHA256 signature valid
    proofValid,     \* BOOLEAN: PAL+F* proof valid (all preconditions runtime-checked, no assumes)
    tuHashMatches,  \* BOOLEAN: preprocessed .i TU SHA-256 matches certificate
    funcShapeValid, \* BOOLEAN: validateWrapperInputs(F, FC) succeeds
    asanLinked,     \* BOOLEAN: ASan runtime linked
    elided,         \* BOOLEAN: ASan/UBSan checks elided inside verified clone
    executedElided, \* BOOLEAN: execution actually entered the elided clone body
    callerVerified, \* BOOLEAN: caller is itself a verified function in same closure
    precondOk       \* BOOLEAN: runtime preconditions hold at call entry

vars == <<
    phase, mode, certPresent, certValid, certSigValid, proofValid,
    tuHashMatches, funcShapeValid, asanLinked, elided, executedElided,
    callerVerified, precondOk
>>

\* True mathematical soundness predicate required whenever an elided body executes.
\* Defined independently of branch conditions so disabling any gate makes NoUnsoundExecution fail.
SoundnessHolds ==
    /\ certPresent
    /\ certValid
    /\ certSigValid
    /\ proofValid
    /\ tuHashMatches
    /\ funcShapeValid
    /\ asanLinked
    /\ precondOk

\* Compile-time certificate validity observed by the compiler/pass
CertOkForElision ==
    /\ certPresent
    /\ certValid
    /\ certSigValid
    /\ proofValid
    /\ (~CheckTuHash \/ tuHashMatches)
    /\ (~CheckFuncShape \/ funcShapeValid)
    /\ asanLinked

\* Strict-mode fatal error condition observed by pgs-cc + PgsPass
StrictRejects ==
    /\ mode = "strict"
    /\ ( \/ (CheckCertStrict /\ (~certPresent \/ ~certValid \/ ~certSigValid))
         \/ (CheckTuHash /\ ~tuHashMatches)
         \/ (CheckFuncShape /\ ~funcShapeValid)
         \/ ~asanLinked )

Init ==
    /\ phase = "init"
    /\ mode \in {"strict", "fallback"}
    /\ certPresent \in BOOLEAN
    /\ certValid \in BOOLEAN
    /\ certSigValid \in BOOLEAN
    /\ proofValid \in BOOLEAN
    /\ tuHashMatches \in BOOLEAN
    /\ funcShapeValid \in BOOLEAN
    /\ asanLinked \in BOOLEAN
    /\ elided = FALSE
    /\ executedElided = FALSE
    /\ callerVerified \in BOOLEAN
    /\ precondOk \in BOOLEAN

Verify ==
    /\ phase = "init"
    /\ phase' = "verified"
    /\ UNCHANGED <<
           mode, certPresent, certValid, certSigValid, proofValid,
           tuHashMatches, funcShapeValid, asanLinked, elided, executedElided,
           callerVerified, precondOk
       >>

Compile ==
    /\ phase = "verified"
    /\ IF StrictRejects THEN
           /\ phase' = "compile_failed"
           /\ elided' = FALSE
       ELSE IF CertOkForElision THEN
           /\ phase' = "compiled"
           /\ elided' = TRUE
       ELSE
           /\ phase' = "compiled"
           /\ elided' = FALSE
    /\ executedElided' = FALSE
    /\ UNCHANGED <<
           mode, certPresent, certValid, certSigValid, proofValid,
           tuHashMatches, funcShapeValid, asanLinked, callerVerified, precondOk
       >>

EnterCall ==
    /\ phase = "compiled"
    /\ IF ~elided THEN
           \* Full standard ASan+UBSan path: never executes elided body.
           \* Only guaranteed to abort on ~precondOk when ASan runtime is linked.
           /\ phase' = IF precondOk \/ ~asanLinked THEN "done" ELSE "aborted"
           /\ executedElided' = FALSE
       ELSE IF callerVerified /\ proofValid /\ precondOk THEN
           \* Verified-to-verified direct dispatch: caller's proof guarantees precondOk
           /\ phase' = "done"
           /\ executedElided' = TRUE
       ELSE
           \* Unverified caller enters boundary wrapper
           /\ IF CheckBoundaryGuard /\ (~asanLinked \/ ~precondOk) THEN
                  /\ phase' = "aborted"
                  /\ executedElided' = FALSE
              ELSE
                  /\ phase' = "done"
                  /\ executedElided' = TRUE
    /\ UNCHANGED <<
           mode, certPresent, certValid, certSigValid, proofValid,
           tuHashMatches, funcShapeValid, asanLinked, elided, callerVerified, precondOk
       >>

Next ==
    \/ Verify
    \/ Compile
    \/ EnterCall
    \/ (phase \in {"compile_failed", "done", "aborted"} /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"init", "verified", "compiled", "compile_failed", "done", "aborted"}
    /\ mode \in {"strict", "fallback"}
    /\ certPresent \in BOOLEAN
    /\ certValid \in BOOLEAN
    /\ certSigValid \in BOOLEAN
    /\ proofValid \in BOOLEAN
    /\ tuHashMatches \in BOOLEAN
    /\ funcShapeValid \in BOOLEAN
    /\ asanLinked \in BOOLEAN
    /\ elided \in BOOLEAN
    /\ executedElided \in BOOLEAN
    /\ callerVerified \in BOOLEAN
    /\ precondOk \in BOOLEAN

NoUnsoundExecution == executedElided => SoundnessHolds
StrictBlocksInvalid ==
    (phase = "compiled" /\ mode = "strict") =>
        (certPresent /\ certValid /\ certSigValid /\ tuHashMatches /\ funcShapeValid /\ asanLinked)
FallbackKeepsAsan ==
    (phase \in {"compiled", "done", "aborted"} /\
     (~certPresent \/ ~certValid \/ ~certSigValid \/ ~proofValid \/ ~tuHashMatches \/ ~funcShapeValid \/ ~asanLinked))
    => ~elided
ViolationAlwaysAborts == asanLinked => ((phase = "done") => precondOk)

====
