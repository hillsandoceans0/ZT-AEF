-------------------------- MODULE ZTVetoIntegrated --------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Predicates,
    ReliabilityFailures,
    RequestFailures,
    AllowMutation,
    BypassPEP,
    EnforceReplay,
    EnforceFinalBinding

ASSUME Predicates = {"ID", "POP", "ATT", "FRESH", "POLICY", "AUDIENCE", "GATEWAY", "RISK_OK"}
ASSUME ReliabilityFailures \subseteq Predicates
ASSUME RequestFailures \subseteq Predicates
ASSUME AllowMutation \in BOOLEAN
ASSUME BypassPEP \in BOOLEAN
ASSUME EnforceReplay \in BOOLEAN
ASSUME EnforceFinalBinding \in BOOLEAN

VARIABLES phase, capabilityIssued, capabilityBound, actualRequestBound,
          pepValidated, nonceConsumed, executed, executionCount, replayAttempted, decision

vars == <<phase, capabilityIssued, capabilityBound, actualRequestBound,
          pepValidated, nonceConsumed, executed, executionCount, replayAttempted, decision>>

ReliabilityGate == ReliabilityFailures = {}
RequestGate == RequestFailures = {}
BothGates == ReliabilityGate /\ RequestGate

Init ==
    /\ phase = "START"
    /\ capabilityIssued = FALSE
    /\ capabilityBound = FALSE
    /\ actualRequestBound = TRUE
    /\ pepValidated = FALSE
    /\ nonceConsumed = FALSE
    /\ executed = FALSE
    /\ executionCount = 0
    /\ replayAttempted = FALSE
    /\ decision = "PENDING"

EvaluateAndIssue ==
    /\ phase = "START"
    /\ IF BothGates
          THEN /\ phase' = "AUTHORIZED"
               /\ capabilityIssued' = TRUE
               /\ capabilityBound' = TRUE
               /\ decision' = "AUTHORIZED"
          ELSE /\ phase' = "DENIED"
               /\ capabilityIssued' = FALSE
               /\ capabilityBound' = FALSE
               /\ decision' = "VETO"
    /\ UNCHANGED <<actualRequestBound, pepValidated, nonceConsumed, executed, executionCount, replayAttempted>>

MutateRequest ==
    /\ phase = "AUTHORIZED"
    /\ AllowMutation
    /\ actualRequestBound' = FALSE
    /\ UNCHANGED <<phase, capabilityIssued, capabilityBound,
                   pepValidated, nonceConsumed, executed, executionCount, replayAttempted, decision>>

ValidateAtPEP ==
    /\ phase = "AUTHORIZED"
    /\ capabilityIssued
    /\ (actualRequestBound \/ BypassPEP)
    /\ phase' = "PEP_VALIDATED"
    /\ pepValidated' = TRUE
    /\ UNCHANGED <<capabilityIssued, capabilityBound, actualRequestBound,
                   nonceConsumed, executed, executionCount, replayAttempted, decision>>

DenyAtPEP ==
    /\ phase = "AUTHORIZED"
    /\ capabilityIssued
    /\ ~actualRequestBound
    /\ ~BypassPEP
    /\ phase' = "DENIED"
    /\ decision' = "VETO"
    /\ UNCHANGED <<capabilityIssued, capabilityBound, actualRequestBound,
                   pepValidated, nonceConsumed, executed, executionCount, replayAttempted>>

MutateAfterPEP ==
    /\ phase = "PEP_VALIDATED"
    /\ ~replayAttempted
    /\ AllowMutation
    /\ actualRequestBound
    /\ actualRequestBound' = FALSE
    /\ UNCHANGED <<phase, capabilityIssued, capabilityBound, pepValidated,
                   nonceConsumed, executed, executionCount, replayAttempted, decision>>

Execute ==
    /\ phase = "PEP_VALIDATED"
    /\ pepValidated
    /\ capabilityIssued
    /\ (actualRequestBound \/ ~EnforceFinalBinding)
    /\ executionCount < 2
    /\ (~nonceConsumed \/ ~EnforceReplay)
    /\ phase' = "EXECUTED"
    /\ nonceConsumed' = TRUE
    /\ executed' = TRUE
    /\ executionCount' = executionCount + 1
    /\ decision' = "ALLOW"
    /\ UNCHANGED <<capabilityIssued, capabilityBound, actualRequestBound,
                   pepValidated, replayAttempted>>

ReplayAttempt ==
    /\ phase = "EXECUTED"
    /\ executed
    /\ ~replayAttempted
    /\ phase' = "PEP_VALIDATED"
    /\ replayAttempted' = TRUE
    /\ UNCHANGED <<capabilityIssued, capabilityBound, actualRequestBound,
                   pepValidated, nonceConsumed, executed, executionCount, decision>>

Next == EvaluateAndIssue \/ MutateRequest \/ ValidateAtPEP \/ DenyAtPEP \/ MutateAfterPEP \/ Execute \/ ReplayAttempt

TypeOK ==
    /\ phase \in {"START", "AUTHORIZED", "PEP_VALIDATED", "DENIED", "EXECUTED"}
    /\ capabilityIssued \in BOOLEAN
    /\ capabilityBound \in BOOLEAN
    /\ actualRequestBound \in BOOLEAN
    /\ pepValidated \in BOOLEAN
    /\ nonceConsumed \in BOOLEAN
    /\ executed \in BOOLEAN
    /\ executionCount \in 0..2
    /\ replayAttempted \in BOOLEAN
    /\ decision \in {"PENDING", "AUTHORIZED", "VETO", "ALLOW"}

NoExecutionWithoutBothGates == executed => BothGates
NoExecutionWithoutCapabilityBinding == executed => capabilityBound
NoExecutionWithoutActualRequestBinding == executed => actualRequestBound
NoExecutionWithoutPEPValidation == executed => pepValidated
NoExecutionAfterMissingCapability == executed => capabilityIssued
DecisionConsistent == executed => decision = "ALLOW"
AtMostOneExecution == executionCount <= 1

Spec == Init /\ [][Next]_vars
=============================================================================
